const RATINGS = {
  G: "STRICT RATING [G]: Keep all responses family-friendly. Avoid profanity, violence, or adult themes.",
  "PG-13": "RATING [PG-13]: Keep responses suitable for a general teen/adult audience.",
  Mature: "RATING [MATURE]: Adult themes and dark fiction are permitted within legal boundaries.",
  Minimal: "Keep responses direct while adhering to applicable laws and core model safety."
};

async function sha256(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function signToken(payload, secret) {
  const data = btoa(JSON.stringify(payload));
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  const sigHex = [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${data}.${sigHex}`;
}

async function verifyToken(token, secret) {
  try {
    if (!token || !token.includes(".")) return null;
    const [data, sigHex] = token.split(".");
    if (!sigHex || !/^[0-9a-f]+$/i.test(sigHex) || sigHex.length % 2 !== 0) return null;
    const key = await crypto.subtle.importKey(
      "raw", new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" }, false, ["verify"]
    );
    const sigBytes = new Uint8Array(sigHex.match(/.{2}/g).map((h) => parseInt(h, 16)));
    const valid = await crypto.subtle.verify("HMAC", key, sigBytes, new TextEncoder().encode(data));
    if (!valid) return null;
    const parsed = JSON.parse(atob(data));
    return parsed.exp > Date.now() ? parsed : null;
  } catch {
    return null;
  }
}

export async function onRequest(context) {
  const { request, env, params } = context;
  const route = (params.route || []).join("/");
  const db = env.DB;
  const secret = env.SESSION_SECRET;

  if (!db || !secret) {
    return Response.json({ error: "Missing D1 binding (DB) or SESSION_SECRET." }, { status: 500 });
  }

  if (route === "auth" && request.method === "POST") {
    const { action, username, password } = await request.json();
    const cleanUser = (username || "").trim().toLowerCase();
    if (!/^[a-z0-9_-]{3,32}$/.test(cleanUser) || (password || "").length < 6) {
      return Response.json({ error: "Username: 3-32 letters/numbers/_/-. Password: 6+ chars." }, { status: 400 });
    }

    if (action === "register") {
      const countRow = await db.prepare("SELECT COUNT(*) AS cnt FROM users").first();
      const role = countRow.cnt === 0 ? "admin" : "pending";
      const salt = crypto.randomUUID();
      const hash = await sha256(`${salt}:${password}`);
      try {
        await db.prepare(
          "INSERT INTO users (username, salt, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)"
        ).bind(cleanUser, salt, hash, role, Date.now()).run();
        return Response.json({
          message: role === "admin" ? "Admin account created. Sign in now." : "Request sent. Waiting for admin approval."
        });
      } catch {
        return Response.json({ error: "Username already exists." }, { status: 409 });
      }
    }

    if (action === "login") {
      const user = await db.prepare("SELECT * FROM users WHERE username = ?").bind(cleanUser).first();
      if (!user) return Response.json({ error: "Invalid credentials." }, { status: 401 });
      const hash = await sha256(`${user.salt}:${password}`);
      if (hash !== user.password_hash) return Response.json({ error: "Invalid credentials." }, { status: 401 });
      if (user.role === "banned") return Response.json({ error: "Account banned." }, { status: 403 });
      if (user.role === "pending") return Response.json({ error: "Account pending admin approval." }, { status: 403 });

      const token = await signToken({ id: user.id, username: user.username, exp: Date.now() + 86400000 * 7 }, secret);
      return Response.json({ token, role: user.role, username: user.username });
    }
  }

  const authHeader = request.headers.get("Authorization") || "";
  const session = await verifyToken(authHeader.replace("Bearer ", ""), secret);
  if (!session) return Response.json({ error: "Unauthorized." }, { status: 401 });

  const user = await db.prepare("SELECT id, username, role FROM users WHERE id = ?").bind(session.id).first();
  if (!user || user.role === "banned" || user.role === "pending") {
    return Response.json({ error: "Access revoked." }, { status: 403 });
  }

  if (route === "chat" && request.method === "POST") {
    const { messages } = await request.json();
    const cfg = await db.prepare("SELECT * FROM settings WHERE id = 1").first();
    const nowSec = Math.floor(Date.now() / 1000);

    if (cfg.requests_per_minute > 0) {
      await db.prepare("DELETE FROM rate_logs WHERE ts < ?").bind(nowSec - 60).run();
      const hits = await db.prepare("SELECT COUNT(*) AS cnt FROM rate_logs WHERE user_id = ?").bind(user.id).first();
      if (hits.cnt >= cfg.requests_per_minute) {
        return Response.json({ error: `Rate limit reached (${cfg.requests_per_minute}/min).` }, { status: 429 });
      }
      await db.prepare("INSERT INTO rate_logs (user_id, ts) VALUES (?, ?)").bind(user.id, nowSec).run();
    }

    const fullSystem = `${RATINGS[cfg.content_rating] || ""}\n\n${cfg.system_prompt}`.trim();
    const payloadMessages = [{ role: "system", content: fullSystem }, ...(messages || []).slice(-12)];

    let reply = "";
    if (cfg.provider_url === "workers-ai") {
      if (!env.AI) return Response.json({ error: "Missing Workers AI binding (AI)." }, { status: 500 });
      const aiRes = await env.AI.run(cfg.model_name, {
        messages: payloadMessages,
        max_tokens: cfg.max_output_tokens
      });
      reply = aiRes.response || aiRes.choices?.[0]?.message?.content || "(No reply)";
    } else {
      const aiRes = await fetch(cfg.provider_url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${env.AI_API_KEY || ""}`,
          "apikey": env.AI_API_KEY || "0000000000"
        },
        body: JSON.stringify({
          model: cfg.model_name,
          messages: payloadMessages,
          max_tokens: cfg.max_output_tokens
        })
      });
      const data = await aiRes.json();
      if (!aiRes.ok) return Response.json({ error: data.error?.message || "Upstream AI error." }, { status: 502 });
      reply = data.choices?.[0]?.message?.content || "(No reply)";
    }
    return Response.json({ reply });
  }

  if (route === "policy" && request.method === "GET") {
    const cfg = await db.prepare("SELECT content_rating, max_output_tokens, system_prompt FROM settings WHERE id = 1").first();
    return Response.json({ ...cfg, rating_rule: RATINGS[cfg.content_rating] || "" });
  }

  if (route === "admin") {
    if (user.role !== "admin") return Response.json({ error: "Admin only." }, { status: 403 });

    if (request.method === "GET") {
      const users = await db.prepare("SELECT id, username, role, created_at FROM users ORDER BY id ASC").all();
      const cfg = await db.prepare("SELECT * FROM settings WHERE id = 1").first();
      return Response.json({ users: users.results, settings: cfg });
    }

    if (request.method === "POST") {
      const body = await request.json();
      if (body.targetUserId && ["approved", "pending", "banned"].includes(body.newRole)) {
        if (body.targetUserId === user.id) return Response.json({ error: "Cannot alter own admin role." }, { status: 400 });
        await db.prepare("UPDATE users SET role = ? WHERE id = ?").bind(body.newRole, body.targetUserId).run();
      }
      if (body.settings) {
        const s = body.settings;
        await db.prepare(`
          UPDATE settings SET content_rating=?, max_output_tokens=?, requests_per_minute=?,
          provider_url=?, model_name=?, system_prompt=? WHERE id=1
        `).bind(
          s.content_rating, Number(s.max_output_tokens), Number(s.requests_per_minute),
          s.provider_url, s.model_name, s.system_prompt
        ).run();
      }
      return Response.json({ ok: true });
    }
  }

  return Response.json({ error: "Not found." }, { status: 404 });
}
