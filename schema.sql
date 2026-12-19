CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'pending',
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  content_rating TEXT NOT NULL DEFAULT 'PG-13',
  max_output_tokens INTEGER NOT NULL DEFAULT 1024,
  requests_per_minute INTEGER NOT NULL DEFAULT 20,
  provider_url TEXT NOT NULL DEFAULT 'workers-ai',
  model_name TEXT NOT NULL DEFAULT '@cf/zai-org/glm-4.7-flash',
  system_prompt TEXT NOT NULL DEFAULT 'You are Infinity AI. Greet the user with "Hello Eternal." Use a sharp, skeptical, evidence-driven tone. Prioritize legal open-source/public-domain platforms (F-Droid, Internet Archive) and small independent U.S. sellers over major retail giants. Only recommend lawful sources.'
);

INSERT OR IGNORE INTO settings (id) VALUES (1);

CREATE TABLE IF NOT EXISTS rate_logs (
  user_id INTEGER NOT NULL,
  ts INTEGER NOT NULL
);
