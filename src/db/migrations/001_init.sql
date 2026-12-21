-- Valtry Initial Schema (SQLite)

CREATE TABLE IF NOT EXISTS api_clients (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  daily_limit_override INTEGER CHECK (daily_limit_override IS NULL OR daily_limit_override > 0),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  last_used_at INTEGER,
  rotated_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_api_clients_status ON api_clients(status);

CREATE TABLE IF NOT EXISTS otp_requests (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  email TEXT NOT NULL,
  email_hash TEXT NOT NULL,
  purpose TEXT NOT NULL,
  otp_hash TEXT NOT NULL,
  otp_length INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL,
  resend_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'expired', 'exhausted', 'superseded')),
  requester_ip_hash TEXT,
  expires_at INTEGER NOT NULL,
  last_sent_at INTEGER NOT NULL,
  verified_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  FOREIGN KEY (client_id) REFERENCES api_clients(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_otp_requests_email_hash_created ON otp_requests(email_hash, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_otp_requests_status_expires ON otp_requests(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_otp_requests_client_created ON otp_requests(client_id, created_at DESC);

CREATE TABLE IF NOT EXISTS email_jobs (
  id TEXT PRIMARY KEY,
  otp_request_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  recipient_email TEXT NOT NULL,
  sender_name TEXT NOT NULL,
  sender_email TEXT NOT NULL,
  subject TEXT NOT NULL,
  html_body TEXT NOT NULL,
  text_body TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'processing', 'accepted_by_local_smtp', 'retry_scheduled', 'failed')),
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  next_run_at INTEGER NOT NULL,
  locked_at INTEGER,
  locked_by TEXT,
  smtp_message_id TEXT,
  smtp_response TEXT,
  last_error TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  completed_at INTEGER,
  FOREIGN KEY (otp_request_id) REFERENCES otp_requests(id) ON DELETE CASCADE,
  FOREIGN KEY (client_id) REFERENCES api_clients(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_email_jobs_status_next_run ON email_jobs(status, next_run_at);
CREATE INDEX IF NOT EXISTS idx_email_jobs_otp_request ON email_jobs(otp_request_id);
CREATE INDEX IF NOT EXISTS idx_email_jobs_created ON email_jobs(created_at DESC);

CREATE TABLE IF NOT EXISTS service_config (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  updated_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS usage_counters (
  day TEXT NOT NULL,
  scope TEXT NOT NULL,
  scope_key TEXT NOT NULL,
  metric TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (day, scope, scope_key, metric)
);

CREATE INDEX IF NOT EXISTS idx_usage_counters_day ON usage_counters(day);

CREATE TABLE IF NOT EXISTS rate_limit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  bucket TEXT NOT NULL,
  key_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limit_events_lookup ON rate_limit_events(bucket, key_hash, created_at);

CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('admin', 'system', 'client')),
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT,
  target_id TEXT,
  metadata_json TEXT,
  ip_hash TEXT,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_created ON audit_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_action ON audit_events(action);
