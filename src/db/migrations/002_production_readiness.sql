-- Valtry Migration 002: Production Readiness
-- Adds:
--   1. OTP generation versioning & activation lifecycle on otp_requests
--   2. Email job ownership lease expiry, superseded status, encrypted payloads, failure categories, timing metrics, correlation ID
--   3. Persistent admin authentication failure tracking & lockout
--   4. Worker heartbeat / health tracking
--   5. Additional indexes for queue recovery, stale-job cancellation, and concurrency safety

-- 1. Extend otp_requests (safe ALTER TABLE preserving existing rows)
ALTER TABLE otp_requests ADD COLUMN generation INTEGER NOT NULL DEFAULT 1;
ALTER TABLE otp_requests ADD COLUMN hash_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE otp_requests ADD COLUMN otp_expiry_seconds INTEGER NOT NULL DEFAULT 300;
ALTER TABLE otp_requests ADD COLUMN activated_at INTEGER;
ALTER TABLE otp_requests ADD COLUMN max_queue_expires_at INTEGER;
ALTER TABLE otp_requests ADD COLUMN correlation_id TEXT;

-- Backfill max_queue_expires_at for existing rows so legacy OTPs remain bounded
UPDATE otp_requests
SET max_queue_expires_at = expires_at,
    activated_at = COALESCE(activated_at, last_sent_at)
WHERE max_queue_expires_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_otp_requests_client_email_purpose_status
  ON otp_requests(client_id, email_hash, purpose, status);

-- 2. Recreate email_jobs to support 'superseded' status and new columns safely
CREATE TABLE email_jobs_new (
  id TEXT PRIMARY KEY,
  otp_request_id TEXT NOT NULL,
  otp_generation INTEGER NOT NULL DEFAULT 1,
  client_id TEXT NOT NULL,
  recipient_email TEXT NOT NULL,
  sender_name TEXT NOT NULL,
  sender_email TEXT NOT NULL,
  subject TEXT NOT NULL,
  html_body TEXT NOT NULL DEFAULT '',
  text_body TEXT NOT NULL DEFAULT '',
  html_body_enc TEXT,
  text_body_enc TEXT,
  payload_enc_version INTEGER,
  payload_cleared_at INTEGER,
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'processing', 'accepted_by_local_smtp', 'retry_scheduled', 'failed', 'superseded')),
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  next_run_at INTEGER NOT NULL,
  locked_at INTEGER,
  locked_by TEXT,
  lease_expires_at INTEGER,
  smtp_message_id TEXT,
  smtp_response TEXT,
  failure_category TEXT,
  last_error TEXT,
  correlation_id TEXT,
  queue_wait_ms INTEGER,
  processing_ms INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  completed_at INTEGER,
  FOREIGN KEY (otp_request_id) REFERENCES otp_requests(id) ON DELETE CASCADE,
  FOREIGN KEY (client_id) REFERENCES api_clients(id) ON DELETE CASCADE
);

INSERT INTO email_jobs_new (
  id, otp_request_id, otp_generation, client_id, recipient_email,
  sender_name, sender_email, subject, html_body, text_body,
  html_body_enc, text_body_enc, payload_enc_version, payload_cleared_at,
  status, attempts, max_attempts, next_run_at, locked_at, locked_by,
  lease_expires_at, smtp_message_id, smtp_response, failure_category,
  last_error, correlation_id, queue_wait_ms, processing_ms,
  created_at, updated_at, completed_at
)
SELECT
  id, otp_request_id, 1, client_id, recipient_email,
  sender_name, sender_email, subject, html_body, text_body,
  NULL, NULL, NULL, NULL,
  status, attempts, max_attempts, next_run_at, locked_at, locked_by,
  NULL, smtp_message_id, smtp_response, NULL,
  last_error, NULL, NULL, NULL,
  created_at, updated_at, completed_at
FROM email_jobs;

DROP TABLE email_jobs;
ALTER TABLE email_jobs_new RENAME TO email_jobs;

CREATE INDEX IF NOT EXISTS idx_email_jobs_status_next_run
  ON email_jobs(status, next_run_at, created_at);
CREATE INDEX IF NOT EXISTS idx_email_jobs_processing_lease
  ON email_jobs(status, lease_expires_at);
CREATE INDEX IF NOT EXISTS idx_email_jobs_otp_request
  ON email_jobs(otp_request_id);
CREATE INDEX IF NOT EXISTS idx_email_jobs_otp_gen
  ON email_jobs(otp_request_id, otp_generation);
CREATE INDEX IF NOT EXISTS idx_email_jobs_created
  ON email_jobs(created_at DESC);

-- 3. Persistent admin authentication failure tracking and lockout
CREATE TABLE IF NOT EXISTS admin_auth_failures (
  ip_hash TEXT PRIMARY KEY,
  failed_count INTEGER NOT NULL DEFAULT 0,
  first_failed_at INTEGER NOT NULL,
  last_failed_at INTEGER NOT NULL,
  locked_until INTEGER,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_admin_auth_failures_locked
  ON admin_auth_failures(locked_until);

-- 4. Worker heartbeat & health tracking
CREATE TABLE IF NOT EXISTS worker_heartbeats (
  worker_id TEXT PRIMARY KEY,
  started_at INTEGER NOT NULL,
  last_heartbeat_at INTEGER NOT NULL,
  processed_count INTEGER NOT NULL DEFAULT 0,
  failed_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'stopping', 'stopped', 'error')),
  last_error TEXT
);

CREATE INDEX IF NOT EXISTS idx_worker_heartbeats_last
  ON worker_heartbeats(last_heartbeat_at DESC);
