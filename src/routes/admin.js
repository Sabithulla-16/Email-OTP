import express from 'express';
import { z } from 'zod';
import { requireAdminAuth } from '../middleware/auth.js';
import {
  generateApiKey,
  generateOpaqueId,
  getApiKeyPrefix,
  hashApiKey,
  hashIdentifier,
} from '../services/crypto.js';
import { recordAuditEvent } from '../services/auditService.js';
import { getUtcDayKey } from '../services/rateLimiter.js';

const createClientSchema = z
  .object({
    name: z.string().trim().min(2).max(80),
    dailyLimitOverride: z.number().int().min(1).max(100000).nullable().optional(),
  })
  .strict();

export function createAdminRouter(db, env, configService, { nowFn = () => Date.now() } = {}) {
  const router = express.Router();
  router.use(requireAdminAuth(env, db, { nowFn }));

  function ipHashFromReq(req) {
    return req.clientIp ? hashIdentifier(env.otpPepper, 'ip', req.clientIp) : null;
  }

  router.get('/config', (_req, res) => {
    res.status(200).json({
      success: true,
      config: configService.getConfig(),
    });
  });

  router.patch('/config', (req, res, next) => {
    try {
      const updated = configService.updateConfig(req.body, {
        actorId: req.admin.id,
        ipHash: ipHashFromReq(req),
      });
      res.status(200).json({
        success: true,
        config: updated,
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/clients', (req, res, next) => {
    try {
      const payload = createClientSchema.parse(req.body);
      const id = generateOpaqueId(12);
      const apiKey = generateApiKey('vlt_live_');
      const keyPrefix = getApiKeyPrefix(apiKey);
      const keyHash = hashApiKey(env.otpPepper, apiKey);
      const now = Date.now();

      const tx = db.transaction(() => {
        db.prepare(
          `INSERT INTO api_clients
            (id, name, key_prefix, key_hash, status, daily_limit_override, created_at, updated_at)
           VALUES (?, ?, ?, ?, 'active', ?, ?, ?)`
        ).run(id, payload.name, keyPrefix, keyHash, payload.dailyLimitOverride ?? null, now, now);

        recordAuditEvent(db, {
          actorType: 'admin',
          actorId: req.admin.id,
          action: 'client.created',
          targetType: 'api_client',
          targetId: id,
          metadata: { name: payload.name, dailyLimitOverride: payload.dailyLimitOverride ?? null },
          ipHash: ipHashFromReq(req),
        });
      });
      tx();

      // Return plaintext apiKey ONCE on creation
      res.status(201).json({
        success: true,
        client: {
          id,
          name: payload.name,
          keyPrefix,
          status: 'active',
          dailyLimitOverride: payload.dailyLimitOverride ?? null,
          createdAt: now,
        },
        apiKey,
      });
    } catch (err) {
      next(err);
    }
  });

  router.get('/clients', (_req, res) => {
    const rows = db
      .prepare(
        `SELECT id, name, key_prefix, status, daily_limit_override, created_at, updated_at, last_used_at, rotated_at
         FROM api_clients
         ORDER BY created_at DESC`
      )
      .all();

    res.status(200).json({
      success: true,
      clients: rows.map((r) => ({
        id: r.id,
        name: r.name,
        keyPrefix: r.key_prefix,
        status: r.status,
        dailyLimitOverride: r.daily_limit_override,
        createdAt: r.created_at,
        updatedAt: r.updated_at,
        lastUsedAt: r.last_used_at,
        rotatedAt: r.rotated_at,
      })),
    });
  });

  router.post('/clients/:id/rotate-key', (req, res, next) => {
    try {
      const clientId = req.params.id;
      const existing = db.prepare('SELECT id, name, status FROM api_clients WHERE id = ?').get(clientId);
      if (!existing) {
        return res.status(404).json({
          success: false,
          error: { code: 'CLIENT_NOT_FOUND', message: 'API client not found' },
        });
      }

      const newApiKey = generateApiKey('vlt_live_');
      const newPrefix = getApiKeyPrefix(newApiKey);
      const newHash = hashApiKey(env.otpPepper, newApiKey);
      const now = Date.now();

      const tx = db.transaction(() => {
        db.prepare(
          `UPDATE api_clients
           SET key_prefix = ?, key_hash = ?, rotated_at = ?, updated_at = ?
           WHERE id = ?`
        ).run(newPrefix, newHash, now, now, clientId);

        recordAuditEvent(db, {
          actorType: 'admin',
          actorId: req.admin.id,
          action: 'client.key_rotated',
          targetType: 'api_client',
          targetId: clientId,
          metadata: { newPrefix },
          ipHash: ipHashFromReq(req),
        });
      });
      tx();

      return res.status(200).json({
        success: true,
        client: {
          id: existing.id,
          name: existing.name,
          keyPrefix: newPrefix,
          status: existing.status,
          rotatedAt: now,
        },
        apiKey: newApiKey,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/usage', (req, res) => {
    const requestedDay =
      typeof req.query.day === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(req.query.day)
        ? req.query.day
        : getUtcDayKey();

    const rows = db
      .prepare(
        `SELECT scope, scope_key, metric, count
         FROM usage_counters
         WHERE day = ?
         ORDER BY scope ASC, scope_key ASC, metric ASC`
      )
      .all(requestedDay);

    const queueRows = db
      .prepare('SELECT status, COUNT(*) AS cnt FROM email_jobs GROUP BY status')
      .all();

    const queueSummary = {
      queued: 0,
      processing: 0,
      accepted_by_local_smtp: 0,
      retry_scheduled: 0,
      failed: 0,
      superseded: 0,
    };
    for (const r of queueRows) {
      queueSummary[r.status] = r.cnt;
    }

    const globalMetrics = {};
    const byClient = {};

    for (const r of rows) {
      if (r.scope === 'global') {
        globalMetrics[r.metric] = r.count;
      } else if (r.scope === 'client') {
        if (!byClient[r.scope_key]) byClient[r.scope_key] = {};
        byClient[r.scope_key][r.metric] = r.count;
      }
    }

    const config = configService.getConfig();

    res.status(200).json({
      success: true,
      day: requestedDay,
      dailyQuota: config.dailyQuota,
      global: globalMetrics,
      byClient,
      queue: queueSummary,
      note: 'accepted_by_local_smtp indicates local Postfix acceptance only, not confirmed inbox delivery.',
    });
  });

  router.get('/metrics', (req, res) => {
    const requestedDay =
      typeof req.query.day === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(req.query.day)
        ? req.query.day
        : getUtcDayKey(nowFn());

    const counterRows = db
      .prepare(
        `SELECT metric, count FROM usage_counters
         WHERE day = ? AND scope = 'global' AND scope_key = 'all'`
      )
      .all(requestedDay);
    const counters = {};
    for (const r of counterRows) {
      counters[r.metric] = r.count;
    }

    const queueRows = db
      .prepare('SELECT status, COUNT(*) AS cnt FROM email_jobs GROUP BY status')
      .all();
    const queue = {
      queued: 0,
      processing: 0,
      retry_scheduled: 0,
      accepted_by_local_smtp: 0,
      failed: 0,
      superseded: 0,
    };
    for (const r of queueRows) {
      queue[r.status] = r.cnt;
    }

    const timingRow = db
      .prepare(
        `SELECT
           AVG(queue_wait_ms) AS avg_queue_wait_ms,
           AVG(processing_ms) AS avg_processing_ms
         FROM email_jobs
         WHERE queue_wait_ms IS NOT NULL OR processing_ms IS NOT NULL`
      )
      .get();

    const accepted = counters.email_accepted_local_smtp || 0;
    const failed = counters.email_failed || 0;
    const smtpTotal = accepted + failed;
    const smtpSuccessRate = smtpTotal > 0 ? Number((accepted / smtpTotal).toFixed(4)) : null;
    const smtpFailureRate = smtpTotal > 0 ? Number((failed / smtpTotal).toFixed(4)) : null;

    const now = nowFn();
    const staleThresholdMs = Math.max(30000, env.workerPollIntervalMs * 10);
    const workerRows = db
      .prepare(
        `SELECT worker_id, started_at, last_heartbeat_at, processed_count, failed_count, status, last_error
         FROM worker_heartbeats
         ORDER BY last_heartbeat_at DESC
         LIMIT 20`
      )
      .all();

    const workers = workerRows.map((w) => ({
      workerId: w.worker_id,
      status: w.status === 'running' && now - w.last_heartbeat_at > staleThresholdMs ? 'stale' : w.status,
      startedAt: w.started_at,
      lastHeartbeatAt: w.last_heartbeat_at,
      processedCount: w.processed_count,
      failedCount: w.failed_count,
      lastError: w.last_error,
    }));

    let dbHealthy = false;
    try {
      db.prepare('SELECT 1 AS ok').get();
      dbHealthy = true;
    } catch {
      dbHealthy = false;
    }

    res.status(200).json({
      success: true,
      day: requestedDay,
      otp: {
        totalRequests: counters.otp_requests_total || counters.otp_email_queued || 0,
        verified: counters.otp_verified || 0,
        verifyFailed: counters.otp_verify_failed || 0,
        resends: counters.otp_resends || 0,
      },
      queue: {
        depth: queue.queued + queue.retry_scheduled,
        ...queue,
      },
      smtp: {
        accepted,
        failed,
        retried: counters.email_retried || 0,
        superseded: counters.email_superseded || 0,
        successRate: smtpSuccessRate,
        failureRate: smtpFailureRate,
        avgQueueWaitMs: timingRow?.avg_queue_wait_ms ? Math.round(timingRow.avg_queue_wait_ms) : null,
        avgProcessingMs: timingRow?.avg_processing_ms ? Math.round(timingRow.avg_processing_ms) : null,
      },
      workers,
      database: {
        healthy: dbHealthy,
      },
    });
  });

  router.get('/email-jobs', (req, res) => {
    const allowedStatuses = new Set([
      'queued',
      'processing',
      'accepted_by_local_smtp',
      'retry_scheduled',
      'failed',
      'superseded',
    ]);
    const statusFilter =
      typeof req.query.status === 'string' && allowedStatuses.has(req.query.status)
        ? req.query.status
        : null;
    const rawLimit = Number.parseInt(String(req.query.limit || '50'), 10);
    const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(1, rawLimit), 200) : 50;

    const query = statusFilter
      ? db
          .prepare(
            `SELECT id, otp_request_id, otp_generation, client_id, recipient_email, sender_name,
                    sender_email, subject, status, attempts, max_attempts, next_run_at,
                    smtp_message_id, smtp_response, failure_category, last_error, correlation_id,
                    queue_wait_ms, processing_ms, payload_cleared_at, created_at, updated_at, completed_at
             FROM email_jobs
             WHERE status = ?
             ORDER BY created_at DESC
             LIMIT ?`
          )
          .all(statusFilter, limit)
      : db
          .prepare(
            `SELECT id, otp_request_id, otp_generation, client_id, recipient_email, sender_name,
                    sender_email, subject, status, attempts, max_attempts, next_run_at,
                    smtp_message_id, smtp_response, failure_category, last_error, correlation_id,
                    queue_wait_ms, processing_ms, payload_cleared_at, created_at, updated_at, completed_at
             FROM email_jobs
             ORDER BY created_at DESC
             LIMIT ?`
          )
          .all(limit);

    res.status(200).json({
      success: true,
      jobs: query.map((job) => ({
        id: job.id,
        otpRequestId: job.otp_request_id,
        otpGeneration: job.otp_generation,
        clientId: job.client_id,
        recipientEmail: job.recipient_email,
        subject: job.subject,
        status: job.status,
        attempts: job.attempts,
        maxAttempts: job.max_attempts,
        nextRunAt: job.next_run_at,
        smtpMessageId: job.smtp_message_id,
        smtpResponse: job.smtp_response,
        failureCategory: job.failure_category,
        lastError: job.last_error,
        correlationId: job.correlation_id,
        queueWaitMs: job.queue_wait_ms,
        processingMs: job.processing_ms,
        payloadClearedAt: job.payload_cleared_at,
        createdAt: job.created_at,
        updatedAt: job.updated_at,
        completedAt: job.completed_at,
      })),
    });
  });

  router.get('/email-jobs/:id', (req, res) => {
    const job = db
      .prepare(
        `SELECT id, otp_request_id, otp_generation, client_id, recipient_email, sender_name, sender_email,
                subject, status, attempts, max_attempts, next_run_at, smtp_message_id,
                smtp_response, failure_category, last_error, correlation_id,
                queue_wait_ms, processing_ms, payload_cleared_at, created_at, updated_at, completed_at
         FROM email_jobs
         WHERE id = ?`
      )
      .get(req.params.id);

    if (!job) {
      return res.status(404).json({
        success: false,
        error: { code: 'JOB_NOT_FOUND', message: 'Email job not found' },
      });
    }

    return res.status(200).json({
      success: true,
      job: {
        id: job.id,
        otpRequestId: job.otp_request_id,
        otpGeneration: job.otp_generation,
        clientId: job.client_id,
        recipientEmail: job.recipient_email,
        senderName: job.sender_name,
        senderEmail: job.sender_email,
        subject: job.subject,
        status: job.status,
        attempts: job.attempts,
        maxAttempts: job.max_attempts,
        nextRunAt: job.next_run_at,
        smtpMessageId: job.smtp_message_id,
        smtpResponse: job.smtp_response,
        failureCategory: job.failure_category,
        lastError: job.last_error,
        correlationId: job.correlation_id,
        queueWaitMs: job.queue_wait_ms,
        processingMs: job.processing_ms,
        payloadClearedAt: job.payload_cleared_at,
        createdAt: job.created_at,
        updatedAt: job.updated_at,
        completedAt: job.completed_at,
      },
    });
  });

  return router;
}
