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

export function createAdminRouter(db, env, configService) {
  const router = express.Router();
  router.use(requireAdminAuth(env));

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

  router.get('/email-jobs/:id', (req, res) => {
    const job = db
      .prepare(
        `SELECT id, otp_request_id, client_id, recipient_email, sender_name, sender_email,
                subject, status, attempts, max_attempts, next_run_at, smtp_message_id,
                smtp_response, last_error, created_at, updated_at, completed_at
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
        lastError: job.last_error,
        createdAt: job.created_at,
        updatedAt: job.updated_at,
        completedAt: job.completed_at,
      },
    });
  });

  return router;
}
