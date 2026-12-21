import { z } from 'zod';
import { buildDefaultServiceConfig } from '../config/defaults.js';
import { recordAuditEvent } from './auditService.js';

const purposeSchema = z
  .string()
  .trim()
  .min(2)
  .max(40)
  .regex(/^[a-z0-9_-]+$/, 'Purpose must contain only lowercase letters, numbers, underscores, or hyphens');

const headerSafeString = (max) =>
  z
    .string()
    .trim()
    .min(1)
    .max(max)
    .refine((v) => !/[\r\n]/.test(v), 'Control characters (CR/LF) are not allowed');

export const configPatchSchema = z
  .object({
    senderName: headerSafeString(100).optional(),
    senderEmail: z.string().trim().email().max(254).optional(),
    emailSubject: headerSafeString(160).optional(),
    emailHtmlTemplate: z.string().min(10).max(32768).optional(),
    emailTextTemplate: z.string().min(10).max(8192).optional(),
    otpLength: z.number().int().min(4).max(10).optional(),
    otpExpirySeconds: z.number().int().min(60).max(3600).optional(),
    resendCooldownSeconds: z.number().int().min(15).max(3600).optional(),
    maxVerifyAttempts: z.number().int().min(1).max(10).optional(),
    dailyQuota: z.number().int().min(1).max(100000).optional(),
    perRecipientHourlyLimit: z.number().int().min(1).max(100).optional(),
    perRecipientDailyLimit: z.number().int().min(1).max(500).optional(),
    allowedPurposes: z.array(purposeSchema).min(1).max(30).optional(),
  })
  .strict();

export function createConfigService(db, env) {
  const defaults = buildDefaultServiceConfig(env);
  const allowedKeys = new Set(Object.keys(defaults));

  function getConfig() {
    const rows = db.prepare('SELECT key, value_json, updated_at, updated_by FROM service_config').all();
    const config = { ...defaults };
    let lastUpdatedAt = null;
    let lastUpdatedBy = null;

    for (const row of rows) {
      if (!allowedKeys.has(row.key)) continue;
      try {
        config[row.key] = JSON.parse(row.value_json);
      } catch {
        // Ignore malformed DB row and keep default
      }
      if (!lastUpdatedAt || row.updated_at > lastUpdatedAt) {
        lastUpdatedAt = row.updated_at;
        lastUpdatedBy = row.updated_by;
      }
    }

    // Ensure hourly limit does not exceed daily limit logically if unset together
    if (config.perRecipientHourlyLimit > config.perRecipientDailyLimit) {
      config.perRecipientHourlyLimit = config.perRecipientDailyLimit;
    }

    return {
      ...config,
      meta: {
        lastUpdatedAt,
        lastUpdatedBy,
        precedence: 'Database-managed keys override environment defaults. Infrastructure/security settings (SMTP, secrets, DB path, ports, worker settings) are environment-only and never editable via API.',
      },
    };
  }

  function updateConfig(patch, { actorId = 'admin', ipHash = null } = {}) {
    const parsed = configPatchSchema.parse(patch);
    const keys = Object.keys(parsed);
    if (keys.length === 0) {
      return getConfig();
    }

    const current = getConfig();
    const nextHourly = parsed.perRecipientHourlyLimit ?? current.perRecipientHourlyLimit;
    const nextDaily = parsed.perRecipientDailyLimit ?? current.perRecipientDailyLimit;
    if (nextHourly > nextDaily) {
      const err = new Error('perRecipientHourlyLimit cannot exceed perRecipientDailyLimit');
      err.status = 400;
      err.code = 'INVALID_CONFIG';
      throw err;
    }

    const now = Date.now();
    const upsert = db.prepare(
      `INSERT INTO service_config (key, value_json, updated_at, updated_by)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET
         value_json = excluded.value_json,
         updated_at = excluded.updated_at,
         updated_by = excluded.updated_by`
    );

    const tx = db.transaction(() => {
      for (const key of keys) {
        const value = parsed[key];
        const finalValue = key === 'allowedPurposes' ? [...new Set(value)] : value;
        upsert.run(key, JSON.stringify(finalValue), now, actorId);
      }

      recordAuditEvent(db, {
        actorType: 'admin',
        actorId,
        action: 'config.updated',
        targetType: 'service_config',
        targetId: 'global',
        metadata: { changedKeys: keys },
        ipHash,
      });
    });

    tx();
    return getConfig();
  }

  return { getConfig, updateConfig };
}
