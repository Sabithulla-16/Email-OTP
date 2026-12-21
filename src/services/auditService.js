import { generateOpaqueId } from './crypto.js';

export function recordAuditEvent(
  db,
  { actorType, actorId, action, targetType = null, targetId = null, metadata = null, ipHash = null }
) {
  db.prepare(
    `INSERT INTO audit_events
      (id, actor_type, actor_id, action, target_type, target_id, metadata_json, ip_hash, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    generateOpaqueId(12),
    actorType,
    actorId,
    action,
    targetType,
    targetId,
    metadata ? JSON.stringify(metadata) : null,
    ipHash,
    Date.now()
  );
}
