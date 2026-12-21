import fs from 'node:fs';
import path from 'node:path';
import Database from 'better-sqlite3';

function enforceRestrictivePermissions(filePath) {
  if (!filePath || filePath === ':memory:') return;
  try {
    if (fs.existsSync(filePath)) {
      fs.chmodSync(filePath, 0o600);
    }
  } catch {
    // Best-effort on filesystems/OSes (e.g. Windows) that do not support POSIX chmod bits
  }
}

export function checkDatabaseIntegrity(db) {
  try {
    const rows = db.pragma('integrity_check');
    const ok = Array.isArray(rows) && rows.length === 1 && rows[0].integrity_check === 'ok';
    return { ok, result: ok ? 'ok' : rows };
  } catch (err) {
    return { ok: false, result: err?.message || 'integrity_check_failed' };
  }
}

export function openDatabase(databasePath) {
  if (databasePath !== ':memory:') {
    const dir = path.dirname(databasePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
  }

  const db = new Database(databasePath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.pragma('busy_timeout = 5000');
  db.pragma('synchronous = NORMAL');
  db.pragma('temp_store = MEMORY');
  db.pragma('cache_size = -16000'); // ~16 MB cache, suitable for 1 GB VM

  enforceRestrictivePermissions(databasePath);
  enforceRestrictivePermissions(`${databasePath}-wal`);
  enforceRestrictivePermissions(`${databasePath}-shm`);

  return db;
}
