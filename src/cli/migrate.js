import { loadEnv } from '../config/env.js';
import { checkDatabaseIntegrity, openDatabase } from '../db/index.js';
import { runMigrations } from '../db/migrate.js';

const env = loadEnv();
const db = openDatabase(env.databasePath);
const applied = runMigrations(db);
const integrity = process.argv.includes('--integrity-check') ? checkDatabaseIntegrity(db) : null;
console.log(JSON.stringify({ success: true, applied, ...(integrity ? { integrity } : {}) }));
db.close();
if (integrity && !integrity.ok) {
  process.exit(1);
}
