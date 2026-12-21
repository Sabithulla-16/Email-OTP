import { loadEnv } from '../config/env.js';
import { openDatabase } from '../db/index.js';
import { runMigrations } from '../db/migrate.js';

const env = loadEnv();
const db = openDatabase(env.databasePath);
const applied = runMigrations(db);
console.log(JSON.stringify({ success: true, applied }));
db.close();
