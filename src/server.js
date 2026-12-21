import { loadEnv } from './config/env.js';
import { openDatabase } from './db/index.js';
import { runMigrations } from './db/migrate.js';
import { createApp } from './app.js';
import { createLogger } from './middleware/requestContext.js';

const env = loadEnv();
const logger = createLogger(env.logLevel);
const db = openDatabase(env.databasePath);
const applied = runMigrations(db);

if (applied.length > 0) {
  logger.info('db_migrations_applied', { migrations: applied });
}

const { app } = createApp({ db, env, logger });

const server = app.listen(env.port, env.host, () => {
  logger.info('valtry_api_started', {
    host: env.host,
    port: env.port,
    mailTransport: env.mailTransport,
    nodeEnv: env.nodeEnv,
  });
});

server.requestTimeout = env.serverRequestTimeoutMs;
server.headersTimeout = Math.min(env.serverRequestTimeoutMs + 5000, 30000);
server.keepAliveTimeout = 5000;

function shutdown(signal) {
  logger.info('valtry_api_shutting_down', { signal });
  server.close(() => {
    try {
      db.close();
    } catch {
      // Ignore close error during shutdown
    }
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10000).unref();
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('unhandledRejection', (err) => {
  logger.error('valtry_api_unhandled_rejection', {
    errorMessage: err?.message || String(err),
  });
});
