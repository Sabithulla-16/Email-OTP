import express from 'express';
import helmet from 'helmet';
import { createConfigService } from './services/configService.js';
import { createOtpService } from './services/otpService.js';
import { createHealthRouter } from './routes/health.js';
import { createOtpRouter } from './routes/otp.js';
import { createAdminRouter } from './routes/admin.js';
import { errorHandler, notFoundHandler } from './middleware/errorHandler.js';
import { createLogger, requestContext } from './middleware/requestContext.js';

export function createApp({ db, env, nowFn = () => Date.now(), logger = createLogger(env.logLevel) }) {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', env.trustProxy);

  app.use(helmet());
  app.use(requestContext(logger));
  app.use(express.json({ limit: env.requestBodyLimit, strict: true }));

  const configService = createConfigService(db, env);
  const otpService = createOtpService(db, env, configService, { nowFn });

  app.use('/api/v1', createHealthRouter(db));
  app.use('/api/v1/otp', createOtpRouter(db, env, otpService));
  app.use('/api/v1/admin', createAdminRouter(db, env, configService, { nowFn }));

  app.use(notFoundHandler);
  app.use(errorHandler);

  return { app, configService, otpService };
}
