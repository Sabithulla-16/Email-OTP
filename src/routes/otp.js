import express from 'express';
import { z } from 'zod';
import { requireClientAuth } from '../middleware/auth.js';

const sendSchema = z
  .object({
    email: z.string().trim().email().max(254),
    purpose: z
      .string()
      .trim()
      .min(2)
      .max(40)
      .regex(/^[a-z0-9_-]+$/i, 'Invalid purpose format'),
  })
  .strict();

const verifySchema = z
  .object({
    requestId: z.string().trim().min(10).max(128),
    code: z
      .string()
      .trim()
      .regex(/^\d{4,10}$/, 'Code must be numeric'),
  })
  .strict();

const resendSchema = z
  .object({
    requestId: z.string().trim().min(10).max(128),
  })
  .strict();

export function createOtpRouter(db, env, otpService) {
  const router = express.Router();
  router.use(requireClientAuth(db, env));

  router.post('/send', (req, res, next) => {
    try {
      const payload = sendSchema.parse(req.body);
      const result = otpService.sendOtp({
        client: req.client,
        email: payload.email,
        purpose: payload.purpose,
        ip: req.clientIp,
        correlationId: req.requestId,
      });
      res.status(202).json(result);
    } catch (err) {
      next(err);
    }
  });

  router.post('/verify', (req, res, next) => {
    try {
      const payload = verifySchema.parse(req.body);
      const result = otpService.verifyOtp({
        client: req.client,
        requestId: payload.requestId,
        code: payload.code,
        ip: req.clientIp,
        correlationId: req.requestId,
      });
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  router.post('/resend', (req, res, next) => {
    try {
      const payload = resendSchema.parse(req.body);
      const result = otpService.resendOtp({
        client: req.client,
        requestId: payload.requestId,
        ip: req.clientIp,
        correlationId: req.requestId,
      });
      res.status(202).json(result);
    } catch (err) {
      next(err);
    }
  });

  return router;
}
