import express from 'express';

export function createHealthRouter() {
  const router = express.Router();

  router.get('/health', (_req, res) => {
    // Minimal response: no secrets, versions, paths, or infrastructure details
    res.status(200).json({
      success: true,
      status: 'ok',
    });
  });

  return router;
}
