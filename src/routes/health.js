import express from 'express';

export function createHealthRouter(db = null) {
  const router = express.Router();

  router.get('/health', (_req, res) => {
    // Minimal response: no secrets, versions, paths, or infrastructure details
    res.status(200).json({
      success: true,
      status: 'ok',
    });
  });

  router.get('/health/ready', (_req, res) => {
    if (!db) {
      return res.status(200).json({ success: true, status: 'ready' });
    }
    try {
      db.prepare('SELECT 1 AS ok').get();
      return res.status(200).json({
        success: true,
        status: 'ready',
      });
    } catch {
      return res.status(503).json({
        success: false,
        status: 'not_ready',
      });
    }
  });

  return router;
}
