import { ZodError } from 'zod';

export function notFoundHandler(req, res) {
  res.status(404).json({
    success: false,
    error: {
      code: 'NOT_FOUND',
      message: 'Endpoint not found',
    },
  });
}

export function errorHandler(err, req, res, _next) {
  if (err instanceof ZodError) {
    return res.status(400).json({
      success: false,
      error: {
        code: 'VALIDATION_ERROR',
        message: 'Invalid request payload',
        details: err.issues.map((issue) => ({
          path: issue.path.join('.'),
          message: issue.message,
        })),
      },
    });
  }

  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({
      success: false,
      error: {
        code: 'INVALID_JSON',
        message: 'Request body must be valid JSON',
      },
    });
  }

  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({
      success: false,
      error: {
        code: 'PAYLOAD_TOO_LARGE',
        message: 'Request body exceeds maximum allowed size',
      },
    });
  }

  if (err && err.status && err.code) {
    if (err.retryAfterSeconds) {
      res.set('Retry-After', String(err.retryAfterSeconds));
    }
    const errorBody = {
      code: err.code,
      message: err.message,
    };
    if (err.attemptsRemaining !== undefined) {
      errorBody.attemptsRemaining = err.attemptsRemaining;
    }
    if (err.retryAfterSeconds !== undefined) {
      errorBody.retryAfterSeconds = err.retryAfterSeconds;
    }
    return res.status(err.status).json({
      success: false,
      error: errorBody,
    });
  }

  // Log only safe metadata (never request body, headers, or OTP values)
  if (req.logger) {
    req.logger.error('Unhandled request error', {
      requestId: req.requestId,
      method: req.method,
      path: req.path,
      errorName: err?.name || 'Error',
      errorMessage: err?.message || 'Internal error',
    });
  }

  return res.status(500).json({
    success: false,
    error: {
      code: 'INTERNAL_ERROR',
      message: 'An unexpected error occurred',
    },
  });
}
