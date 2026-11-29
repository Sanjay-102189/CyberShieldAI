import type { Request, Response } from 'express';
import { isDatabaseReady } from '../config/database.js';

export function getHealth(_req: Request, res: Response): void {
  res.status(200).json({
    success: true,
    data: {
      status: 'ok',
      service: 'cybershield-ai-backend',
      timestamp: new Date().toISOString(),
    },
  });
}

export function createReadinessHandler(
  checkDbReady: () => boolean = isDatabaseReady,
) {
  return (_req: Request, res: Response): void => {
    if (!checkDbReady()) {
      res.status(503).json({
        success: false,
        error: {
          code: 'SRV_002',
          message: 'Service unavailable',
        },
      });
      return;
    }

    res.status(200).json({
      success: true,
      data: {
        status: 'ready',
        database: 'connected',
        timestamp: new Date().toISOString(),
      },
    });
  };
}
