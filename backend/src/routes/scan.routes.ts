import {
  Router,
  type NextFunction,
  type Request,
  type Response,
} from 'express';
import rateLimit from 'express-rate-limit';
import type { Model } from 'mongoose';
import multer from 'multer';
import { MAX_FILE_BYTES } from '../domain/threat/fileAnalyzer.js';
import {
  createScanController,
  listScansQuerySchema,
  messageScanBodySchema,
  scanIdParamsSchema,
  scanUrlBodySchema,
} from '../controllers/scan.controller.js';
import { createRequireActiveAccount } from '../middleware/accountAuth.middleware.js';
import {
  createAuthMiddleware,
  requireVerifiedEmail,
  type VerifyIdTokenFn,
} from '../middleware/auth.middleware.js';
import {
  validateBody,
  validateParams,
  validateQuery,
} from '../middleware/validate.middleware.js';
import { UserModel, type UserDocument } from '../models/user.model.js';
import type { AIExplanationService } from '../services/ai/aiExplanation.service.js';
import type { ScanApplicationService } from '../services/threat/scanApplication.service.js';
import { AppError } from '../utils/appError.js';

export const SCAN_URL_RATE_LIMIT_WINDOW_MS = 60_000;
export const SCAN_URL_RATE_LIMIT_MAX = 5;
export const BULK_DELETE_RATE_LIMIT_WINDOW_MS = 300_000;
export const BULK_DELETE_RATE_LIMIT_MAX = 2;
export const AI_EXPLAIN_RATE_LIMIT_WINDOW_MS = 60_000;
export const AI_EXPLAIN_RATE_LIMIT_MAX = 5;
/**
 * Per-process limit on concurrent in-flight file scans (not a distributed
 * cluster-wide limit across multiple backend instances).
 */
export const MAX_IN_FLIGHT_FILE_SCANS = 4;
export const MAX_MULTIPART_OVERHEAD_BYTES = 64 * 1024;

export interface ScanRouterOptions {
  verifyTokenFn?: VerifyIdTokenFn;
  userModel?: Model<UserDocument>;
  scanApplicationService: Pick<
    ScanApplicationService,
    | 'executeAndPersistUrlScan'
    | 'executeAndPersistMessageScan'
    | 'listScans'
    | 'getScanDetails'
    | 'deleteScan'
    | 'deleteAllScans'
  > &
    Partial<
      Pick<
        ScanApplicationService,
        'saveAIExplanation' | 'executeAndPersistFileScan'
      >
    >;
  aiExplanationService?: Pick<AIExplanationService, 'explainScan'>;
  scanRateLimitWindowMs?: number;
  scanRateLimitMax?: number;
  bulkDeleteRateLimitWindowMs?: number;
  bulkDeleteRateLimitMax?: number;
  explainRateLimitWindowMs?: number;
  explainRateLimitMax?: number;
  maxConcurrentFileScans?: number;
}

export function validateScanRateLimitConfig(
  windowMs?: number,
  max?: number,
  defaults: { windowMs: number; max: number } = {
    windowMs: SCAN_URL_RATE_LIMIT_WINDOW_MS,
    max: SCAN_URL_RATE_LIMIT_MAX,
  },
): { windowMs: number; max: number } {
  const resolvedWindowMs = windowMs ?? defaults.windowMs;
  if (!Number.isInteger(resolvedWindowMs) || resolvedWindowMs <= 0) {
    throw new RangeError(
      'scanRateLimitWindowMs must be a positive finite integer',
    );
  }

  const resolvedMax = max ?? defaults.max;
  if (!Number.isInteger(resolvedMax) || resolvedMax <= 0) {
    throw new RangeError('scanRateLimitMax must be a positive finite integer');
  }

  return { windowMs: resolvedWindowMs, max: resolvedMax };
}

function createPerUserRateLimiter(config: {
  windowMs: number;
  max: number;
  message: string;
}) {
  const requireRateLimitIdentity = (
    req: Request,
    _res: Response,
    next: NextFunction,
  ): void => {
    const uid = req.account?.uid?.trim();
    if (!uid) {
      next(new AppError('AUTH_001', 'Authentication required', 401));
      return;
    }
    next();
  };

  /**
   * Process-local MemoryStore per-user rate limiter. Does not share quotas
   * across multiple backend instances in production.
   */
  const limiter = rateLimit({
    windowMs: config.windowMs,
    max: config.max,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) => {
      const uid = req.account?.uid?.trim();
      if (!uid) {
        throw new AppError('AUTH_001', 'Authentication required', 401);
      }
      return uid;
    },
    message: {
      success: false,
      error: {
        code: 'RATE_001',
        message: config.message,
      },
    },
  });

  return [requireRateLimitIdentity, limiter] as const;
}

export function createScanUrlRateLimiter(options?: {
  windowMs?: number;
  max?: number;
}) {
  const { windowMs, max } = validateScanRateLimitConfig(
    options?.windowMs,
    options?.max,
  );
  return createPerUserRateLimiter({
    windowMs,
    max,
    message: 'Too many URL scan requests, please try again later.',
  });
}

export function createBulkDeleteRateLimiter(options?: {
  windowMs?: number;
  max?: number;
}) {
  const { windowMs, max } = validateScanRateLimitConfig(
    options?.windowMs,
    options?.max,
    {
      windowMs: BULK_DELETE_RATE_LIMIT_WINDOW_MS,
      max: BULK_DELETE_RATE_LIMIT_MAX,
    },
  );
  return createPerUserRateLimiter({
    windowMs,
    max,
    message: 'Too many bulk scan deletion requests, please try again later.',
  });
}

export function createExplainRateLimiter(options?: {
  windowMs?: number;
  max?: number;
}) {
  const { windowMs, max } = validateScanRateLimitConfig(
    options?.windowMs,
    options?.max,
    {
      windowMs: AI_EXPLAIN_RATE_LIMIT_WINDOW_MS,
      max: AI_EXPLAIN_RATE_LIMIT_MAX,
    },
  );
  return createPerUserRateLimiter({
    windowMs,
    max,
    message: 'Too many AI explanation requests, please try again later.',
  });
}

export function createScanRouter(options: ScanRouterOptions): Router {
  const router = Router();
  const userModel = options.userModel ?? UserModel;
  const authenticate = createAuthMiddleware(options.verifyTokenFn);
  const requireActiveAccount = createRequireActiveAccount(userModel);
  const controller = createScanController(
    options.scanApplicationService,
    options.aiExplanationService,
  );
  const scanUrlRateLimiter = createScanUrlRateLimiter({
    windowMs: options.scanRateLimitWindowMs,
    max: options.scanRateLimitMax,
  });
  const bulkDeleteRateLimiter = createBulkDeleteRateLimiter({
    windowMs: options.bulkDeleteRateLimitWindowMs,
    max: options.bulkDeleteRateLimitMax,
  });
  const explainRateLimiter = createExplainRateLimiter({
    windowMs: options.explainRateLimitWindowMs,
    max: options.explainRateLimitMax,
  });

  const maxConcurrentFileScans =
    options.maxConcurrentFileScans ?? MAX_IN_FLIGHT_FILE_SCANS;
  if (!Number.isInteger(maxConcurrentFileScans) || maxConcurrentFileScans <= 0) {
    throw new RangeError(
      'maxConcurrentFileScans must be a positive finite integer',
    );
  }

  let inFlightFileScans = 0;
  const fileScanConcurrencyGuard = (
    _req: Request,
    res: Response,
    next: NextFunction,
  ): void => {
    if (inFlightFileScans >= maxConcurrentFileScans) {
      res.setHeader('Retry-After', '5');
      next(
        new AppError(
          'SRV_BUSY',
          'File scanning capacity reached, please retry shortly',
          503,
        ),
      );
      return;
    }

    inFlightFileScans += 1;
    let released = false;
    const release = (): void => {
      if (released) return;
      released = true;
      inFlightFileScans = Math.max(0, inFlightFileScans - 1);
    };

    res.once('finish', release);
    res.once('close', release);
    next();
  };

  const uploadSingleFile = multer({
    storage: multer.memoryStorage(),
    limits: {
      files: 1,
      fileSize: MAX_FILE_BYTES,
      fields: 2,
      fieldNameSize: 64,
      fieldSize: 1024,
      parts: 3,
      headerPairs: 50,
    },
  }).single('file');

  const multipartFileUpload = (
    req: Request,
    res: Response,
    next: NextFunction,
  ): void => {
    const rawContentLength = req.headers['content-length'];
    if (typeof rawContentLength === 'string') {
      const parsedLength = Number(rawContentLength);
      if (
        Number.isFinite(parsedLength) &&
        parsedLength > MAX_FILE_BYTES + MAX_MULTIPART_OVERHEAD_BYTES
      ) {
        next(
          new AppError(
            'PAYLOAD_TOO_LARGE',
            `Uploaded file exceeds maximum allowed size of ${MAX_FILE_BYTES} bytes`,
            413,
          ),
        );
        return;
      }
    }

    uploadSingleFile(req, res, (err: unknown) => {
      if (!err) {
        next();
        return;
      }
      if (err instanceof multer.MulterError) {
        if (err.code === 'LIMIT_FILE_SIZE') {
          next(
            new AppError(
              'PAYLOAD_TOO_LARGE',
              `Uploaded file exceeds maximum allowed size of ${MAX_FILE_BYTES} bytes`,
              413,
            ),
          );
          return;
        }
        next(new AppError('VAL_001', 'Invalid multipart upload request', 400));
        return;
      }
      next(new AppError('VAL_001', 'Malformed multipart upload request', 400));
    });
  };

  router.post(
    '/url',
    authenticate,
    requireVerifiedEmail,
    requireActiveAccount,
    ...scanUrlRateLimiter,
    validateBody(scanUrlBodySchema),
    controller.scanUrl,
  );

  router.post(
    '/message',
    authenticate,
    requireVerifiedEmail,
    requireActiveAccount,
    ...scanUrlRateLimiter,
    validateBody(messageScanBodySchema),
    controller.scanMessage,
  );

  router.post(
    '/file',
    authenticate,
    requireVerifiedEmail,
    requireActiveAccount,
    ...scanUrlRateLimiter,
    fileScanConcurrencyGuard,
    multipartFileUpload,
    controller.scanFile,
  );

  router.get(
    '/',
    authenticate,
    requireVerifiedEmail,
    requireActiveAccount,
    validateQuery(listScansQuerySchema),
    controller.listScans,
  );

  router.get(
    '/:scanId',
    authenticate,
    requireVerifiedEmail,
    requireActiveAccount,
    validateParams(scanIdParamsSchema),
    controller.getScanById,
  );

  router.post(
    '/:scanId/explain',
    authenticate,
    requireVerifiedEmail,
    requireActiveAccount,
    ...explainRateLimiter,
    validateParams(scanIdParamsSchema),
    controller.explainScanById,
  );

  router.delete(
    '/:scanId',
    authenticate,
    requireVerifiedEmail,
    requireActiveAccount,
    validateParams(scanIdParamsSchema),
    controller.deleteScanById,
  );

  router.delete(
    '/',
    authenticate,
    requireVerifiedEmail,
    requireActiveAccount,
    ...bulkDeleteRateLimiter,
    controller.deleteAllScans,
  );

  return router;
}
