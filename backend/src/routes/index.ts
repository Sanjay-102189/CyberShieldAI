import { Router } from 'express';
import type { Model } from 'mongoose';
import type { VerifyIdTokenFn } from '../middleware/auth.middleware.js';
import type { UserDocument } from '../models/user.model.js';
import type { AIExplanationService } from '../services/ai/aiExplanation.service.js';
import type { ScanApplicationService } from '../services/threat/scanApplication.service.js';
import { createHealthRouter } from './health.routes.js';
import { createScanRouter } from './scan.routes.js';
import { createUserRouter } from './user.routes.js';

export interface ApiRouterOptions {
  checkDbReady?: () => boolean;
  verifyTokenFn?: VerifyIdTokenFn;
  userModel?: Model<UserDocument>;
  scanApplicationService?: Pick<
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

export function createApiV1Router(options: ApiRouterOptions = {}): Router {
  const apiV1Router = Router();

  apiV1Router.use(createHealthRouter(options.checkDbReady));
  apiV1Router.use(
    '/users',
    createUserRouter({
      verifyTokenFn: options.verifyTokenFn,
      userModel: options.userModel,
    }),
  );

  if (options.scanApplicationService) {
    apiV1Router.use(
      '/scans',
      createScanRouter({
        verifyTokenFn: options.verifyTokenFn,
        userModel: options.userModel,
        scanApplicationService: options.scanApplicationService,
        aiExplanationService: options.aiExplanationService,
        scanRateLimitWindowMs: options.scanRateLimitWindowMs,
        scanRateLimitMax: options.scanRateLimitMax,
        bulkDeleteRateLimitWindowMs: options.bulkDeleteRateLimitWindowMs,
        bulkDeleteRateLimitMax: options.bulkDeleteRateLimitMax,
        explainRateLimitWindowMs: options.explainRateLimitWindowMs,
        explainRateLimitMax: options.explainRateLimitMax,
        maxConcurrentFileScans: options.maxConcurrentFileScans,
      }),
    );
  }

  return apiV1Router;
}
