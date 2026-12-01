import cors from 'cors';
import express, { type Express } from 'express';
import rateLimit from 'express-rate-limit';
import helmet from 'helmet';
import type { Model } from 'mongoose';
import type { AppEnv } from './config/env.js';
import type { AIExplanationProvider } from './domain/ai/aiProvider.interface.js';
import type { ThreatIntelProvider } from './domain/threat/threatProvider.interface.js';
import type { VerifyIdTokenFn } from './middleware/auth.middleware.js';
import { globalErrorHandler } from './middleware/errorHandler.js';
import { notFoundHandler } from './middleware/notFound.js';
import type { UserDocument } from './models/user.model.js';
import {
  MongooseScanRepository,
  type ScanRepository,
} from './repositories/scan.repository.js';
import { createApiV1Router } from './routes/index.js';
import {
  AI_EXPLAIN_RATE_LIMIT_MAX,
  AI_EXPLAIN_RATE_LIMIT_WINDOW_MS,
  BULK_DELETE_RATE_LIMIT_MAX,
  BULK_DELETE_RATE_LIMIT_WINDOW_MS,
  SCAN_URL_RATE_LIMIT_MAX,
  SCAN_URL_RATE_LIMIT_WINDOW_MS,
  validateScanRateLimitConfig,
} from './routes/scan.routes.js';
import { AIExplanationService } from './services/ai/aiExplanation.service.js';
import { GeminiExplanationProvider } from './services/ai/geminiProvider.js';
import { GroqExplanationProvider } from './services/ai/groqProvider.js';
import { MockThreatIntelProvider } from './services/threat/mockThreatProvider.js';
import {
  ProviderQuotaCache,
  QuotaCachedThreatProvider,
} from './services/threat/providerQuotaCache.js';
import type { ScanApplicationRepository } from './services/threat/scanApplication.service.js';
import { ScanApplicationService } from './services/threat/scanApplication.service.js';
import { FileScanService } from './services/threat/fileScan.service.js';
import { MessageScanService } from './services/threat/messageScan.service.js';
import { UrlScanService } from './services/threat/urlScan.service.js';
import { VirusTotalProvider } from './services/threat/virusTotalProvider.js';
import { AppError } from './utils/appError.js';

export interface CreateAppOptions {
  checkDbReady?: () => boolean;
  verifyTokenFn?: VerifyIdTokenFn;
  userModel?: Model<UserDocument>;
  scanProviders?: readonly ThreatIntelProvider[];
  virusTotalFetchFn?: typeof fetch;
  scanRepository?: ScanApplicationRepository;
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
  aiExplanationProviders?: readonly AIExplanationProvider[];
  aiExplanationService?: Pick<AIExplanationService, 'explainScan'>;
  geminiFetchFn?: typeof fetch;
  groqFetchFn?: typeof fetch;
  scanRateLimitWindowMs?: number;
  scanRateLimitMax?: number;
  bulkDeleteRateLimitWindowMs?: number;
  bulkDeleteRateLimitMax?: number;
  explainRateLimitWindowMs?: number;
  explainRateLimitMax?: number;
  maxConcurrentFileScans?: number;
}

function buildVirusTotalProvider(
  env: AppEnv,
  fetchFn?: typeof fetch,
): ThreatIntelProvider {
  if (!env.VIRUSTOTAL_API_KEY.trim()) {
    throw new Error(
      'VIRUSTOTAL_API_KEY is required when VIRUSTOTAL_ENABLED is true',
    );
  }

  const vtProvider = new VirusTotalProvider({
    apiKey: env.VIRUSTOTAL_API_KEY,
    fetchFn,
  });
  const quotaCache = new ProviderQuotaCache({
    rpmLimit: env.VIRUSTOTAL_RPM_LIMIT,
    dailyLimit: env.VIRUSTOTAL_DAILY_LIMIT,
    cacheTtlMs: env.VIRUSTOTAL_CACHE_TTL_MS,
  });
  return new QuotaCachedThreatProvider(vtProvider, quotaCache);
}

function resolveScanApplicationService(
  env: AppEnv,
  options: CreateAppOptions,
): Pick<
  ScanApplicationService,
  | 'executeAndPersistUrlScan'
  | 'executeAndPersistMessageScan'
  | 'listScans'
  | 'getScanDetails'
  | 'deleteScan'
  | 'deleteAllScans'
> {
  if (env.NODE_ENV === 'production') {
    if (options.scanApplicationService) {
      throw new Error(
        'Production environment does not permit unverified scanApplicationService injection; configure scanProviders explicitly',
      );
    }

    let providers: readonly ThreatIntelProvider[];
    if (options.scanProviders !== undefined) {
      if (options.scanProviders.length === 0) {
        throw new Error(
          'Production environment requires explicitly configured real threat intelligence providers',
        );
      }
      if (
        options.scanProviders.some(
          (provider) => provider instanceof MockThreatIntelProvider,
        )
      ) {
        throw new Error(
          'MockThreatIntelProvider is not permitted in production',
        );
      }
      providers = options.scanProviders;
    } else {
      if (!env.VIRUSTOTAL_ENABLED) {
        throw new Error(
          'Production environment requires explicitly configured real threat intelligence providers',
        );
      }
      providers = [buildVirusTotalProvider(env, options.virusTotalFetchFn)];
    }

    const urlScanService = new UrlScanService({ providers });
    const messageScanService = new MessageScanService({ urlScanService });
    const fileScanService = new FileScanService({
      providers,
      hashLookupEnabledByConfig: env.VIRUSTOTAL_ENABLED,
    });
    const scanRepository =
      options.scanRepository ?? new MongooseScanRepository();
    return new ScanApplicationService({
      urlScanService,
      messageScanService,
      fileScanService,
      scanRepository,
    });
  }

  if (options.scanApplicationService) {
    return options.scanApplicationService;
  }

  const providers =
    options.scanProviders ??
    (env.VIRUSTOTAL_ENABLED
      ? [buildVirusTotalProvider(env, options.virusTotalFetchFn)]
      : [new MockThreatIntelProvider()]);
  const urlScanService = new UrlScanService({ providers });
  const messageScanService = new MessageScanService({ urlScanService });
  const fileScanService = new FileScanService({
    providers,
    hashLookupEnabledByConfig: env.VIRUSTOTAL_ENABLED,
  });
  const scanRepository = options.scanRepository ?? new MongooseScanRepository();
  return new ScanApplicationService({
    urlScanService,
    messageScanService,
    fileScanService,
    scanRepository,
  });
}

function buildAIExplanationProviders(
  env: AppEnv,
  options: CreateAppOptions,
): AIExplanationProvider[] {
  const providers: AIExplanationProvider[] = [];

  if (env.GEMINI_ENABLED) {
    if (!env.GEMINI_API_KEY.trim()) {
      throw new Error(
        'GEMINI_API_KEY is required when GEMINI_ENABLED is true',
      );
    }
    providers.push(
      new GeminiExplanationProvider({
        apiKey: env.GEMINI_API_KEY,
        model: env.GEMINI_MODEL,
        timeoutMs: env.AI_EXPLANATION_TIMEOUT_MS,
        fetchFn: options.geminiFetchFn,
      }),
    );
  }

  if (env.GROQ_ENABLED) {
    if (!env.GROQ_API_KEY.trim()) {
      throw new Error('GROQ_API_KEY is required when GROQ_ENABLED is true');
    }
    providers.push(
      new GroqExplanationProvider({
        apiKey: env.GROQ_API_KEY,
        model: env.GROQ_MODEL,
        timeoutMs: env.AI_EXPLANATION_TIMEOUT_MS,
        fetchFn: options.groqFetchFn,
      }),
    );
  }

  return providers;
}

function resolveAIExplanationService(
  env: AppEnv,
  options: CreateAppOptions,
): Pick<AIExplanationService, 'explainScan'> {
  if (env.NODE_ENV === 'production') {
    if (options.aiExplanationService) {
      throw new Error(
        'Production environment does not permit injected aiExplanationService',
      );
    }
    if (options.aiExplanationProviders !== undefined) {
      throw new Error(
        'Production environment does not permit injected aiExplanationProviders',
      );
    }

    const providers = buildAIExplanationProviders(env, options);
    return new AIExplanationService({
      providers,
      providerTimeoutMs: env.AI_EXPLANATION_TIMEOUT_MS,
    });
  }

  if (options.aiExplanationService) {
    return options.aiExplanationService;
  }

  const providers =
    options.aiExplanationProviders ?? buildAIExplanationProviders(env, options);
  return new AIExplanationService({
    providers,
    providerTimeoutMs: env.AI_EXPLANATION_TIMEOUT_MS,
  });
}

function validateProductionRateLimitOverrides(
  env: AppEnv,
  options: CreateAppOptions,
): void {
  const { windowMs, max } = validateScanRateLimitConfig(
    options.scanRateLimitWindowMs,
    options.scanRateLimitMax,
  );
  const { windowMs: bulkWindowMs, max: bulkMax } = validateScanRateLimitConfig(
    options.bulkDeleteRateLimitWindowMs,
    options.bulkDeleteRateLimitMax,
    {
      windowMs: BULK_DELETE_RATE_LIMIT_WINDOW_MS,
      max: BULK_DELETE_RATE_LIMIT_MAX,
    },
  );
  const { windowMs: explainWindowMs, max: explainMax } =
    validateScanRateLimitConfig(
      options.explainRateLimitWindowMs,
      options.explainRateLimitMax,
      {
        windowMs: AI_EXPLAIN_RATE_LIMIT_WINDOW_MS,
        max: AI_EXPLAIN_RATE_LIMIT_MAX,
      },
    );

  if (env.NODE_ENV === 'production') {
    if (
      windowMs !== SCAN_URL_RATE_LIMIT_WINDOW_MS ||
      max !== SCAN_URL_RATE_LIMIT_MAX
    ) {
      throw new RangeError(
        `Production environment enforces fixed scan rate limits (${SCAN_URL_RATE_LIMIT_MAX} requests per ${SCAN_URL_RATE_LIMIT_WINDOW_MS}ms)`,
      );
    }

    if (
      bulkWindowMs !== BULK_DELETE_RATE_LIMIT_WINDOW_MS ||
      bulkMax !== BULK_DELETE_RATE_LIMIT_MAX
    ) {
      throw new RangeError(
        `Production environment enforces fixed bulk-delete rate limits (${BULK_DELETE_RATE_LIMIT_MAX} requests per ${BULK_DELETE_RATE_LIMIT_WINDOW_MS}ms)`,
      );
    }

    if (
      explainWindowMs !== AI_EXPLAIN_RATE_LIMIT_WINDOW_MS ||
      explainMax !== AI_EXPLAIN_RATE_LIMIT_MAX
    ) {
      throw new RangeError(
        `Production environment enforces fixed AI explanation rate limits (${AI_EXPLAIN_RATE_LIMIT_MAX} requests per ${AI_EXPLAIN_RATE_LIMIT_WINDOW_MS}ms)`,
      );
    }
  }
}

export function createApp(env: AppEnv, options: CreateAppOptions = {}): Express {
  const app = express();
  const scanApplicationService = resolveScanApplicationService(env, options);
  const aiExplanationService = resolveAIExplanationService(env, options);
  validateProductionRateLimitOverrides(env, options);

  app.disable('x-powered-by');
  app.use(helmet());

  app.use(
    cors({
      origin(origin, callback) {
        if (!origin) {
          callback(null, true);
          return;
        }
        if (env.allowedOrigins.includes(origin)) {
          callback(null, true);
          return;
        }
        callback(new AppError('CORS_001', 'Origin not allowed by CORS', 403));
      },
      methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'Authorization'],
    }),
  );

  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: false, limit: '1mb' }));

  app.use(
    rateLimit({
      windowMs: env.RATE_LIMIT_WINDOW_MS,
      max: env.RATE_LIMIT_MAX,
      standardHeaders: true,
      legacyHeaders: false,
      message: {
        success: false,
        error: {
          code: 'RATE_001',
          message: 'Too many requests, please try again later.',
        },
      },
    }),
  );

  app.use(
    '/api/v1',
    createApiV1Router({
      checkDbReady: options.checkDbReady,
      verifyTokenFn: options.verifyTokenFn,
      userModel: options.userModel,
      scanApplicationService,
      aiExplanationService,
      scanRateLimitWindowMs: options.scanRateLimitWindowMs,
      scanRateLimitMax: options.scanRateLimitMax,
      bulkDeleteRateLimitWindowMs: options.bulkDeleteRateLimitWindowMs,
      bulkDeleteRateLimitMax: options.bulkDeleteRateLimitMax,
      explainRateLimitWindowMs: options.explainRateLimitWindowMs,
      explainRateLimitMax: options.explainRateLimitMax,
      maxConcurrentFileScans: options.maxConcurrentFileScans,
    }),
  );

  app.use(notFoundHandler);
  app.use(globalErrorHandler);

  return app;
}
