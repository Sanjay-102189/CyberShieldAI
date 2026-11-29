import cors from 'cors';
import express, { type Express } from 'express';
import rateLimit from 'express-rate-limit';
import helmet from 'helmet';
import type { Model } from 'mongoose';
import type { AppEnv } from './config/env.js';
import type { VerifyIdTokenFn } from './middleware/auth.middleware.js';
import { globalErrorHandler } from './middleware/errorHandler.js';
import { notFoundHandler } from './middleware/notFound.js';
import type { UserDocument } from './models/user.model.js';
import { createApiV1Router } from './routes/index.js';
import { AppError } from './utils/appError.js';

export interface CreateAppOptions {
  checkDbReady?: () => boolean;
  verifyTokenFn?: VerifyIdTokenFn;
  userModel?: Model<UserDocument>;
}

export function createApp(env: AppEnv, options: CreateAppOptions = {}): Express {
  const app = express();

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
    }),
  );

  app.use(notFoundHandler);
  app.use(globalErrorHandler);

  return app;
}
