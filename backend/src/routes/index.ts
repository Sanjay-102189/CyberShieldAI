import { Router } from 'express';
import type { Model } from 'mongoose';
import type { VerifyIdTokenFn } from '../middleware/auth.middleware.js';
import type { UserDocument } from '../models/user.model.js';
import { createHealthRouter } from './health.routes.js';
import { createUserRouter } from './user.routes.js';

export interface ApiRouterOptions {
  checkDbReady?: () => boolean;
  verifyTokenFn?: VerifyIdTokenFn;
  userModel?: Model<UserDocument>;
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

  return apiV1Router;
}
