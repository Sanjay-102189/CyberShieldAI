import { Router } from 'express';
import type { Model } from 'mongoose';
import {
  createUserController,
  provisionUserBodySchema,
} from '../controllers/user.controller.js';
import { createRequireActiveAccount } from '../middleware/accountAuth.middleware.js';
import {
  createAuthMiddleware,
  requireVerifiedEmail,
  type VerifyIdTokenFn,
} from '../middleware/auth.middleware.js';
import { validateBody } from '../middleware/validate.middleware.js';
import { UserModel, type UserDocument } from '../models/user.model.js';

export interface UserRouterOptions {
  verifyTokenFn?: VerifyIdTokenFn;
  userModel?: Model<UserDocument>;
}

export function createUserRouter(options: UserRouterOptions = {}): Router {
  const router = Router();
  const userModel = options.userModel ?? UserModel;
  const authenticate = createAuthMiddleware(options.verifyTokenFn);
  const requireActiveAccount = createRequireActiveAccount(userModel);
  const controller = createUserController(userModel);

  router.post(
    '/me',
    authenticate,
    requireVerifiedEmail,
    validateBody(provisionUserBodySchema),
    controller.provisionMe,
  );

  router.get('/me', authenticate, requireActiveAccount, controller.getMe);

  return router;
}
