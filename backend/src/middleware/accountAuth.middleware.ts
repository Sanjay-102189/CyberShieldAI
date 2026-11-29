import type { NextFunction, Request, Response } from 'express';
import type { Model } from 'mongoose';
import { UserModel, type UserDocument } from '../models/user.model.js';
import { toPublicUserProfile } from '../services/user.service.js';
import { AppError } from '../utils/appError.js';

/**
 * Loads the authoritative MongoDB user record for `req.user.uid`
 * and rejects suspended or deleted accounts with HTTP 403.
 */
export function createRequireActiveAccount(
  model: Model<UserDocument> = UserModel,
) {
  return async (
    req: Request,
    _res: Response,
    next: NextFunction,
  ): Promise<void> => {
    try {
      if (!req.user?.uid) {
        next(new AppError('AUTH_001', 'Authentication required', 401));
        return;
      }

      const doc = await model.findOne({ firebaseUid: req.user.uid }).lean();
      if (!doc) {
        next(new AppError('USER_001', 'User profile not found', 404));
        return;
      }

      if (doc.status !== 'active') {
        next(
          new AppError(
            'AUTH_005',
            'Account is suspended or deleted',
            403,
          ),
        );
        return;
      }

      const profile = toPublicUserProfile(doc);
      req.account = {
        uid: doc.firebaseUid,
        email: doc.email,
        role: doc.role,
        status: doc.status,
        profile,
      };
      next();
    } catch (err) {
      next(err);
    }
  };
}
