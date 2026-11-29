import type { NextFunction, Request, Response } from 'express';
import { z } from 'zod';
import type { Model } from 'mongoose';
import { UserModel, type UserDocument } from '../models/user.model.js';
import { provisionCurrentUser } from '../services/user.service.js';
import { AppError } from '../utils/appError.js';

export const provisionUserBodySchema = z
  .object({
    displayName: z.string().trim().min(2).max(50).optional(),
    photoURL: z.string().url().max(2048).optional(),
  })
  .strict();

export function createUserController(
  model: Model<UserDocument> = UserModel,
) {
  return {
    async provisionMe(
      req: Request,
      res: Response,
      next: NextFunction,
    ): Promise<void> {
      try {
        if (!req.user) {
          throw new AppError('AUTH_001', 'Authentication required', 401);
        }
        const body = req.body as z.infer<typeof provisionUserBodySchema>;
        const result = await provisionCurrentUser(req.user, body, model);
        res.status(result.created ? 201 : 200).json({
          success: true,
          data: result.user,
        });
      } catch (err) {
        next(err);
      }
    },

    getMe(req: Request, res: Response, next: NextFunction): void {
      try {
        if (!req.account) {
          throw new AppError('USER_001', 'User profile not found', 404);
        }
        res.status(200).json({
          success: true,
          data: req.account.profile,
        });
      } catch (err) {
        next(err);
      }
    },
  };
}
