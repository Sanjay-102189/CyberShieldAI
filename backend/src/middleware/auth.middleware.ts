import type { NextFunction, Request, Response } from 'express';
import type { DecodedIdToken } from 'firebase-admin/auth';
import { getFirebaseAuth } from '../config/firebase.js';
import { AppError } from '../utils/appError.js';

export type VerifyIdTokenFn = (
  token: string,
  checkRevoked: boolean,
) => Promise<DecodedIdToken>;

const defaultVerifyIdToken: VerifyIdTokenFn = (token, checkRevoked) => {
  return getFirebaseAuth().verifyIdToken(token, checkRevoked);
};

export function createAuthMiddleware(
  verifyTokenFn: VerifyIdTokenFn = defaultVerifyIdToken,
) {
  return async (
    req: Request,
    _res: Response,
    next: NextFunction,
  ): Promise<void> => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      next(new AppError('AUTH_001', 'Missing or malformed authorization header', 401));
      return;
    }

    const token = authHeader.slice('Bearer '.length).trim();
    if (!token) {
      next(new AppError('AUTH_001', 'Missing Bearer token', 401));
      return;
    }

    try {
      const decoded = await verifyTokenFn(token, true);
      if (!decoded.uid) {
        next(new AppError('AUTH_002', 'Invalid authentication token', 401));
        return;
      }

      req.user = {
        uid: decoded.uid,
        email: typeof decoded.email === 'string' ? decoded.email : '',
        emailVerified: Boolean(decoded.email_verified),
        displayName:
          typeof decoded.name === 'string' ? decoded.name : undefined,
        photoURL:
          typeof decoded.picture === 'string' ? decoded.picture : undefined,
      };
      next();
    } catch {
      next(new AppError('AUTH_002', 'Invalid, expired, or revoked token', 401));
    }
  };
}

export function requireVerifiedEmail(
  req: Request,
  _res: Response,
  next: NextFunction,
): void {
  if (!req.user?.emailVerified || !req.user.email) {
    next(
      new AppError(
        'AUTH_004',
        'Verified email address is required for this operation',
        403,
      ),
    );
    return;
  }
  next();
}
