import type { PublicUserProfile } from '../services/user.service.js';

export interface AuthenticatedUser {
  uid: string;
  email: string;
  emailVerified: boolean;
  displayName?: string;
  photoURL?: string;
}

export interface AccountContext {
  uid: string;
  email: string;
  role: string;
  status: string;
  profile: PublicUserProfile;
}

declare global {
  namespace Express {
    interface Request {
      user?: AuthenticatedUser;
      account?: AccountContext;
    }
  }
}

export {};
