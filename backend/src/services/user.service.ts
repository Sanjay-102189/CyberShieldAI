import type { Model } from 'mongoose';
import { UserModel, type UserDocument } from '../models/user.model.js';
import type { AuthenticatedUser } from '../types/express.d.ts';
import { AppError } from '../utils/appError.js';

export interface ProvisionUserInput {
  displayName?: string;
  photoURL?: string;
}

export interface PublicUserProfile {
  uid: string;
  email: string;
  displayName?: string;
  photoURL?: string;
  role: string;
  status: string;
  createdAt: Date;
  updatedAt: Date;
}

export interface ProvisionResult {
  created: boolean;
  user: PublicUserProfile;
}

export function toPublicUserProfile(doc: UserDocument): PublicUserProfile {
  return {
    uid: doc.firebaseUid,
    email: doc.email,
    ...(doc.displayName ? { displayName: doc.displayName } : {}),
    ...(doc.photoURL ? { photoURL: doc.photoURL } : {}),
    role: doc.role,
    status: doc.status,
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt,
  };
}

function isDuplicateKeyError(err: unknown): boolean {
  const e = err as { code?: number } | null;
  return e?.code === 11000;
}

export async function provisionCurrentUser(
  identity: AuthenticatedUser,
  input: ProvisionUserInput,
  model: Model<UserDocument> = UserModel,
): Promise<ProvisionResult> {
  const verifiedEmail = identity.email.trim().toLowerCase();
  const existing = await model.findOne({ firebaseUid: identity.uid }).lean();

  if (existing && existing.status !== 'active') {
    throw new AppError('AUTH_005', 'Account is suspended or deleted', 403);
  }

  const updateSet: Record<string, string> = {};
  if (!existing || existing.email !== verifiedEmail) {
    updateSet.email = verifiedEmail;
  }

  if (input.displayName !== undefined) {
    updateSet.displayName = input.displayName;
  } else if (!existing && identity.displayName) {
    updateSet.displayName = identity.displayName;
  }

  if (input.photoURL !== undefined) {
    updateSet.photoURL = input.photoURL;
  } else if (!existing && identity.photoURL) {
    updateSet.photoURL = identity.photoURL;
  }

  try {
    // Always enforce status: 'active' atomically in the write filter so a
    // concurrent suspension between findOne and findOneAndUpdate cannot be
    // bypassed; if a suspended/deleted doc exists, upsert hits E11000 on
    // firebaseUid and recovery rejects with 403 AUTH_005.
    const filter = { firebaseUid: identity.uid, status: 'active' };

    const doc = await model
      .findOneAndUpdate(
        filter,
        {
          $setOnInsert: {
            firebaseUid: identity.uid,
            role: 'user',
            status: 'active',
          },
          ...(Object.keys(updateSet).length > 0 ? { $set: updateSet } : {}),
        },
        {
          upsert: true,
          new: true,
          runValidators: true,
        },
      )
      .lean();

    if (!doc) {
      const recheck = await model.findOne({ firebaseUid: identity.uid }).lean();
      if (recheck && recheck.status !== 'active') {
        throw new AppError('AUTH_005', 'Account is suspended or deleted', 403);
      }
      throw new AppError('SRV_001', 'Failed to provision user profile', 500);
    }

    return {
      created: !existing,
      user: toPublicUserProfile(doc),
    };
  } catch (err) {
    if (isDuplicateKeyError(err)) {
      const recovered = await model
        .findOne({ firebaseUid: identity.uid })
        .lean();
      if (recovered) {
        if (recovered.status !== 'active') {
          throw new AppError('AUTH_005', 'Account is suspended or deleted', 403);
        }
        if (recovered.email !== verifiedEmail) {
          throw new AppError(
            'USER_002',
            'Email address is already associated with another account',
            409,
          );
        }
        return {
          created: false,
          user: toPublicUserProfile(recovered),
        };
      }
      throw new AppError(
        'USER_002',
        'Email address is already associated with another account',
        409,
      );
    }
    throw err;
  }
}

export async function getCurrentUserProfile(
  uid: string,
  model: Model<UserDocument> = UserModel,
): Promise<PublicUserProfile> {
  const doc = await model.findOne({ firebaseUid: uid }).lean();
  if (!doc) {
    throw new AppError('USER_001', 'User profile not found', 404);
  }
  return toPublicUserProfile(doc);
}
