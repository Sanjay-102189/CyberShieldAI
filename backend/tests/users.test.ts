import type { AddressInfo } from 'node:net';
import type { DecodedIdToken } from 'firebase-admin/auth';
import type { Model } from 'mongoose';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createApp } from '../src/app.js';
import { parseEnv } from '../src/config/env.js';
import type { UserDocument } from '../src/models/user.model.js';

interface StoredUser extends UserDocument {
  _id: string;
}

function createInMemoryUserModel() {
  const store = new Map<string, StoredUser>();
  let simulateDuplicateKeyOnce = false;
  let beforeWriteHook: (() => void) | null = null;

  const hasEmailConflict = (email: string, excludeUid: string): boolean => {
    for (const [uid, user] of store.entries()) {
      if (uid !== excludeUid && user.email === email) {
        return true;
      }
    }
    return false;
  };

  const model = {
    setSimulateDuplicateKeyOnce(val: boolean) {
      simulateDuplicateKeyOnce = val;
    },
    setBeforeWriteHook(hook: (() => void) | null) {
      beforeWriteHook = hook;
    },
    size(): number {
      return store.size;
    },
    seedUser(user: Partial<StoredUser> & { firebaseUid: string; email: string }) {
      const now = new Date();
      store.set(user.firebaseUid, {
        _id: `id-${user.firebaseUid}`,
        firebaseUid: user.firebaseUid,
        email: user.email.toLowerCase(),
        role: user.role ?? 'user',
        status: user.status ?? 'active',
        displayName: user.displayName,
        photoURL: user.photoURL,
        createdAt: user.createdAt ?? now,
        updatedAt: user.updatedAt ?? now,
      });
    },
    getRawUser(uid: string): StoredUser | undefined {
      return store.get(uid);
    },
    clear() {
      store.clear();
      beforeWriteHook = null;
      simulateDuplicateKeyOnce = false;
    },
    findOne(query: { firebaseUid?: string }) {
      return {
        lean: async () =>
          query.firebaseUid ? store.get(query.firebaseUid) ?? null : null,
      };
    },
    findOneAndUpdate(
      query: { firebaseUid: string; status?: string },
      update: {
        $setOnInsert?: Partial<StoredUser>;
        $set?: Partial<StoredUser>;
      },
      options?: { upsert?: boolean },
    ) {
      return {
        lean: async () => {
          if (beforeWriteHook) {
            const hook = beforeWriteHook;
            beforeWriteHook = null;
            hook();
          }

          if (simulateDuplicateKeyOnce) {
            simulateDuplicateKeyOnce = false;
            if (!store.has(query.firebaseUid) && update.$setOnInsert) {
              const now = new Date();
              store.set(query.firebaseUid, {
                _id: `id-${query.firebaseUid}`,
                firebaseUid: query.firebaseUid,
                email: (update.$set?.email ?? update.$setOnInsert.email ?? '').toLowerCase(),
                role: 'user',
                status: 'active',
                createdAt: now,
                updatedAt: now,
              });
            }
            const dupErr = new Error('E11000 duplicate key error') as Error & {
              code: number;
            };
            dupErr.code = 11000;
            throw dupErr;
          }

          const existing = store.get(query.firebaseUid);
          if (existing && query.status && existing.status !== query.status) {
            if (options?.upsert) {
              // Mirrors MongoDB: filter did not match status, upsert tries to
              // insert and collides with the unique firebaseUid index.
              const dupErr = new Error('E11000 duplicate key error: firebaseUid') as Error & {
                code: number;
              };
              dupErr.code = 11000;
              throw dupErr;
            }
            return null;
          }

          const targetEmail = (
            update.$set?.email ??
            existing?.email ??
            update.$setOnInsert?.email ??
            ''
          ).toLowerCase();

          if (targetEmail && hasEmailConflict(targetEmail, query.firebaseUid)) {
            const dupErr = new Error('E11000 duplicate key error: email') as Error & {
              code: number;
            };
            dupErr.code = 11000;
            throw dupErr;
          }

          const now = new Date();
          if (!existing) {
            if (!options?.upsert) return null;
            const created: StoredUser = {
              _id: `id-${query.firebaseUid}`,
              firebaseUid: query.firebaseUid,
              email: targetEmail,
              role: 'user',
              status: 'active',
              ...(update.$set ?? {}),
              createdAt: now,
              updatedAt: now,
            };
            store.set(query.firebaseUid, created);
            return created;
          }

          const updated: StoredUser = {
            ...existing,
            ...(update.$set ?? {}),
            updatedAt: now,
          };
          store.set(query.firebaseUid, updated);
          return updated;
        },
      };
    },
  };

  return model as unknown as Model<UserDocument> & {
    setSimulateDuplicateKeyOnce(val: boolean): void;
    setBeforeWriteHook(hook: (() => void) | null): void;
    size(): number;
    seedUser(user: Partial<StoredUser> & { firebaseUid: string; email: string }): void;
    getRawUser(uid: string): StoredUser | undefined;
    clear(): void;
  };
}

describe('Auth middleware, MongoDB authorization & /api/v1/users/me', () => {
  const env = parseEnv({
    NODE_ENV: 'test',
    MONGODB_URI: 'mongodb://localhost:27017/test_db',
  });
  const fakeUserModel = createInMemoryUserModel();

  let verifyTokenImpl: (
    token: string,
    checkRevoked: boolean,
  ) => Promise<DecodedIdToken>;
  const verifyTokenSpy = vi.fn((token: string, checkRevoked: boolean) =>
    verifyTokenImpl(token, checkRevoked),
  );

  const app = createApp(env, {
    verifyTokenFn: verifyTokenSpy,
    userModel: fakeUserModel,
  });

  let baseUrl = '';
  let server: ReturnType<typeof app.listen>;

  beforeAll(async () => {
    await new Promise<void>((resolve) => {
      server = app.listen(0, () => {
        const address = server.address() as AddressInfo;
        baseUrl = `http://127.0.0.1:${address.port}`;
        resolve();
      });
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  });

  beforeEach(() => {
    fakeUserModel.clear();
    verifyTokenSpy.mockClear();
    verifyTokenImpl = async () =>
      ({
        uid: 'firebase-uid-1',
        email: 'User@CyberShield.ai',
        email_verified: true,
        name: 'Alice Analyst',
      }) as DecodedIdToken;
  });

  it('rejects missing authorization header with 401 AUTH_001', async () => {
    const res = await fetch(`${baseUrl}/api/v1/users/me`, { method: 'POST' });
    expect(res.status).toBe(401);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe('AUTH_001');
  });

  it('rejects malformed Bearer header with 401 AUTH_001', async () => {
    const res = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'GET',
      headers: { Authorization: 'Basic abc123' },
    });
    expect(res.status).toBe(401);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe('AUTH_001');
  });

  it('rejects invalid, expired, or revoked tokens with 401 AUTH_002 and enforces checkRevoked=true', async () => {
    verifyTokenImpl = async () => {
      throw new Error('auth/id-token-revoked');
    };

    const res = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'GET',
      headers: { Authorization: 'Bearer revoked-token' },
    });
    expect(res.status).toBe(401);
    expect(verifyTokenSpy).toHaveBeenCalledWith('revoked-token', true);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe('AUTH_002');
  });

  it('rejects unverified email on POST /api/v1/users/me with 403 AUTH_004', async () => {
    verifyTokenImpl = async () =>
      ({
        uid: 'unverified-uid',
        email: 'unverified@cybershield.ai',
        email_verified: false,
      }) as DecodedIdToken;

    const res = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-unverified',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({}),
    });
    expect(res.status).toBe(403);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe('AUTH_004');
  });

  it('ignores Firebase custom role claims and provisions new user with default role=user', async () => {
    verifyTokenImpl = async () =>
      ({
        uid: 'claim-spoof-uid',
        email: 'user@cybershield.ai',
        email_verified: true,
        role: 'admin', // Custom claim must NOT grant admin privileges
      }) as unknown as DecodedIdToken;

    const res = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-token',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({}),
    });
    expect(res.status).toBe(201);
    const body = (await res.json()) as { data: { role: string } };
    expect(body.data.role).toBe('user');
  });

  it('uses MongoDB role as the authoritative application role on GET /api/v1/users/me', async () => {
    fakeUserModel.seedUser({
      firebaseUid: 'firebase-uid-1',
      email: 'user@cybershield.ai',
      role: 'admin',
      status: 'active',
    });

    const res = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'GET',
      headers: { Authorization: 'Bearer valid-token' },
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { data: { role: string; status: string } };
    expect(body.data.role).toBe('admin');
    expect(body.data.status).toBe('active');
  });

  it('rejects suspended accounts with 403 AUTH_005 on GET and POST without reactivating', async () => {
    fakeUserModel.seedUser({
      firebaseUid: 'firebase-uid-1',
      email: 'user@cybershield.ai',
      role: 'user',
      status: 'suspended',
    });

    const getRes = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'GET',
      headers: { Authorization: 'Bearer valid-token' },
    });
    expect(getRes.status).toBe(403);
    expect(((await getRes.json()) as { error: { code: string } }).error.code).toBe(
      'AUTH_005',
    );

    const postRes = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-token',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ displayName: 'Should Not Update' }),
    });
    expect(postRes.status).toBe(403);
    expect(((await postRes.json()) as { error: { code: string } }).error.code).toBe(
      'AUTH_005',
    );
    expect(fakeUserModel.getRawUser('firebase-uid-1')?.status).toBe('suspended');
    expect(fakeUserModel.getRawUser('firebase-uid-1')?.displayName).toBeUndefined();
  });

  it('rejects deleted accounts with 403 AUTH_005 on GET and POST without reactivating', async () => {
    fakeUserModel.seedUser({
      firebaseUid: 'firebase-uid-1',
      email: 'user@cybershield.ai',
      role: 'user',
      status: 'deleted',
    });

    const getRes = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'GET',
      headers: { Authorization: 'Bearer valid-token' },
    });
    expect(getRes.status).toBe(403);

    const postRes = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-token',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({}),
    });
    expect(postRes.status).toBe(403);
    expect(fakeUserModel.getRawUser('firebase-uid-1')?.status).toBe('deleted');
  });

  it('provisions a new user (201), is idempotent on repeat calls (200), and retrieves profile via GET', async () => {
    const createRes = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-token',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ displayName: 'Alice Cyber' }),
    });
    expect(createRes.status).toBe(201);
    const createdBody = (await createRes.json()) as {
      success: boolean;
      data: {
        uid: string;
        email: string;
        displayName: string;
        role: string;
        status: string;
        _id?: unknown;
      };
    };
    expect(createdBody.success).toBe(true);
    expect(createdBody.data.uid).toBe('firebase-uid-1');
    expect(createdBody.data.email).toBe('user@cybershield.ai');
    expect(createdBody.data.displayName).toBe('Alice Cyber');
    expect(createdBody.data.role).toBe('user');
    expect(createdBody.data.status).toBe('active');
    expect(createdBody.data._id).toBeUndefined();

    const repeatRes = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-token',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ displayName: 'Alice Updated' }),
    });
    expect(repeatRes.status).toBe(200);
    const repeatBody = (await repeatRes.json()) as {
      data: { displayName: string };
    };
    expect(repeatBody.data.displayName).toBe('Alice Updated');

    const getRes = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'GET',
      headers: { Authorization: 'Bearer valid-token' },
    });
    expect(getRes.status).toBe(200);
    const getBody = (await getRes.json()) as {
      data: { uid: string; displayName: string };
    };
    expect(getBody.data.uid).toBe('firebase-uid-1');
    expect(getBody.data.displayName).toBe('Alice Updated');
  });

  it('synchronizes verified Firebase email changes with lowercase normalization', async () => {
    fakeUserModel.seedUser({
      firebaseUid: 'firebase-uid-1',
      email: 'old@cybershield.ai',
      role: 'user',
      status: 'active',
    });

    verifyTokenImpl = async () =>
      ({
        uid: 'firebase-uid-1',
        email: 'NewEmail@CyberShield.AI',
        email_verified: true,
      }) as DecodedIdToken;

    const res = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-token',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({}),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { data: { email: string } };
    expect(body.data.email).toBe('newemail@cybershield.ai');
  });

  it('handles email uniqueness conflicts safely with 409 USER_002 without data corruption', async () => {
    fakeUserModel.seedUser({
      firebaseUid: 'other-uid',
      email: 'taken@cybershield.ai',
      role: 'user',
      status: 'active',
    });
    fakeUserModel.seedUser({
      firebaseUid: 'firebase-uid-1',
      email: 'original@cybershield.ai',
      role: 'user',
      status: 'active',
    });

    verifyTokenImpl = async () =>
      ({
        uid: 'firebase-uid-1',
        email: 'Taken@CyberShield.ai',
        email_verified: true,
      }) as DecodedIdToken;

    const res = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-token',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({}),
    });
    expect(res.status).toBe(409);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe('USER_002');
    expect(fakeUserModel.getRawUser('firebase-uid-1')?.email).toBe(
      'original@cybershield.ai',
    );
    expect(fakeUserModel.getRawUser('other-uid')?.email).toBe(
      'taken@cybershield.ai',
    );
  });

  it('rejects client attempts to set role, status, email, or firebaseUid with 400 VAL_001', async () => {
    for (const payload of [
      { role: 'admin' },
      { status: 'suspended' },
      { email: 'attacker@evil.com' },
      { firebaseUid: 'spoofed-uid' },
      { uid: 'spoofed-uid' },
    ]) {
      const res = await fetch(`${baseUrl}/api/v1/users/me`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer valid-token',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(payload),
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as { error: { code: string } };
      expect(body.error.code).toBe('VAL_001');
    }
  });

  it('recovers cleanly from E11000 duplicate-key race during concurrent provisioning', async () => {
    fakeUserModel.setSimulateDuplicateKeyOnce(true);

    const res = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-token',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({}),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      success: boolean;
      data: { uid: string; role: string };
    };
    expect(body.success).toBe(true);
    expect(body.data.uid).toBe('firebase-uid-1');
    expect(body.data.role).toBe('user');
  });

  it('returns 404 USER_001 on GET /api/v1/users/me when profile does not exist', async () => {
    const res = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'GET',
      headers: { Authorization: 'Bearer valid-token' },
    });
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe('USER_001');
  });

  it('rejects first-time provisioning with 403 AUTH_005 when account is suspended between initial lookup and upsert', async () => {
    // At initial findOne, no profile exists yet. Right before findOneAndUpdate,
    // simulate another request inserting and an admin suspending the account.
    fakeUserModel.setBeforeWriteHook(() => {
      fakeUserModel.seedUser({
        firebaseUid: 'firebase-uid-1',
        email: 'user@cybershield.ai',
        role: 'user',
        status: 'suspended',
      });
    });

    const res = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-token',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ displayName: 'Race Attacker' }),
    });
    expect(res.status).toBe(403);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe('AUTH_005');
    expect(fakeUserModel.getRawUser('firebase-uid-1')?.status).toBe('suspended');
    expect(fakeUserModel.getRawUser('firebase-uid-1')?.displayName).toBeUndefined();
  });

  it('handles concurrent first-time provisioning for the same Firebase UID without creating duplicates', async () => {
    const [res1, res2] = await Promise.all([
      fetch(`${baseUrl}/api/v1/users/me`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer valid-token',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ displayName: 'Alice One' }),
      }),
      fetch(`${baseUrl}/api/v1/users/me`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer valid-token',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ displayName: 'Alice One' }),
      }),
    ]);

    expect([200, 201]).toContain(res1.status);
    expect([200, 201]).toContain(res2.status);
    expect(fakeUserModel.size()).toBe(1);
    expect(fakeUserModel.getRawUser('firebase-uid-1')?.role).toBe('user');
    expect(fakeUserModel.getRawUser('firebase-uid-1')?.status).toBe('active');
  });

  it('rejects empty Firebase email claim with 403 AUTH_004 even when emailVerified is true', async () => {
    verifyTokenImpl = async () =>
      ({
        uid: 'no-email-uid',
        email: '',
        email_verified: true,
      }) as DecodedIdToken;

    const res = await fetch(`${baseUrl}/api/v1/users/me`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer valid-no-email',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({}),
    });
    expect(res.status).toBe(403);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe('AUTH_004');
  });
});
