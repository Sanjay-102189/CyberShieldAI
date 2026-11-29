import { describe, expect, it, vi } from 'vitest';
import { parseEnv } from '../src/config/env.js';
import { resolveFirebaseServiceAccount } from '../src/config/firebase.js';

describe('Firebase Admin configuration', () => {
  const baseEnv = {
    MONGODB_URI: 'mongodb://localhost:27017/test_db',
  };

  it('fails safely when no Firebase credentials are configured', () => {
    const env = parseEnv(baseEnv);
    expect(() => resolveFirebaseServiceAccount(env)).toThrow(
      'Firebase Admin credentials are not configured',
    );
  });

  it('fails safely on malformed FIREBASE_SERVICE_ACCOUNT JSON', () => {
    const env = parseEnv({
      ...baseEnv,
      FIREBASE_SERVICE_ACCOUNT: '{invalid-json',
    });
    expect(() => resolveFirebaseServiceAccount(env)).toThrow(
      'Invalid FIREBASE_SERVICE_ACCOUNT JSON configuration',
    );
  });

  it('normalizes escaped newlines in split environment credentials', () => {
    const env = parseEnv({
      ...baseEnv,
      FIREBASE_PROJECT_ID: 'cybershieldai-be982',
      FIREBASE_CLIENT_EMAIL: 'firebase-adminsdk@example.iam.gserviceaccount.com',
      FIREBASE_PRIVATE_KEY: 'line1\\nline2\\nline3',
    });

    const sa = resolveFirebaseServiceAccount(env);
    expect(sa.projectId).toBe('cybershieldai-be982');
    expect(sa.privateKey).toBe('line1\nline2\nline3');
  });

  it('parses FIREBASE_SERVICE_ACCOUNT JSON and normalizes private_key newlines', () => {
    const env = parseEnv({
      ...baseEnv,
      FIREBASE_SERVICE_ACCOUNT: JSON.stringify({
        project_id: 'cybershieldai-be982',
        client_email: 'firebase-adminsdk@example.iam.gserviceaccount.com',
        private_key: '-----BEGIN PRIVATE KEY-----\\nABC\\n-----END PRIVATE KEY-----\\n',
      }),
    });

    const sa = resolveFirebaseServiceAccount(env);
    expect(sa.projectId).toBe('cybershieldai-be982');
    expect(sa.privateKey).toContain('\nABC\n');
  });

  it('initializes Firebase Admin once as a singleton when mocked', async () => {
    vi.resetModules();
    const fakeApp = { name: '[DEFAULT]' };
    const getAppsMock = vi.fn().mockReturnValueOnce([]).mockReturnValue([fakeApp]);
    const getAppMock = vi.fn().mockReturnValue(fakeApp);
    const initializeAppMock = vi.fn().mockReturnValue(fakeApp);
    const certMock = vi.fn().mockReturnValue({ type: 'cert' });

    vi.doMock('firebase-admin/app', () => ({
      getApps: getAppsMock,
      getApp: getAppMock,
      initializeApp: initializeAppMock,
      cert: certMock,
    }));

    const { initializeFirebaseAdmin } = await import('../src/config/firebase.js');
    const env = parseEnv({
      ...baseEnv,
      FIREBASE_PROJECT_ID: 'cybershieldai-be982',
      FIREBASE_CLIENT_EMAIL: 'firebase-adminsdk@example.iam.gserviceaccount.com',
      FIREBASE_PRIVATE_KEY: 'key\\nline',
    });

    const first = initializeFirebaseAdmin(env);
    const second = initializeFirebaseAdmin(env);

    expect(first).toBe(fakeApp);
    expect(second).toBe(fakeApp);
    expect(initializeAppMock).toHaveBeenCalledTimes(1);
    vi.doUnmock('firebase-admin/app');
  });
});
