import {
  cert,
  getApp,
  getApps,
  initializeApp,
  type App,
  type ServiceAccount,
} from 'firebase-admin/app';
import { getAuth, type Auth } from 'firebase-admin/auth';
import type { AppEnv } from './env.js';

interface RawServiceAccountJson {
  project_id?: string;
  client_email?: string;
  private_key?: string;
}

function normalizePrivateKey(key: string): string {
  return key.replace(/\\n/g, '\n');
}

export function resolveFirebaseServiceAccount(env: AppEnv): ServiceAccount {
  if (env.FIREBASE_SERVICE_ACCOUNT) {
    let parsed: RawServiceAccountJson;
    try {
      parsed = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT) as RawServiceAccountJson;
    } catch {
      throw new Error('Invalid FIREBASE_SERVICE_ACCOUNT JSON configuration');
    }

    if (!parsed.project_id || !parsed.client_email || !parsed.private_key) {
      throw new Error(
        'FIREBASE_SERVICE_ACCOUNT is missing required credential fields',
      );
    }

    return {
      projectId: parsed.project_id,
      clientEmail: parsed.client_email,
      privateKey: normalizePrivateKey(parsed.private_key),
    };
  }

  if (
    env.FIREBASE_PROJECT_ID &&
    env.FIREBASE_CLIENT_EMAIL &&
    env.FIREBASE_PRIVATE_KEY
  ) {
    return {
      projectId: env.FIREBASE_PROJECT_ID,
      clientEmail: env.FIREBASE_CLIENT_EMAIL,
      privateKey: normalizePrivateKey(env.FIREBASE_PRIVATE_KEY),
    };
  }

  throw new Error('Firebase Admin credentials are not configured');
}

export function initializeFirebaseAdmin(env: AppEnv): App {
  if (getApps().length > 0) {
    return getApp();
  }

  const serviceAccount = resolveFirebaseServiceAccount(env);
  const app = initializeApp({
    credential: cert(serviceAccount),
  });

  console.info('Firebase Admin SDK initialized');
  return app;
}

export function getFirebaseAuth(): Auth {
  if (getApps().length === 0) {
    throw new Error('Firebase Admin SDK has not been initialized');
  }
  return getAuth(getApp());
}
