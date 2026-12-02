import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { parseEnv } from '../src/config/env.js';

const TEST_MONGODB_URI = 'mongodb://localhost:27017/cybershieldai_test';

describe('Environment validation', () => {
  it('parses valid environment with defaults', () => {
    const env = parseEnv({ MONGODB_URI: TEST_MONGODB_URI });
    expect(env.PORT).toBe(5000);
    expect(env.NODE_ENV).toBe('development');
    expect(env.MONGODB_URI).toBe(TEST_MONGODB_URI);
    expect(env.allowedOrigins).toEqual([
      'http://localhost:3000',
      'http://localhost:5000',
    ]);
  });

  it('rejects missing or invalid MONGODB_URI', () => {
    expect(() => parseEnv({})).toThrow();
    expect(() => parseEnv({ MONGODB_URI: '' })).toThrow();
    expect(() => parseEnv({ MONGODB_URI: 'http://not-mongo' })).toThrow();
  });

  it('rejects invalid PORT values', () => {
    expect(() =>
      parseEnv({ MONGODB_URI: TEST_MONGODB_URI, PORT: 'not-a-port' }),
    ).toThrow();
    expect(() =>
      parseEnv({ MONGODB_URI: TEST_MONGODB_URI, PORT: '70000' }),
    ).toThrow();
  });

  it('requires a non-default database name in MONGODB_URI when NODE_ENV=production', () => {
    // Valid production URIs
    expect(
      parseEnv({
        NODE_ENV: 'production',
        MONGODB_URI: 'mongodb+srv://cluster.example.mongodb.net/cybershieldai_prod',
      }).MONGODB_URI,
    ).toContain('/cybershieldai_prod');

    expect(
      parseEnv({
        NODE_ENV: 'production',
        MONGODB_URI:
          'mongodb+srv://user%40org:p%40ss%2Fword@cluster.example.mongodb.net/cybershieldai_prod?retryWrites=true&w=majority',
      }).NODE_ENV,
    ).toBe('production');

    expect(
      parseEnv({
        NODE_ENV: 'production',
        MONGODB_URI:
          'mongodb://user:pass@host1:27017,host2:27017/custom_prod_db?replicaSet=rs0',
      }).NODE_ENV,
    ).toBe('production');

    // Rejected production URIs: missing path, empty path, or default /test
    for (const badUri of [
      'mongodb+srv://user:secret@cluster.example.mongodb.net',
      'mongodb+srv://user:secret@cluster.example.mongodb.net?retryWrites=true',
      'mongodb+srv://user:secret@cluster.example.mongodb.net/',
      'mongodb+srv://user:secret@cluster.example.mongodb.net/?retryWrites=true',
      'mongodb+srv://user:secret@cluster.example.mongodb.net/test',
      'mongodb+srv://user:secret@cluster.example.mongodb.net/test?retryWrites=true',
      'mongodb://localhost:27017/TEST',
    ]) {
      let caughtError: unknown;
      try {
        parseEnv({ NODE_ENV: 'production', MONGODB_URI: badUri });
      } catch (err) {
        caughtError = err;
      }
      expect(caughtError).toBeDefined();
      // Never leak URI or credentials in validation error output
      expect(String(caughtError)).not.toContain('secret');
      expect(String(caughtError)).not.toContain(badUri);
    }

    // Preserves development and test compatibility without explicit DB path
    expect(
      parseEnv({
        NODE_ENV: 'development',
        MONGODB_URI: 'mongodb://localhost:27017',
      }).NODE_ENV,
    ).toBe('development');
    expect(
      parseEnv({
        NODE_ENV: 'test',
        MONGODB_URI: 'mongodb://localhost:27017/test',
      }).NODE_ENV,
    ).toBe('test');
  });
});

describe('GET /api/v1/health & /api/v1/health/ready', () => {
  const env = parseEnv({
    NODE_ENV: 'test',
    MONGODB_URI: TEST_MONGODB_URI,
    ALLOWED_ORIGINS: 'https://allowed.example.com',
  });
  let dbReady = true;
  const app = createApp(env, { checkDbReady: () => dbReady });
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

  it('returns 200 with safe health payload and Helmet headers', async () => {
    const res = await fetch(`${baseUrl}/api/v1/health`);
    expect(res.status).toBe(200);
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-powered-by')).toBeNull();

    const body = (await res.json()) as {
      success: boolean;
      data: { status: string; service: string; timestamp: string };
    };
    expect(body.success).toBe(true);
    expect(body.data.status).toBe('ok');
    expect(body.data.service).toBe('cybershield-ai-backend');
    expect(JSON.stringify(body)).not.toContain('MONGODB_URI');
  });

  it('returns 200 on /api/v1/health/ready when MongoDB is connected', async () => {
    dbReady = true;
    const res = await fetch(`${baseUrl}/api/v1/health/ready`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      success: boolean;
      data: { status: string; database: string };
    };
    expect(body.success).toBe(true);
    expect(body.data.status).toBe('ready');
    expect(body.data.database).toBe('connected');
  });

  it('returns 503 on /api/v1/health/ready when MongoDB is unavailable', async () => {
    dbReady = false;
    const res = await fetch(`${baseUrl}/api/v1/health/ready`);
    expect(res.status).toBe(503);
    const body = (await res.json()) as {
      success: boolean;
      error: { code: string; message: string };
    };
    expect(body.success).toBe(false);
    expect(body.error.code).toBe('SRV_002');
    expect(JSON.stringify(body)).not.toContain('mongodb');
  });

  it('returns 404 envelope for unknown routes', async () => {
    const res = await fetch(`${baseUrl}/api/v1/does-not-exist`);
    expect(res.status).toBe(404);
    const body = (await res.json()) as {
      success: boolean;
      error: { code: string };
    };
    expect(body.success).toBe(false);
    expect(body.error.code).toBe('NOT_001');
  });

  it('blocks disallowed CORS origins', async () => {
    const res = await fetch(`${baseUrl}/api/v1/health`, {
      headers: { Origin: 'https://evil.example.com' },
    });
    expect(res.status).toBe(403);
  });
});
