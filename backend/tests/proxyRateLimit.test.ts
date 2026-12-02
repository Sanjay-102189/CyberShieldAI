import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { parseEnv } from '../src/config/env.js';

describe('TRUST_PROXY_HOPS & proxy-aware rate limiting', () => {
  const servers: Server[] = [];

  afterEach(async () => {
    await Promise.all(
      servers.splice(0).map(
        (server) =>
          new Promise<void>((resolve, reject) => {
            server.close((err) => (err ? reject(err) : resolve()));
          }),
      ),
    );
  });

  it('defaults TRUST_PROXY_HOPS to 0, accepts 0..5, and rejects out-of-range values', () => {
    const base = {
      MONGODB_URI: 'mongodb://127.0.0.1:27017/cybershield_test',
    };

    expect(parseEnv(base).TRUST_PROXY_HOPS).toBe(0);
    expect(parseEnv({ ...base, TRUST_PROXY_HOPS: '1' }).TRUST_PROXY_HOPS).toBe(1);
    expect(parseEnv({ ...base, TRUST_PROXY_HOPS: '5' }).TRUST_PROXY_HOPS).toBe(5);
    expect(() => parseEnv({ ...base, TRUST_PROXY_HOPS: '-1' })).toThrow();
    expect(() => parseEnv({ ...base, TRUST_PROXY_HOPS: '6' })).toThrow();
    expect(() => parseEnv({ ...base, TRUST_PROXY_HOPS: 'true' })).toThrow();
  });

  it('isolates rate limits by rightmost X-Forwarded-For IP behind 1 proxy hop and resists forged leftmost headers', async () => {
    const env = parseEnv({
      NODE_ENV: 'production',
      MONGODB_URI: 'mongodb://127.0.0.1:27017/cybershield_prod',
      TRUST_PROXY_HOPS: '1',
      RATE_LIMIT_WINDOW_MS: '60000',
      RATE_LIMIT_MAX: '2',
    });

    const app = createApp(env, { checkDbReady: () => true });
    expect(app.get('trust proxy')).toBe(1);

    const server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    servers.push(server);
    const { port } = server.address() as AddressInfo;
    const url = `http://127.0.0.1:${port}/api/v1/health`;

    // Client A: 2 requests succeed, 3rd is rate-limited
    const r1 = await fetch(url, {
      headers: { 'x-forwarded-for': '203.0.113.10' },
    });
    const r2 = await fetch(url, {
      headers: { 'x-forwarded-for': '198.51.100.1, 203.0.113.10' },
    });
    const r3 = await fetch(url, {
      headers: { 'x-forwarded-for': '198.51.100.2, 203.0.113.10' },
    });

    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    // Forged leftmost IP cannot bypass limit because trust proxy=1 uses rightmost IP (203.0.113.10)
    expect(r3.status).toBe(429);
    const body3 = (await r3.json()) as {
      success: boolean;
      error: { code: string };
    };
    expect(body3.success).toBe(false);
    expect(body3.error.code).toBe('RATE_001');

    // Client B has an independent rate-limit bucket
    const rOtherClient = await fetch(url, {
      headers: { 'x-forwarded-for': '203.0.113.20' },
    });
    expect(rOtherClient.status).toBe(200);
  });
});
