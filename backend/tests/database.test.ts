import { beforeEach, describe, expect, it, vi } from 'vitest';
import mongoose from 'mongoose';
import {
  classifyDatabaseError,
  connectToDatabase,
  disconnectFromDatabase,
  extractDatabaseErrorDetails,
  sanitizeErrorText,
} from '../src/config/database.js';
import { parseEnv } from '../src/config/env.js';
import { startServer } from '../src/server.js';

describe('MongoDB connection & server lifecycle', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('connects to MongoDB successfully and prevents duplicate concurrent connections', async () => {
    let readyState = 0;
    Object.defineProperty(mongoose.connection, 'readyState', {
      configurable: true,
      get: () => readyState,
    });

    const connectSpy = vi
      .spyOn(mongoose, 'connect')
      .mockImplementation(async () => {
        await new Promise((resolve) => setTimeout(resolve, 15));
        readyState = 1;
        return mongoose;
      });

    await Promise.all([
      connectToDatabase('mongodb://localhost:27017/test_db'),
      connectToDatabase('mongodb://localhost:27017/test_db'),
    ]);

    expect(connectSpy).toHaveBeenCalledTimes(1);

    // Calling again when readyState === 1 reuses existing connection.
    await connectToDatabase('mongodb://localhost:27017/test_db');
    expect(connectSpy).toHaveBeenCalledTimes(1);

    const disconnectSpy = vi
      .spyOn(mongoose, 'disconnect')
      .mockImplementation(async () => {
        readyState = 0;
      });
    await disconnectFromDatabase();
    expect(disconnectSpy).toHaveBeenCalledTimes(1);
  });

  it('handles initial MongoDB connection failure safely without exposing URI', async () => {
    Object.defineProperty(mongoose.connection, 'readyState', {
      configurable: true,
      get: () => 0,
    });

    vi.spyOn(mongoose, 'connect').mockRejectedValueOnce(
      new Error('bad auth mongodb+srv://secretUser:secretPass@cluster.mongodb.net'),
    );

    await expect(
      connectToDatabase('mongodb+srv://secretUser:secretPass@cluster.mongodb.net/db'),
    ).rejects.toThrow('authentication failed');
  });

  it('classifies DNS/SRV, auth, IP allowlist, timeout, and malformed URI errors safely', () => {
    expect(
      classifyDatabaseError({
        name: 'MongoParseError',
        message: 'Invalid scheme, expected connection string to start with mongodb://',
      }),
    ).toContain('malformed URI');

    expect(
      classifyDatabaseError({
        name: 'MongoServerError',
        code: 18,
        codeName: 'AuthenticationFailed',
        message: 'Authentication failed for secretUser',
      }),
    ).toContain('authentication failed');

    expect(
      classifyDatabaseError({
        code: 'ENOTFOUND',
        syscall: 'querySrv',
        message: 'querySrv ENOTFOUND _mongodb._tcp.bad.mongodb.net',
      }),
    ).toContain('DNS/SRV resolution error');

    expect(
      classifyDatabaseError({
        name: 'MongooseServerSelectionError',
        message: 'Could not connect to any servers in your MongoDB Atlas cluster. Make sure your current IP address is on your Atlas whitelist.',
      }),
    ).toContain('IP address not in Atlas allowlist');

    expect(
      classifyDatabaseError({
        name: 'MongooseServerSelectionError',
        message: 'Server selection timed out after 5000 ms',
      }),
    ).toContain('timed out');

    expect(
      classifyDatabaseError({
        name: 'MongooseServerSelectionError',
        message: 'ReplicaSetNoPrimary',
        reason: {
          type: 'ReplicaSetNoPrimary',
          servers: new Map([
            [
              'host:27017',
              {
                error: {
                  name: 'MongoNetworkError',
                  message: 'tlsv1 alert internal error',
                },
              },
            ],
          ]),
        },
      }),
    ).toContain('TLS/SSL handshake error');
  });

  it('sanitizes URIs and credentials from error details', () => {
    const raw =
      'connect failed for mongodb+srv://admin:s3cr3tPass@cluster0.xyz.mongodb.net/db';
    expect(sanitizeErrorText(raw)).not.toContain('admin');
    expect(sanitizeErrorText(raw)).not.toContain('s3cr3tPass');

    const details = extractDatabaseErrorDetails({
      name: 'MongoServerSelectionError',
      message: raw,
      cause: { name: 'Error', code: 'ETIMEDOUT', message: 'timed out' },
    });
    expect(details.message).not.toContain('s3cr3tPass');
    expect(details.cause?.code).toBe('ETIMEDOUT');
  });

  it('does not start HTTP server if MongoDB connection fails', async () => {
    const createAppSpy = vi.fn();

    await expect(
      startServer({
        loadEnvFn: () => ({
          ...parseEnv({
            MONGODB_URI: 'mongodb://localhost:27017/test_db',
          }),
          PORT: 0,
        }),
        connectDbFn: vi.fn().mockRejectedValueOnce(new Error('DB down')),
        initFirebaseFn: vi.fn(),
        createAppFn: createAppSpy,
      }),
    ).rejects.toThrow('DB down');

    expect(createAppSpy).not.toHaveBeenCalled();
  });

  it('closes HTTP server and disconnects MongoDB on graceful shutdown', async () => {
    const disconnectDbFn = vi.fn().mockResolvedValue(undefined);
    const running = await startServer({
      loadEnvFn: () => ({
        ...parseEnv({
          MONGODB_URI: 'mongodb://localhost:27017/test_db',
        }),
        PORT: 0,
      }),
      connectDbFn: vi.fn().mockResolvedValue(undefined),
      initFirebaseFn: vi.fn(),
      disconnectDbFn,
    });

    expect(running.server.listening).toBe(true);

    await running.shutdown('SIGTERM');
    expect(running.server.listening).toBe(false);
    expect(disconnectDbFn).toHaveBeenCalledTimes(1);
  });
});
