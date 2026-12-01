import type { NextFunction, Request, Response } from 'express';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { globalErrorHandler } from '../src/middleware/errorHandler.js';
import { AppError } from '../src/utils/appError.js';

function createMockResponse() {
  const json = vi.fn();
  const status = vi.fn(() => ({ json }));
  return {
    res: { status } as unknown as Response,
    status,
    json,
  };
}

function createMockRequest(headers: Record<string, string> = {}): Request {
  const normalized = Object.fromEntries(
    Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]),
  );
  return {
    headers: {
      authorization: 'Bearer secret-firebase-id-token-value',
      ...normalized,
    },
    body: {
      email: 'body-secret@example.com',
      password: 'super-secret-password',
    },
    header: (name: string) => normalized[name.toLowerCase()],
  } as unknown as Request;
}

describe('globalErrorHandler', () => {
  const originalNodeEnv = process.env.NODE_ENV;
  const noopNext = vi.fn() as unknown as NextFunction;

  afterEach(() => {
    process.env.NODE_ENV = originalNodeEnv;
    vi.restoreAllMocks();
  });

  it('logs structured diagnostic metadata in development mode and returns SRV_001', () => {
    process.env.NODE_ENV = 'development';
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const err = Object.assign(new Error('Validation failed on user model'), {
      name: 'ValidationError',
      code: 13,
      codeName: 'Unauthorized',
      errors: {
        displayName: { path: 'displayName', value: 'x'.repeat(80) },
        email: { path: 'email', value: 'user@example.com' },
      },
    });

    const req = createMockRequest({ 'x-request-id': 'req-12345' });
    const { res, status, json } = createMockResponse();

    globalErrorHandler(err, req, res, noopNext);

    expect(status).toHaveBeenCalledWith(500);
    expect(json).toHaveBeenCalledWith({
      success: false,
      error: {
        code: 'SRV_001',
        message: 'An internal server error occurred',
      },
    });

    expect(errorSpy).toHaveBeenCalledTimes(1);
    const [prefix, payload] = errorSpy.mock.calls[0] as [string, string];
    expect(prefix).toBe('[SRV_001]');
    const parsed = JSON.parse(payload) as Record<string, unknown>;
    expect(parsed).toEqual({
      errorClass: 'ValidationError',
      dbCode: 13,
      codeName: 'Unauthorized',
      validationPaths: ['displayName', 'email'],
      message: 'Validation failed on user model',
      requestId: 'req-12345',
    });
  });

  it('redacts sensitive values and omits request body, auth headers, keyValue, and raw user docs', () => {
    process.env.NODE_ENV = 'development';
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const err = Object.assign(
      new Error(
        'E11000 duplicate key error collection: cybershield.users index: email_1 dup key: { email: "alice@example.com" } ' +
          'uri=mongodb+srv://admin:pass123@cluster0.mongodb.net/db ' +
          'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature ' +
          'phone=+1-555-123-4567 password=mySecretPassword123',
      ),
      {
        name: 'MongoServerError',
        code: 11000,
        codeName: 'DuplicateKey',
        keyValue: { email: 'alice@example.com' },
        userDoc: { firebaseUid: 'uid-1', email: 'alice@example.com' },
      },
    );

    const req = createMockRequest();
    const { res } = createMockResponse();

    globalErrorHandler(err, req, res, noopNext);

    expect(errorSpy).toHaveBeenCalledTimes(1);
    const logged = String(errorSpy.mock.calls[0]?.[1] ?? '');

    expect(logged).not.toContain('alice@example.com');
    expect(logged).not.toContain('body-secret@example.com');
    expect(logged).not.toContain('super-secret-password');
    expect(logged).not.toContain('secret-firebase-id-token-value');
    expect(logged).not.toContain('mongodb+srv://');
    expect(logged).not.toContain('pass123');
    expect(logged).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(logged).not.toContain('+1-555-123-4567');
    expect(logged).not.toContain('mySecretPassword123');
    expect(logged).not.toContain('keyValue');
    expect(logged).not.toContain('userDoc');
    expect(logged).toContain('"dbCode":11000');
    expect(logged).toContain('"codeName":"DuplicateKey"');
  });

  it.each(['production', 'test', 'staging', undefined])(
    'does not emit diagnostic logs when NODE_ENV=%s while preserving SRV_001',
    (nodeEnv) => {
      if (nodeEnv === undefined) {
        delete process.env.NODE_ENV;
      } else {
        process.env.NODE_ENV = nodeEnv;
      }
      const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

      const req = createMockRequest({ 'x-request-id': 'req-non-dev-1' });
      const { res, status, json } = createMockResponse();

      globalErrorHandler(new Error('Database failure'), req, res, noopNext);

      expect(errorSpy).not.toHaveBeenCalled();
      expect(status).toHaveBeenCalledWith(500);
      expect(json).toHaveBeenCalledWith({
        success: false,
        error: {
          code: 'SRV_001',
          message: 'An internal server error occurred',
        },
      });
    },
  );

  it('preserves AppError and ZodError handling without diagnostic logging', () => {
    process.env.NODE_ENV = 'development';
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const req = createMockRequest();
    const appRes = createMockResponse();
    globalErrorHandler(
      new AppError('AUTH_005', 'Account is suspended or deleted', 403),
      req,
      appRes.res,
      noopNext,
    );
    expect(appRes.status).toHaveBeenCalledWith(403);
    expect(appRes.json).toHaveBeenCalledWith({
      success: false,
      error: {
        code: 'AUTH_005',
        message: 'Account is suspended or deleted',
      },
    });

    const zodRes = createMockResponse();
    const parsed = z.object({ name: z.string() }).safeParse({});
    if (!parsed.success) {
      globalErrorHandler(parsed.error, req, zodRes.res, noopNext);
    }
    expect(zodRes.status).toHaveBeenCalledWith(400);
    expect(zodRes.json).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        error: expect.objectContaining({
          code: 'VAL_001',
          message: 'Validation failed',
        }),
      }),
    );

    expect(errorSpy).not.toHaveBeenCalled();
  });
});
