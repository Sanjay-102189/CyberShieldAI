import type { NextFunction, Request, Response } from 'express';
import { ZodError } from 'zod';
import { AppError } from '../utils/appError.js';

interface DiagnosticLog {
  errorClass: string;
  dbCode?: number;
  codeName?: string;
  validationPaths?: string[];
  message?: string;
  requestId?: string;
}

function sanitizeDiagnosticMessage(raw: string): string {
  return raw
    .replace(/mongodb(?:\+srv)?:\/\/[^\s'"]+/gi, '[REDACTED_URI]')
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED_TOKEN]')
    .replace(
      /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g,
      '[REDACTED_TOKEN]',
    )
    .replace(
      /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,
      '[REDACTED_EMAIL]',
    )
    .replace(/dup key:\s*\{[^}]*\}/gi, 'dup key: {[REDACTED]}')
    .replace(
      /\b(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|authorization|keyValue)\s*[:=]\s*(?:\{[^}]*\}|"[^"]*"|'[^']*'|\S+)/gi,
      '$1=[REDACTED]',
    )
    .replace(
      /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{3,4}[\s.-])\d{3,4}[\s.-]?\d{3,4}\b/g,
      '[REDACTED_PHONE]',
    )
    .replace(/\+\d{7,15}\b/g, '[REDACTED_PHONE]');
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null
    ? (value as Record<string, unknown>)
    : null;
}

function buildDiagnosticLog(err: unknown, req: Request): DiagnosticLog {
  const rec = asRecord(err);
  const cause = asRecord(rec?.cause);

  const errorClass = err instanceof Error ? err.name : typeof err;
  const dbCode =
    typeof rec?.code === 'number'
      ? rec.code
      : typeof cause?.code === 'number'
        ? cause.code
        : undefined;
  const codeName =
    typeof rec?.codeName === 'string'
      ? rec.codeName
      : typeof cause?.codeName === 'string'
        ? cause.codeName
        : undefined;

  const errorsObj = asRecord(rec?.errors);
  const validationPaths =
    errorsObj && Object.keys(errorsObj).length > 0
      ? Object.keys(errorsObj)
      : undefined;

  const rawMessage =
    err instanceof Error
      ? err.message
      : typeof err === 'string'
        ? err
        : undefined;
  const message =
    rawMessage && rawMessage.length > 0
      ? sanitizeDiagnosticMessage(rawMessage)
      : undefined;

  const requestId =
    req.header('x-request-id') ?? req.header('x-correlation-id') ?? undefined;

  return {
    errorClass,
    ...(dbCode !== undefined ? { dbCode } : {}),
    ...(codeName !== undefined ? { codeName } : {}),
    ...(validationPaths !== undefined ? { validationPaths } : {}),
    ...(message !== undefined ? { message } : {}),
    ...(requestId ? { requestId } : {}),
  };
}

export function globalErrorHandler(
  err: unknown,
  req: Request,
  res: Response,
  _next: NextFunction,
): void {
  if (err instanceof ZodError) {
    res.status(400).json({
      success: false,
      error: {
        code: 'VAL_001',
        message: 'Validation failed',
        details: err.flatten().fieldErrors,
      },
    });
    return;
  }

  if (err instanceof AppError) {
    res.status(err.httpStatus).json({
      success: false,
      error: {
        code: err.code,
        message: err.message,
      },
    });
    return;
  }

  if (process.env.NODE_ENV === 'development') {
    console.error('[SRV_001]', JSON.stringify(buildDiagnosticLog(err, req)));
  }

  res.status(500).json({
    success: false,
    error: {
      code: 'SRV_001',
      message: 'An internal server error occurred',
    },
  });
}
