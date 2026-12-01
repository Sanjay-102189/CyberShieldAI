import type { NextFunction, Request, Response } from 'express';
import { z } from 'zod';
import { FileValidationError } from '../domain/threat/fileAnalyzer.js';
import {
  MAX_MESSAGE_LENGTH,
  MessageValidationError,
} from '../domain/threat/messageAnalyzer.js';
import { UrlValidationError } from '../domain/threat/urlValidator.js';
import type { AIExplanationService } from '../services/ai/aiExplanation.service.js';
import type { ScanApplicationService } from '../services/threat/scanApplication.service.js';
import { AppError } from '../utils/appError.js';

export const scanUrlBodySchema = z
  .object({
    url: z.string().trim().min(1, 'URL is required').max(2048),
  })
  .strict();

export const messageScanBodySchema = z
  .object({
    message: z
      .string()
      .trim()
      .min(1, 'Message is required')
      .max(MAX_MESSAGE_LENGTH),
    channel: z.enum(['sms', 'email', 'chat', 'other']).optional(),
  })
  .strict();

const UUID_V4_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export const listScansQuerySchema = z
  .object({
    page: z.coerce.number().int().min(1).default(1),
    limit: z.coerce.number().int().min(1).max(50).default(20),
    sort: z.enum(['newest', 'oldest']).default('newest'),
    verdict: z
      .enum(['SAFE', 'MALICIOUS', 'SUSPICIOUS', 'INCONCLUSIVE'])
      .optional(),
    scanType: z.enum(['URL', 'MESSAGE', 'FILE']).optional(),
  })
  .strict();

export const scanIdParamsSchema = z
  .object({
    scanId: z
      .string()
      .regex(UUID_V4_REGEX, 'scanId must be a valid UUID v4'),
  })
  .strict();

function toSanitizedUrlValidationMessage(err: UrlValidationError): string {
  switch (err.code) {
    case 'EMPTY_URL':
      return 'URL must not be empty';
    case 'URL_TOO_LONG':
      return 'URL exceeds maximum allowed length of 2048 characters';
    case 'MALFORMED_URL':
      return 'URL is malformed';
    case 'UNSUPPORTED_SCHEME':
      return 'Only http and https URL schemes are supported';
    case 'EMBEDDED_CREDENTIALS':
      return 'URLs with embedded credentials are not permitted';
    case 'INVALID_HOSTNAME':
      return 'URL hostname is invalid';
    case 'SSRF_BLOCKED_DESTINATION':
      return 'Local, private, loopback, or reserved destinations are not permitted';
  }
}

export function createScanController(
  scanApplicationService: Pick<
    ScanApplicationService,
    | 'executeAndPersistUrlScan'
    | 'executeAndPersistMessageScan'
    | 'listScans'
    | 'getScanDetails'
    | 'deleteScan'
    | 'deleteAllScans'
  > &
    Partial<
      Pick<
        ScanApplicationService,
        'saveAIExplanation' | 'executeAndPersistFileScan'
      >
    >,
  aiExplanationService?: Pick<AIExplanationService, 'explainScan'>,
) {
  return {
    async scanUrl(
      req: Request,
      res: Response,
      next: NextFunction,
    ): Promise<void> {
      const uid = req.account?.uid;
      if (!uid) {
        next(new AppError('AUTH_001', 'Authentication required', 401));
        return;
      }

      const { url } = req.body as z.infer<typeof scanUrlBodySchema>;
      const abortController = new AbortController();

      const onResponseClose = (): void => {
        if (!res.writableEnded) {
          abortController.abort('Client disconnected');
        }
      };

      res.once('close', onResponseClose);

      try {
        const result = await scanApplicationService.executeAndPersistUrlScan(
          uid,
          { url },
          abortController.signal,
        );

        if (
          abortController.signal.aborted ||
          res.writableEnded ||
          res.destroyed
        ) {
          return;
        }

        res.status(result.persisted ? 201 : 200).json({
          success: true,
          data: result,
        });
      } catch (err) {
        if (
          abortController.signal.aborted ||
          res.writableEnded ||
          res.destroyed
        ) {
          return;
        }

        if (err instanceof Error && err.name === 'AbortError') {
          return;
        }

        if (err instanceof UrlValidationError) {
          next(
            new AppError(
              'SCAN_001',
              toSanitizedUrlValidationMessage(err),
              400,
            ),
          );
          return;
        }

        next(err);
      } finally {
        res.removeListener('close', onResponseClose);
      }
    },

    async scanMessage(
      req: Request,
      res: Response,
      next: NextFunction,
    ): Promise<void> {
      const uid = req.account?.uid;
      if (!uid) {
        next(new AppError('AUTH_001', 'Authentication required', 401));
        return;
      }

      const { message, channel } = req.body as z.infer<
        typeof messageScanBodySchema
      >;
      const abortController = new AbortController();

      const onResponseClose = (): void => {
        if (!res.writableEnded) {
          abortController.abort('Client disconnected');
        }
      };

      res.once('close', onResponseClose);

      try {
        if (
          abortController.signal.aborted ||
          res.writableEnded ||
          res.destroyed
        ) {
          return;
        }

        const result =
          await scanApplicationService.executeAndPersistMessageScan(
            uid,
            { message, channel },
            abortController.signal,
          );

        if (
          abortController.signal.aborted ||
          res.writableEnded ||
          res.destroyed
        ) {
          return;
        }

        res.status(result.persisted ? 201 : 200).json({
          success: true,
          data: result,
        });
      } catch (err) {
        if (
          abortController.signal.aborted ||
          res.writableEnded ||
          res.destroyed
        ) {
          return;
        }

        if (err instanceof Error && err.name === 'AbortError') {
          return;
        }

        if (err instanceof MessageValidationError) {
          next(new AppError('VAL_001', err.message, 400));
          return;
        }

        next(err);
      } finally {
        res.removeListener('close', onResponseClose);
      }
    },

    async scanFile(
      req: Request,
      res: Response,
      next: NextFunction,
    ): Promise<void> {
      const uid = req.account?.uid;
      if (!uid) {
        next(new AppError('AUTH_001', 'Authentication required', 401));
        return;
      }

      if (!scanApplicationService.executeAndPersistFileScan) {
        next(
          new AppError(
            'INTERNAL_001',
            'File scanning service is not configured',
            503,
          ),
        );
        return;
      }

      const uploadedFile = (
        req as Request & { file?: { originalname: string; buffer: Buffer } }
      ).file;
      if (!uploadedFile) {
        next(new AppError('VAL_001', 'A file upload is required', 400));
        return;
      }

      const rawAllowHashLookup = (req.body as Record<string, unknown> | undefined)
        ?.allowHashLookup;
      let allowHashLookup = false;
      if (rawAllowHashLookup !== undefined) {
        if (rawAllowHashLookup === 'true') {
          allowHashLookup = true;
        } else if (rawAllowHashLookup === 'false') {
          allowHashLookup = false;
        } else {
          next(
            new AppError(
              'VAL_001',
              'allowHashLookup must be "true" or "false"',
              400,
            ),
          );
          return;
        }
      }

      const abortController = new AbortController();
      const onResponseClose = (): void => {
        if (!res.writableEnded) {
          abortController.abort('Client disconnected');
        }
      };

      res.once('close', onResponseClose);

      try {
        if (
          abortController.signal.aborted ||
          res.writableEnded ||
          res.destroyed
        ) {
          return;
        }

        const result =
          await scanApplicationService.executeAndPersistFileScan(
            uid,
            {
              fileName: uploadedFile.originalname,
              buffer: uploadedFile.buffer,
              allowHashLookup,
            },
            abortController.signal,
          );

        if (
          abortController.signal.aborted ||
          res.writableEnded ||
          res.destroyed
        ) {
          return;
        }

        res.status(result.persisted ? 201 : 200).json({
          success: true,
          data: result,
        });
      } catch (err) {
        if (
          abortController.signal.aborted ||
          res.writableEnded ||
          res.destroyed
        ) {
          return;
        }

        if (err instanceof Error && err.name === 'AbortError') {
          return;
        }

        if (err instanceof FileValidationError) {
          if (err.code === 'FILE_TOO_LARGE') {
            next(new AppError('PAYLOAD_TOO_LARGE', err.message, 413));
            return;
          }
          next(new AppError('VAL_001', err.message, 400));
          return;
        }

        next(err);
      } finally {
        res.removeListener('close', onResponseClose);
      }
    },

    async listScans(
      req: Request,
      res: Response,
      next: NextFunction,
    ): Promise<void> {
      try {
        const uid = req.account?.uid;
        if (!uid) {
          throw new AppError('AUTH_001', 'Authentication required', 401);
        }

        const query = (res.locals.validatedQuery ??
          listScansQuerySchema.parse(req.query ?? {})) as z.infer<
          typeof listScansQuerySchema
        >;

        const result = await scanApplicationService.listScans(uid, query);
        res.status(200).json({
          success: true,
          data: result,
        });
      } catch (err) {
        next(err);
      }
    },

    async getScanById(
      req: Request,
      res: Response,
      next: NextFunction,
    ): Promise<void> {
      try {
        const uid = req.account?.uid;
        if (!uid) {
          throw new AppError('AUTH_001', 'Authentication required', 401);
        }

        const { scanId } = (res.locals.validatedParams ??
          scanIdParamsSchema.parse(req.params ?? {})) as z.infer<
          typeof scanIdParamsSchema
        >;

        const detail = await scanApplicationService.getScanDetails(uid, scanId);
        if (!detail) {
          throw new AppError('SCAN_002', 'Scan not found', 404);
        }

        res.status(200).json({
          success: true,
          data: detail,
        });
      } catch (err) {
        next(err);
      }
    },

    async deleteScanById(
      req: Request,
      res: Response,
      next: NextFunction,
    ): Promise<void> {
      try {
        const uid = req.account?.uid;
        if (!uid) {
          throw new AppError('AUTH_001', 'Authentication required', 401);
        }

        const { scanId } = (res.locals.validatedParams ??
          scanIdParamsSchema.parse(req.params ?? {})) as z.infer<
          typeof scanIdParamsSchema
        >;

        const result = await scanApplicationService.deleteScan(uid, scanId);
        if (!result.deleted) {
          throw new AppError('SCAN_002', 'Scan not found', 404);
        }

        res.status(200).json({
          success: true,
          data: {
            scanId: result.scanId,
            deleted: true,
          },
        });
      } catch (err) {
        next(err);
      }
    },

    async deleteAllScans(
      req: Request,
      res: Response,
      next: NextFunction,
    ): Promise<void> {
      try {
        const uid = req.account?.uid;
        if (!uid) {
          throw new AppError('AUTH_001', 'Authentication required', 401);
        }

        const result = await scanApplicationService.deleteAllScans(uid);
        res.status(200).json({
          success: true,
          data: result,
        });
      } catch (err) {
        next(err);
      }
    },

    async explainScanById(
      req: Request,
      res: Response,
      next: NextFunction,
    ): Promise<void> {
      const uid = req.account?.uid;
      if (!uid) {
        next(new AppError('AUTH_001', 'Authentication required', 401));
        return;
      }

      if (!aiExplanationService) {
        next(
          new AppError(
            'INTERNAL_001',
            'AI explanation service is not configured',
            503,
          ),
        );
        return;
      }

      const abortController = new AbortController();
      const onResponseClose = (): void => {
        if (!res.writableEnded) {
          abortController.abort('Client disconnected');
        }
      };

      res.once('close', onResponseClose);

      try {
        if (
          abortController.signal.aborted ||
          res.writableEnded ||
          res.destroyed
        ) {
          return;
        }

        const { scanId } = (res.locals.validatedParams ??
          scanIdParamsSchema.parse(req.params ?? {})) as z.infer<
          typeof scanIdParamsSchema
        >;

        const detail = await scanApplicationService.getScanDetails(uid, scanId);

        if (
          abortController.signal.aborted ||
          res.writableEnded ||
          res.destroyed
        ) {
          return;
        }

        if (!detail) {
          throw new AppError('SCAN_002', 'Scan not found', 404);
        }

        if (detail.aiExplanation) {
          res.status(200).json({
            success: true,
            data: detail.aiExplanation,
          });
          return;
        }

        const explanation = await aiExplanationService.explainScan(
          detail,
          abortController.signal,
        );

        if (
          abortController.signal.aborted ||
          res.writableEnded ||
          res.destroyed
        ) {
          return;
        }

        let responsePayload = explanation;
        if (
          explanation.generatedBy === 'ai' &&
          scanApplicationService.saveAIExplanation
        ) {
          try {
            const persisted = await scanApplicationService.saveAIExplanation(
              uid,
              scanId,
              explanation,
            );
            if (persisted) {
              responsePayload = {
                ...persisted,
                scanId: detail.scanId,
                verdict: detail.verdict,
              };
            }
          } catch (persistErr) {
            if (process.env.NODE_ENV !== 'production') {
              const errorClass =
                persistErr instanceof Error
                  ? persistErr.name
                  : typeof persistErr;
              const errorCode =
                typeof (persistErr as { code?: unknown } | null)?.code ===
                'string'
                  ? (persistErr as { code: string }).code
                  : undefined;
              console.warn(
                '[AI_EXPLAIN]',
                JSON.stringify({
                  event: 'ai_explanation_persistence_failed',
                  errorClass,
                  ...(errorCode ? { errorCode } : {}),
                }),
              );
            }
          }
        }

        res.status(200).json({
          success: true,
          data: responsePayload,
        });
      } catch (err) {
        if (
          abortController.signal.aborted ||
          res.writableEnded ||
          res.destroyed
        ) {
          return;
        }

        if (err instanceof Error && err.name === 'AbortError') {
          return;
        }

        next(err);
      } finally {
        res.removeListener('close', onResponseClose);
      }
    },
  };
}
