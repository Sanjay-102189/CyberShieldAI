import { z } from 'zod';
import {
  mapVerdictToRiskLevel,
  type AIExplanationInput,
  type AIExplanationResponse,
  type AIProviderStructuredOutput,
  type AISanitizedEvidenceItem,
} from '../../domain/ai/aiExplanation.types.js';
import type { AIExplanationProvider } from '../../domain/ai/aiProvider.interface.js';
import type { ThreatVerdict } from '../../domain/threat/threat.types.js';
import type { ScanDetailApplicationResult } from '../threat/scanApplication.service.js';

export const DEFAULT_AI_PROVIDER_TIMEOUT_MS = 8000;
export const MAX_AI_EVIDENCE_ITEMS = 5;
export const MAX_AI_EVIDENCE_SUMMARY_CHARS = 240;
export const MAX_AI_FIELD_CHARS = 64;
export const MAX_AI_RULE_DESC_CHARS = 160;
export const MAX_AI_TOTAL_INPUT_CHARS = 3000;

export const EXPIRED_EVIDENCE_RETENTION_NOTE =
  'Detailed evidence has expired; only the retained scan summary is available. Do not invent findings.';

const CONTROL_CHAR_REGEX = /[\u0000-\u001f\u007f]/g;
const URL_IN_TEXT_REGEX = /https?:\/\/[^\s<>"'`]+/gi;

const RULE_DESCRIPTION_MAP: Record<string, string> = {
  SAFE_MINIMUM_EVIDENCE_MET:
    'All queried providers completed with high engine coverage and zero malicious or suspicious detections.',
  STRONG_MALICIOUS_EVIDENCE:
    'Credible high-severity detections met the deterministic malicious threshold.',
  SUSPICIOUS_INDICATORS_PRESENT:
    'Low-volume detections or suspicious indicators were observed without meeting confirmed malicious thresholds.',
  CONFLICTING_PROVIDER_EVIDENCE:
    'Providers returned conflicting results (strong malicious detections from one source and clean high-coverage results from another).',
  NO_PROVIDER_EVIDENCE:
    'No threat intelligence providers were queried; verdict cannot be classified as SAFE.',
  ALL_PROVIDERS_UNAVAILABLE_OR_FAILED:
    'All queried threat intelligence providers failed, timed out, or were unavailable.',
  INCOMPLETE_PROVIDER_COVERAGE:
    'One or more threat intelligence providers failed or returned incomplete results.',
  INSUFFICIENT_ENGINE_COVERAGE:
    'Completed provider results had zero detections but did not meet minimum engine coverage thresholds for SAFE.',
  DUPLICATE_PROVIDER_IDENTITY:
    'Duplicate or invalid provider identities were detected and excluded from consensus.',
  MESSAGE_CREDENTIAL_REQUEST:
    'Message requested sensitive credentials, verification codes, or authentication secrets.',
  MESSAGE_URGENCY_COERCION:
    'Message used urgency or account-suspension coercion language.',
  MESSAGE_IMPERSONATION_CLAIM:
    'Message claimed authority or institutional support identity.',
  MESSAGE_FINANCIAL_LURE:
    'Message contained financial reward, refund, or payment transfer lure language.',
  MESSAGE_SUSPICIOUS_LINK_PATTERN:
    'Message contained shortened, defanged, or call-to-action phishing link patterns.',
  MESSAGE_CREDENTIAL_HARVESTING_COMBO:
    'Message combined active credential harvesting with urgency, impersonation, or external link indicators.',
  MESSAGE_MULTI_SIGNAL_PHISHING:
    'Multiple independent social-engineering and phishing indicators co-occurred in the message.',
  MESSAGE_BLOCKED_OR_CREDENTIAL_URL:
    'Message contained a URL with embedded credentials or a blocked local/private network destination.',
  MESSAGE_MALFORMED_URL:
    'Message contained a malformed or invalid HTTP/HTTPS URL that could not be validated.',
  MESSAGE_URL_LIMIT_EXCEEDED:
    'Message contained more than three unique valid URLs; remaining URLs were not scanned.',
  MESSAGE_CONTAINS_MALICIOUS_URL:
    'One or more extracted URLs were classified as MALICIOUS by threat intelligence.',
  MESSAGE_CONTAINS_SUSPICIOUS_URL:
    'One or more extracted URLs were classified as SUSPICIOUS by threat intelligence.',
  MESSAGE_ALL_URLS_SAFE:
    'All extracted URLs completed high-coverage threat checks with zero malicious or suspicious detections.',
  MESSAGE_NO_URLS_OR_INDICATORS:
    'No URLs or phishing indicators were detected; absence of detected indicators does not establish safety.',
  MESSAGE_INCOMPLETE_URL_COVERAGE:
    'Extracted URL threat coverage was incomplete, unavailable, or truncated.',
};

export const aiProviderStructuredOutputSchema = z
  .object({
    summary: z.string().trim().min(10).max(500),
    keyFindings: z.array(z.string().trim().min(3).max(240)).min(1).max(5),
    recommendedActions: z
      .array(z.string().trim().min(3).max(240))
      .min(1)
      .max(4),
    limitations: z.string().trim().min(5).max(300),
  })
  .strict();

export interface AIExplanationServiceOptions {
  /** Ordered AI providers (e.g. [geminiProvider, groqProvider]). */
  providers?: readonly AIExplanationProvider[];
  /** Timeout per AI provider call in milliseconds. Defaults to 8000ms. */
  providerTimeoutMs?: number;
  /** Optional clock for deterministic testing. */
  now?: () => Date;
}

function stripControlCharsAndNormalize(value: string, maxLen: number): string {
  const cleaned = value
    .replace(CONTROL_CHAR_REGEX, ' ')
    .replace(URL_IN_TEXT_REGEX, '[redacted-url]')
    .replace(/\s+/g, ' ')
    .trim();
  if (cleaned.length <= maxLen) {
    return cleaned;
  }
  return `${cleaned.slice(0, Math.max(0, maxLen - 3)).trimEnd()}...`;
}

function createAbortError(reason?: unknown): Error {
  if (reason instanceof Error && reason.name === 'AbortError') {
    return reason;
  }
  const message =
    typeof reason === 'string' && reason.trim().length > 0
      ? reason
      : 'AI explanation request was cancelled';
  const err = new Error(message);
  err.name = 'AbortError';
  return err;
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === 'AbortError';
}

interface AIExplanationDiagnosticEvent {
  event:
    | 'provider_attempt'
    | 'provider_success'
    | 'provider_output_rejected'
    | 'provider_failure'
    | 'fallback_used';
  providerName: string;
  failureCategory?: string;
  httpStatus?: number;
  errorClass?: string;
  validationPaths?: string[];
  finishReason?: string;
}

const ALLOWED_DIAGNOSTIC_EVENTS = new Set<AIExplanationDiagnosticEvent['event']>([
  'provider_attempt',
  'provider_success',
  'provider_output_rejected',
  'provider_failure',
  'fallback_used',
]);

const ALLOWED_PROVIDER_NAMES = new Set<string>([
  'gemini',
  'groq',
  'deterministic-template',
]);

const ALLOWED_FAILURE_CATEGORIES = new Set<string>([
  'TIMEOUT',
  'NETWORK_ERROR',
  'HTTP_ERROR',
  'API_KEY_INVALID',
  'API_KEY_SERVICE_BLOCKED',
  'INVALID_ARGUMENT',
  'FAILED_PRECONDITION',
  'RESPONSE_TOO_LARGE',
  'STREAM_ERROR',
  'MALFORMED_JSON',
  'PROMPT_BLOCKED',
  'INCOMPLETE_FINISH_REASON',
  'UNEXPECTED_STRUCTURE',
  'MALFORMED_STRUCTURED_JSON',
  'SCHEMA_VALIDATION_FAILED',
  'SANITIZED_SCHEMA_VALIDATION_FAILED',
  'VERDICT_CONTRADICTION',
  'PROVIDER_ERROR',
]);

const ALLOWED_ERROR_CLASSES = new Set<string>([
  'GeminiProviderError',
  'GroqProviderError',
  'AIProviderTimeoutError',
  'Error',
  'TypeError',
  'SyntaxError',
  'RangeError',
  'AbortError',
  'string',
  'object',
]);

const ALLOWED_FINISH_REASONS = new Set<string>([
  'STOP',
  'MAX_TOKENS',
  'SAFETY',
  'RECITATION',
  'LANGUAGE',
  'OTHER',
  'BLOCKLIST',
  'PROHIBITED_CONTENT',
  'SPII',
  'MALFORMED_FUNCTION_CALL',
  'FINISH_REASON_UNSPECIFIED',
  'stop',
  'length',
  'content_filter',
  'tool_calls',
]);

function allowlistDiagnosticToken(
  raw: string,
  allowed: ReadonlySet<string>,
): string {
  return allowed.has(raw) ? raw : 'unknown';
}

function sanitizeValidationPaths(
  paths: readonly string[] | undefined,
): string[] | undefined {
  if (!paths || paths.length === 0) {
    return undefined;
  }
  const sanitized = paths
    .slice(0, 10)
    .map((p) => p.replace(/[\u0000-\u001f\u007f]/g, '').trim())
    .filter((p) => /^[A-Za-z0-9_.()-]{1,48}$/.test(p));
  return sanitized.length > 0 ? sanitized : undefined;
}

function buildSanitizedDiagnosticPayload(
  payload: AIExplanationDiagnosticEvent,
): AIExplanationDiagnosticEvent | null {
  if (!ALLOWED_DIAGNOSTIC_EVENTS.has(payload.event)) {
    return null;
  }

  const sanitizedPaths = sanitizeValidationPaths(payload.validationPaths);

  return {
    event: payload.event,
    providerName: allowlistDiagnosticToken(
      payload.providerName,
      ALLOWED_PROVIDER_NAMES,
    ),
    ...(payload.failureCategory !== undefined
      ? {
          failureCategory: allowlistDiagnosticToken(
            payload.failureCategory,
            ALLOWED_FAILURE_CATEGORIES,
          ),
        }
      : {}),
    ...(typeof payload.httpStatus === 'number' &&
    Number.isInteger(payload.httpStatus) &&
    payload.httpStatus >= 100 &&
    payload.httpStatus <= 599
      ? { httpStatus: payload.httpStatus }
      : {}),
    ...(payload.errorClass !== undefined
      ? {
          errorClass: allowlistDiagnosticToken(
            payload.errorClass,
            ALLOWED_ERROR_CLASSES,
          ),
        }
      : {}),
    ...(sanitizedPaths ? { validationPaths: sanitizedPaths } : {}),
    ...(payload.finishReason !== undefined
      ? {
          finishReason: allowlistDiagnosticToken(
            payload.finishReason,
            ALLOWED_FINISH_REASONS,
          ),
        }
      : {}),
  };
}

function logAIDiagnostic(
  level: 'info' | 'warn',
  payload: AIExplanationDiagnosticEvent,
): void {
  const nodeEnv = process.env.NODE_ENV;
  if (nodeEnv !== 'development' && nodeEnv !== 'production') {
    return;
  }
  const sanitized = buildSanitizedDiagnosticPayload(payload);
  if (!sanitized) {
    return;
  }
  const serialized = JSON.stringify(sanitized);
  if (level === 'warn') {
    console.warn('[AI_EXPLAIN]', serialized);
  } else {
    console.info('[AI_EXPLAIN]', serialized);
  }
}

function extractZodIssuePaths(err: z.ZodError): string[] {
  return err.issues.map((issue) =>
    issue.path.length > 0 ? issue.path.join('.') : '(root)',
  );
}

function extractSafeFailureMetadata(
  providerName: string,
  err: unknown,
): AIExplanationDiagnosticEvent {
  const rec =
    typeof err === 'object' && err !== null
      ? (err as Record<string, unknown>)
      : null;

  const errorClass = err instanceof Error ? err.name : typeof err;
  const failureCategory =
    typeof rec?.errorCategory === 'string'
      ? rec.errorCategory
      : errorClass === 'AIProviderTimeoutError'
        ? 'TIMEOUT'
        : 'PROVIDER_ERROR';
  const httpStatus =
    typeof rec?.httpStatus === 'number' ? rec.httpStatus : undefined;
  const finishReason =
    typeof rec?.finishReason === 'string' ? rec.finishReason : undefined;
  const validationPaths = Array.isArray(rec?.validationPaths)
    ? rec.validationPaths.filter((p): p is string => typeof p === 'string')
    : undefined;

  return {
    event: 'provider_failure',
    providerName,
    failureCategory,
    ...(httpStatus !== undefined ? { httpStatus } : {}),
    errorClass,
    ...(validationPaths && validationPaths.length > 0
      ? { validationPaths }
      : {}),
    ...(finishReason !== undefined ? { finishReason } : {}),
  };
}

export function buildMinimizedAIInput(
  detail: ScanDetailApplicationResult,
): AIExplanationInput {
  const appliedRuleDescriptions = detail.appliedRules
    .slice(0, 8)
    .map((rule) => {
      const mapped = RULE_DESCRIPTION_MAP[rule];
      if (mapped) return mapped;
      return stripControlCharsAndNormalize(rule, MAX_AI_RULE_DESC_CHARS);
    })
    .filter((desc) => desc.length > 0);

  const providerStatus = detail.providerStatus.slice(0, 10).map((status) => ({
    providerName: stripControlCharsAndNormalize(
      status.providerName,
      MAX_AI_FIELD_CHARS,
    ),
    available: status.available,
    queryStatus: status.queryStatus,
    errorCategory: status.errorCategory,
  }));

  const evidenceSummaries: AISanitizedEvidenceItem[] = detail.evidenceSummary
    .slice(0, MAX_AI_EVIDENCE_ITEMS)
    .map((ev) => ({
      source: stripControlCharsAndNormalize(ev.source, MAX_AI_FIELD_CHARS),
      origin: ev.origin ?? 'PROVIDER',
      indicatorType: stripControlCharsAndNormalize(
        ev.indicatorType,
        MAX_AI_FIELD_CHARS,
      ),
      severity: ev.severity,
      confidence: ev.confidence,
      reliability: ev.reliability,
      summary: stripControlCharsAndNormalize(
        ev.explanation,
        MAX_AI_EVIDENCE_SUMMARY_CHARS,
      ),
    }));

  const input: AIExplanationInput = {
    scanType: detail.scanType,
    verdict: detail.verdict,
    assessmentLevel: detail.assessmentLevel,
    appliedRuleDescriptions,
    providerStatus,
    evidenceAvailable:
      detail.evidenceAvailable && detail.evidenceSummary.length > 0,
    evidenceRetentionExpired: detail.evidenceRetentionExpired,
    evidenceCount: detail.evidenceSummary.length,
    evidenceSummaries,
    ...(detail.evidenceRetentionExpired
      ? { retentionNote: EXPIRED_EVIDENCE_RETENTION_NOTE }
      : {}),
  };

  while (
    input.evidenceSummaries.length > 0 &&
    JSON.stringify(input).length > MAX_AI_TOTAL_INPUT_CHARS
  ) {
    input.evidenceSummaries.pop();
  }

  return input;
}

function contradictsAuthoritativeVerdict(
  verdict: ThreatVerdict,
  output: AIProviderStructuredOutput,
): boolean {
  const text = `${output.summary} ${output.keyFindings.join(' ')}`.toLowerCase();

  if (verdict === 'MALICIOUS' || verdict === 'SUSPICIOUS') {
    return (
      /\bsafe to visit\b/.test(text) ||
      /\bcompletely safe\b/.test(text) ||
      /\bconfirmed safe\b/.test(text) ||
      /\bverified safe\b/.test(text) ||
      /\bno threats? detected\b/.test(text) ||
      /\bharmless\b/.test(text)
    );
  }

  if (verdict === 'SAFE') {
    return (
      /\bconfirmed malicious\b/.test(text) ||
      /\bverdict is malicious\b/.test(text) ||
      /\bclassified as malicious\b/.test(text) ||
      /\bhigh[- ]risk malware\b/.test(text)
    );
  }

  // INCONCLUSIVE
  return (
    /\bconfirmed safe\b/.test(text) ||
    /\bsafe to visit\b/.test(text) ||
    /\bproven safe\b/.test(text) ||
    /\bconfirmed malicious\b/.test(text) ||
    /\bdefinitively malicious\b/.test(text)
  );
}

function sanitizeValidatedOutput(
  parsed: z.infer<typeof aiProviderStructuredOutputSchema>,
): AIProviderStructuredOutput {
  return {
    summary: stripControlCharsAndNormalize(parsed.summary, 500),
    keyFindings: parsed.keyFindings.map((item) =>
      stripControlCharsAndNormalize(item, 240),
    ),
    recommendedActions: parsed.recommendedActions.map((item) =>
      stripControlCharsAndNormalize(item, 240),
    ),
    limitations: stripControlCharsAndNormalize(parsed.limitations, 300),
  };
}

export function buildDeterministicFallbackExplanation(
  input: AIExplanationInput,
): AIProviderStructuredOutput {
  const retentionNotice = input.evidenceRetentionExpired
    ? 'Detailed threat evidence has expired after the 30-day retention window; only the retained scan summary is available.'
    : 'Generated deterministically from retained scan rules and provider status without AI assistance.';

  switch (input.verdict) {
    case 'SAFE':
      return {
        summary:
          'This scan was classified as SAFE because all queried threat intelligence providers completed with high engine coverage and found no malicious or suspicious indicators.',
        keyFindings: [
          ...(input.appliedRuleDescriptions.slice(0, 2).length > 0
            ? input.appliedRuleDescriptions.slice(0, 2)
            : ['No malicious or suspicious indicators were reported.']),
          ...(input.evidenceRetentionExpired
            ? ['Detailed evidence has expired; only the retained scan summary is available.']
            : []),
        ],
        recommendedActions: [
          'Continue exercising normal security awareness when entering sensitive information.',
          'Re-scan if the target behavior changes or looks unexpected.',
        ],
        limitations: retentionNotice,
      };

    case 'MALICIOUS':
      return {
        summary:
          'This scan was classified as MALICIOUS based on credible high-severity threat intelligence detections.',
        keyFindings: [
          ...(input.appliedRuleDescriptions.slice(0, 2).length > 0
            ? input.appliedRuleDescriptions.slice(0, 2)
            : ['Multiple threat intelligence indicators matched malicious activity.']),
          ...(input.evidenceRetentionExpired
            ? ['Detailed evidence has expired; only the retained scan summary is available.']
            : [
                `Retained scan recorded ${input.evidenceCount} sanitized evidence item(s).`,
              ]),
        ],
        recommendedActions: [
          'Do not open this target or submit any credentials or personal information.',
          'If you already interacted with this target, change affected passwords and monitor account activity.',
        ],
        limitations: retentionNotice,
      };

    case 'SUSPICIOUS':
      return {
        summary:
          'This scan was classified as SUSPICIOUS due to low-volume detections, conflicting provider results, or warning indicators.',
        keyFindings: [
          ...(input.appliedRuleDescriptions.slice(0, 2).length > 0
            ? input.appliedRuleDescriptions.slice(0, 2)
            : ['Suspicious indicators were observed without meeting confirmed malicious thresholds.']),
          ...(input.evidenceRetentionExpired
            ? ['Detailed evidence has expired; only the retained scan summary is available.']
            : []),
        ],
        recommendedActions: [
          'Avoid opening this target unless you can independently verify its legitimacy.',
          'Do not enter credentials, payment details, or sensitive data.',
        ],
        limitations: retentionNotice,
      };

    case 'INCONCLUSIVE':
    default:
      return {
        summary:
          'This scan is INCONCLUSIVE because provider coverage was unavailable, incomplete, or insufficient to establish a SAFE or MALICIOUS verdict.',
        keyFindings: [
          ...(input.appliedRuleDescriptions.slice(0, 2).length > 0
            ? input.appliedRuleDescriptions.slice(0, 2)
            : ['Insufficient threat intelligence coverage was available.']),
          'Missing or incomplete evidence never proves that a target is safe.',
        ],
        recommendedActions: [
          'Treat this target with caution until a scan completes with sufficient coverage.',
          'Try scanning again later or verify the target through an independent trusted source.',
        ],
        limitations: input.evidenceRetentionExpired
          ? 'Detailed evidence has expired; only the retained scan summary is available. Missing coverage cannot establish safety.'
          : 'Scan coverage was incomplete or unavailable; missing evidence does not indicate safety.',
      };
  }
}

export class AIExplanationService {
  private readonly providers: readonly AIExplanationProvider[];
  private readonly providerTimeoutMs: number;
  private readonly now: () => Date;

  constructor(options: AIExplanationServiceOptions = {}) {
    const timeout = options.providerTimeoutMs ?? DEFAULT_AI_PROVIDER_TIMEOUT_MS;
    if (!Number.isFinite(timeout) || timeout <= 0) {
      throw new RangeError(
        'providerTimeoutMs must be a finite positive number',
      );
    }

    this.providers = [...(options.providers ?? [])];
    this.providerTimeoutMs = timeout;
    this.now = options.now ?? (() => new Date());
  }

  async explainScan(
    detail: ScanDetailApplicationResult,
    signal?: AbortSignal,
  ): Promise<AIExplanationResponse> {
    if (signal?.aborted) {
      throw createAbortError(signal.reason);
    }

    const input = buildMinimizedAIInput(detail);
    const riskLevel = mapVerdictToRiskLevel(detail.verdict);

    for (const provider of this.providers) {
      if (signal?.aborted) {
        throw createAbortError(signal.reason);
      }

      logAIDiagnostic('info', {
        event: 'provider_attempt',
        providerName: provider.name,
      });

      try {
        const rawOutput = await this.invokeProviderWithTimeout(
          provider,
          input,
          signal,
        );
        const parsed = aiProviderStructuredOutputSchema.safeParse(rawOutput);
        if (!parsed.success) {
          logAIDiagnostic('warn', {
            event: 'provider_output_rejected',
            providerName: provider.name,
            failureCategory: 'SCHEMA_VALIDATION_FAILED',
            validationPaths: extractZodIssuePaths(parsed.error),
          });
          continue;
        }

        const sanitizedOutput = sanitizeValidatedOutput(parsed.data);
        const revalidated =
          aiProviderStructuredOutputSchema.safeParse(sanitizedOutput);
        if (!revalidated.success) {
          logAIDiagnostic('warn', {
            event: 'provider_output_rejected',
            providerName: provider.name,
            failureCategory: 'SANITIZED_SCHEMA_VALIDATION_FAILED',
            validationPaths: extractZodIssuePaths(revalidated.error),
          });
          continue;
        }

        if (
          contradictsAuthoritativeVerdict(detail.verdict, revalidated.data)
        ) {
          logAIDiagnostic('warn', {
            event: 'provider_output_rejected',
            providerName: provider.name,
            failureCategory: 'VERDICT_CONTRADICTION',
          });
          continue;
        }

        logAIDiagnostic('info', {
          event: 'provider_success',
          providerName: provider.name,
        });

        return {
          scanId: detail.scanId,
          verdict: detail.verdict,
          riskLevel,
          generatedBy: 'ai',
          providerName: provider.name,
          generatedAt: this.now().toISOString(),
          explanation: revalidated.data,
        };
      } catch (err) {
        if (signal?.aborted || isAbortError(err)) {
          throw createAbortError(signal?.reason ?? err);
        }
        logAIDiagnostic('warn', extractSafeFailureMetadata(provider.name, err));
        // Try next provider on non-cancellation failures
      }
    }

    if (signal?.aborted) {
      throw createAbortError(signal.reason);
    }

    logAIDiagnostic('info', {
      event: 'fallback_used',
      providerName: 'deterministic-template',
    });

    return {
      scanId: detail.scanId,
      verdict: detail.verdict,
      riskLevel,
      generatedBy: 'fallback',
      providerName: 'deterministic-template',
      generatedAt: this.now().toISOString(),
      explanation: buildDeterministicFallbackExplanation(input),
    };
  }

  private async invokeProviderWithTimeout(
    provider: AIExplanationProvider,
    input: AIExplanationInput,
    externalSignal?: AbortSignal,
  ): Promise<AIProviderStructuredOutput> {
    if (externalSignal?.aborted) {
      throw createAbortError(externalSignal.reason);
    }

    const internalController = new AbortController();
    let timedOut = false;
    let cancelledExternally = false;
    let timeoutId: ReturnType<typeof setTimeout> | undefined;
    let onExternalAbort: (() => void) | undefined;

    const racePromise = new Promise<AIProviderStructuredOutput>(
      (resolve, reject) => {
        onExternalAbort = (): void => {
          cancelledExternally = true;
          internalController.abort(externalSignal?.reason);
          reject(createAbortError(externalSignal?.reason));
        };

        if (externalSignal) {
          externalSignal.addEventListener('abort', onExternalAbort, {
            once: true,
          });
        }

        timeoutId = setTimeout(() => {
          if (cancelledExternally) return;
          timedOut = true;
          internalController.abort();
          reject(new Error(`AI provider ${provider.name} timed out`));
        }, this.providerTimeoutMs);

        Promise.resolve()
          .then(() => provider.explainScan(input, internalController.signal))
          .then(
            (res) => {
              if (cancelledExternally) return;
              if (timedOut) {
                reject(new Error(`AI provider ${provider.name} timed out`));
                return;
              }
              resolve(res);
            },
            (err) => {
              if (cancelledExternally) {
                reject(createAbortError(externalSignal?.reason));
                return;
              }
              if (timedOut) {
                reject(new Error(`AI provider ${provider.name} timed out`));
                return;
              }
              if (isAbortError(err)) {
                reject(new Error(`AI provider ${provider.name} aborted`));
                return;
              }
              reject(err);
            },
          );
      },
    );

    try {
      return await racePromise;
    } finally {
      if (timeoutId !== undefined) {
        clearTimeout(timeoutId);
      }
      if (externalSignal && onExternalAbort) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    }
  }
}
