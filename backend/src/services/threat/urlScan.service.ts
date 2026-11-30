import { randomUUID } from 'node:crypto';
import type {
  EvidenceConfidence,
  EvidenceReliability,
  EvidenceSeverity,
  ProviderDetectionInfo,
  ProviderErrorCategory,
  ProviderQueryStatus,
  ProviderResult,
  ScanResult,
  ThreatEvidence,
} from '../../domain/threat/threat.types.js';
import type { ThreatIntelProvider } from '../../domain/threat/threatProvider.interface.js';
import {
  validateAndNormalizeUrl,
  type ValidatedUrl,
} from '../../domain/threat/urlValidator.js';
import {
  DEFAULT_EVIDENCE_TRUST_POLICY,
  DEFAULT_VERDICT_THRESHOLDS,
  evaluateThreatVerdict,
  hasValidDetectionMetrics,
  type EvidenceTrustPolicy,
  type VerdictThresholds,
} from '../../domain/threat/verdictEngine.js';

export const DEFAULT_PROVIDER_TIMEOUT_MS = 8000;
export const DEFAULT_MAX_PROVIDERS = 10;
export const DEFAULT_MAX_CONCURRENCY = 4;

const VALID_QUERY_STATUSES = new Set<ProviderQueryStatus>([
  'COMPLETED',
  'UNAVAILABLE',
  'TIMEOUT',
  'RATE_LIMITED',
  'MALFORMED_RESPONSE',
  'ERROR',
]);

const VALID_ERROR_CATEGORIES = new Set<ProviderErrorCategory>([
  'NONE',
  'UNAVAILABLE',
  'TIMEOUT',
  'RATE_LIMITED',
  'MALFORMED_RESPONSE',
  'INTERNAL_ERROR',
]);

const VALID_SEVERITIES = new Set<EvidenceSeverity>([
  'INFO',
  'LOW',
  'MEDIUM',
  'HIGH',
  'CRITICAL',
]);

const VALID_CONFIDENCES = new Set<EvidenceConfidence>(['LOW', 'MEDIUM', 'HIGH']);

const VALID_RELIABILITIES = new Set<EvidenceReliability>([
  'UNRELIABLE',
  'LOW',
  'MEDIUM',
  'HIGH',
]);

const EXPECTED_ERROR_BY_STATUS: Record<
  ProviderQueryStatus,
  ProviderErrorCategory
> = {
  COMPLETED: 'NONE',
  UNAVAILABLE: 'UNAVAILABLE',
  TIMEOUT: 'TIMEOUT',
  RATE_LIMITED: 'RATE_LIMITED',
  MALFORMED_RESPONSE: 'MALFORMED_RESPONSE',
  ERROR: 'INTERNAL_ERROR',
};

const SENSITIVE_PARAM_KEYS = new Set([
  'token',
  'access_token',
  'id_token',
  'refresh_token',
  'auth',
  'key',
  'api_key',
  'apikey',
  'secret',
  'password',
  'passwd',
  'pwd',
  'session',
  'sessionid',
  'sid',
  'jwt',
  'code',
  'signature',
  'sig',
  'credential',
  'credentials',
]);

const SENSITIVE_KV_REGEX =
  /(^|[?&#\s,;])(token|access_token|id_token|refresh_token|auth|key|api_key|apikey|secret|password|passwd|pwd|session|sessionid|sid|jwt|code|signature|sig|credential|credentials)=([^\s&#,;]+)/gi;

const EMBEDDED_URL_REGEX = /https?:\/\/[^\s<>"'`]+/gi;

export interface UrlScanRequest {
  url: string;
}

export interface SanitizedScanTarget {
  sanitizedUrl: string;
  hostname: string;
  originalScheme: 'http' | 'https';
  port: string;
  isIpLiteral: boolean;
  redactedQueryParams: string[];
}

export interface UrlScanOutput extends ScanResult {
  target: SanitizedScanTarget;
}

export interface UrlScanServiceOptions {
  /** Single provider shorthand (mutually exclusive with `providers`). */
  provider?: ThreatIntelProvider;
  /** Ordered collection of threat intelligence providers to query concurrently. */
  providers?: readonly ThreatIntelProvider[];
  /** Maximum time in milliseconds to wait for each provider before aborting. */
  providerTimeoutMs?: number;
  /** Maximum number of configured providers permitted. Defaults to 10. */
  maxProviders?: number;
  /** Maximum number of concurrent provider invocations. Defaults to 4. */
  maxConcurrency?: number;
  /** Backend-owned evidence trust policy (never configurable by client input). */
  trustPolicy?: EvidenceTrustPolicy;
  /** Backend-owned verdict thresholds (never configurable by client input). */
  thresholds?: VerdictThresholds;
  /** Optional clock for deterministic testing. */
  now?: () => Date;
  /** Optional scan ID generator for deterministic testing. */
  generateScanId?: () => string;
}

function toSanitizedTarget(validated: ValidatedUrl): SanitizedScanTarget {
  return {
    sanitizedUrl: validated.sanitizedUrl,
    hostname: validated.hostname,
    originalScheme: validated.originalScheme,
    port: validated.port,
    isIpLiteral: validated.isIpLiteral,
    redactedQueryParams: [...validated.redactedQueryParams],
  };
}

function makeFailedProviderResult(
  providerName: string,
  queryStatus: 'TIMEOUT' | 'MALFORMED_RESPONSE' | 'ERROR',
  errorCategory: 'TIMEOUT' | 'MALFORMED_RESPONSE' | 'INTERNAL_ERROR',
): ProviderResult {
  return {
    providerName,
    available: false,
    queryStatus,
    errorCategory,
    evidence: [],
  };
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === 'AbortError';
}

function createAbortError(reason?: unknown): Error {
  if (reason instanceof Error && reason.name === 'AbortError') {
    return reason;
  }
  const message =
    typeof reason === 'string' && reason.trim().length > 0
      ? reason
      : 'URL scan was cancelled';
  const err = new Error(message);
  err.name = 'AbortError';
  return err;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isValidEvidenceItem(item: unknown): item is ThreatEvidence {
  if (!isPlainObject(item)) return false;

  if (typeof item.source !== 'string' || item.source.trim().length === 0) {
    return false;
  }
  if (
    item.origin !== undefined &&
    item.origin !== 'LOCAL' &&
    item.origin !== 'PROVIDER'
  ) {
    return false;
  }
  if (
    typeof item.indicatorType !== 'string' ||
    item.indicatorType.trim().length === 0
  ) {
    return false;
  }
  if (
    item.indicatorValue !== undefined &&
    typeof item.indicatorValue !== 'string'
  ) {
    return false;
  }
  if (!VALID_SEVERITIES.has(item.severity as EvidenceSeverity)) return false;
  if (!VALID_CONFIDENCES.has(item.confidence as EvidenceConfidence)) {
    return false;
  }
  if (!VALID_RELIABILITIES.has(item.reliability as EvidenceReliability)) {
    return false;
  }
  if (typeof item.timestamp !== 'string' || item.timestamp.trim().length === 0) {
    return false;
  }
  if (typeof item.explanation !== 'string') return false;

  return true;
}

function isValidRuntimeProviderResult(value: unknown): value is ProviderResult {
  if (!isPlainObject(value)) return false;

  if (
    typeof value.providerName !== 'string' ||
    value.providerName.trim().length === 0
  ) {
    return false;
  }
  if (typeof value.available !== 'boolean') return false;
  if (!VALID_QUERY_STATUSES.has(value.queryStatus as ProviderQueryStatus)) {
    return false;
  }
  if (
    !VALID_ERROR_CATEGORIES.has(value.errorCategory as ProviderErrorCategory)
  ) {
    return false;
  }

  const queryStatus = value.queryStatus as ProviderQueryStatus;
  const errorCategory = value.errorCategory as ProviderErrorCategory;

  if (queryStatus === 'COMPLETED') {
    if (!value.available || errorCategory !== 'NONE') return false;
    if (value.detection === undefined) return false;
  } else {
    if (value.available) return false;
    if (errorCategory !== EXPECTED_ERROR_BY_STATUS[queryStatus]) return false;
  }

  if (value.detection !== undefined) {
    if (!isPlainObject(value.detection)) return false;
    if (!Array.isArray(value.detection.categories)) return false;
    if (
      !value.detection.categories.every((cat) => typeof cat === 'string')
    ) {
      return false;
    }
    if (
      !hasValidDetectionMetrics(
        value.detection as unknown as ProviderDetectionInfo,
      )
    ) {
      return false;
    }
  }

  if (!Array.isArray(value.evidence)) return false;
  if (!value.evidence.every(isValidEvidenceItem)) return false;

  return true;
}

function sanitizeEmbeddedUrl(rawCandidate: string): string {
  const match = /^(.+?)([.,;:!?)]*)$/.exec(rawCandidate);
  const urlPart = match?.[1] ?? rawCandidate;
  const trailingPunct = match?.[2] ?? '';

  try {
    const parsed = new URL(urlPart);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return rawCandidate;
    }
    parsed.username = '';
    parsed.password = '';
    parsed.hash = '';
    for (const key of Array.from(new Set(parsed.searchParams.keys()))) {
      if (SENSITIVE_PARAM_KEYS.has(key.toLowerCase())) {
        parsed.searchParams.set(key, '[REDACTED]');
      }
    }
    return `${parsed.toString()}${trailingPunct}`;
  } catch {
    return rawCandidate.replace(/#[^\s]*/g, '');
  }
}

function extractSensitiveSecrets(
  rawUrl: string,
  validated: ValidatedUrl,
): string[] {
  const secrets = new Set<string>();
  try {
    const parsed = new URL(validated.normalizedUrl);
    for (const [key, value] of parsed.searchParams.entries()) {
      if (
        SENSITIVE_PARAM_KEYS.has(key.toLowerCase()) &&
        value.trim().length > 0
      ) {
        secrets.add(value);
      }
    }
    if (parsed.hash && parsed.hash.length > 1) {
      secrets.add(parsed.hash);
      secrets.add(parsed.hash.slice(1));
      const hashParams = new URLSearchParams(parsed.hash.slice(1));
      for (const [key, value] of hashParams.entries()) {
        if (
          SENSITIVE_PARAM_KEYS.has(key.toLowerCase()) &&
          value.trim().length > 0
        ) {
          secrets.add(value);
        }
      }
    }
  } catch {
    // Ignore parse errors on already-validated normalizedUrl
  }

  const trimmedRaw = rawUrl.trim();
  if (trimmedRaw !== validated.sanitizedUrl) {
    // Do not treat the whole URL as a plain secret token here; handled separately.
  }

  return Array.from(secrets).sort((a, b) => b.length - a.length);
}

function sanitizeEvidenceText(
  text: string,
  rawUrl: string,
  validated: ValidatedUrl,
  extractedSecrets: readonly string[],
): string {
  let sanitized = text;
  const trimmedRaw = rawUrl.trim();

  if (trimmedRaw && sanitized.includes(trimmedRaw)) {
    sanitized = sanitized.split(trimmedRaw).join(validated.sanitizedUrl);
  }
  if (
    validated.normalizedUrl &&
    sanitized.includes(validated.normalizedUrl)
  ) {
    sanitized = sanitized
      .split(validated.normalizedUrl)
      .join(validated.sanitizedUrl);
  }

  sanitized = sanitized.replace(EMBEDDED_URL_REGEX, (urlMatch) =>
    sanitizeEmbeddedUrl(urlMatch),
  );

  sanitized = sanitized.replace(
    SENSITIVE_KV_REGEX,
    (full, prefix: string, key: string, val: string) => {
      if (val === '%5BREDACTED%5D' || val === '[REDACTED]') {
        return full;
      }
      return `${prefix}${key}=[REDACTED]`;
    },
  );

  for (const secret of extractedSecrets) {
    if (secret && sanitized.includes(secret)) {
      sanitized = sanitized.split(secret).join('[REDACTED]');
    }
  }

  return sanitized;
}

function sanitizeProviderResult(
  result: ProviderResult,
  rawUrl: string,
  validated: ValidatedUrl,
): ProviderResult {
  const extractedSecrets = extractSensitiveSecrets(rawUrl, validated);

  return {
    ...result,
    ...(result.detection
      ? {
          detection: {
            ...result.detection,
            categories: [...result.detection.categories],
          },
        }
      : {}),
    evidence: result.evidence.map((ev) => ({
      ...ev,
      ...(ev.indicatorValue !== undefined
        ? {
            indicatorValue: sanitizeEvidenceText(
              ev.indicatorValue,
              rawUrl,
              validated,
              extractedSecrets,
            ),
          }
        : {}),
      explanation: sanitizeEvidenceText(
        ev.explanation,
        rawUrl,
        validated,
        extractedSecrets,
      ),
    })),
  };
}

function assertValidProvider(provider: unknown): asserts provider is ThreatIntelProvider {
  if (!isPlainObject(provider)) {
    throw new TypeError('Configured provider must be a non-null object');
  }
  if (typeof provider.name !== 'string' || provider.name.trim().length === 0) {
    throw new TypeError(
      'Configured provider must have a non-empty string `name`',
    );
  }
  if (typeof provider.analyzeUrl !== 'function') {
    throw new TypeError(
      'Configured provider must implement an `analyzeUrl` function',
    );
  }
}

export class UrlScanService {
  private readonly providers: readonly ThreatIntelProvider[];
  private readonly providerTimeoutMs: number;
  private readonly maxProviders: number;
  private readonly maxConcurrency: number;
  private readonly trustPolicy: EvidenceTrustPolicy;
  private readonly thresholds: VerdictThresholds;
  private readonly now: () => Date;
  private readonly generateScanId: () => string;

  constructor(options: UrlScanServiceOptions) {
    if (options.provider !== undefined && options.providers !== undefined) {
      throw new RangeError(
        'Provide either `provider` or `providers`, not both',
      );
    }

    const timeout = options.providerTimeoutMs ?? DEFAULT_PROVIDER_TIMEOUT_MS;
    if (!Number.isFinite(timeout) || timeout <= 0) {
      throw new RangeError('providerTimeoutMs must be a finite positive number');
    }

    const maxProviders = options.maxProviders ?? DEFAULT_MAX_PROVIDERS;
    if (!Number.isInteger(maxProviders) || maxProviders < 1) {
      throw new RangeError('maxProviders must be a positive integer');
    }

    const maxConcurrency = options.maxConcurrency ?? DEFAULT_MAX_CONCURRENCY;
    if (!Number.isInteger(maxConcurrency) || maxConcurrency < 1) {
      throw new RangeError('maxConcurrency must be a positive integer');
    }

    if (options.providers !== undefined && !Array.isArray(options.providers)) {
      throw new TypeError('`providers` must be an array');
    }

    const resolvedProviders = options.providers
      ? [...options.providers]
      : options.provider !== undefined
        ? [options.provider]
        : [];

    for (const candidate of resolvedProviders) {
      assertValidProvider(candidate);
    }

    if (resolvedProviders.length > maxProviders) {
      throw new RangeError(
        `Configured provider count (${resolvedProviders.length}) exceeds maxProviders (${maxProviders})`,
      );
    }

    this.providers = resolvedProviders;
    this.providerTimeoutMs = timeout;
    this.maxProviders = maxProviders;
    this.maxConcurrency = maxConcurrency;
    this.trustPolicy = options.trustPolicy ?? DEFAULT_EVIDENCE_TRUST_POLICY;
    this.thresholds = options.thresholds ?? DEFAULT_VERDICT_THRESHOLDS;
    this.now = options.now ?? (() => new Date());
    this.generateScanId = options.generateScanId ?? randomUUID;
  }

  async scanUrl(
    request: UrlScanRequest,
    externalSignal?: AbortSignal,
  ): Promise<UrlScanOutput> {
    if (externalSignal?.aborted) {
      throw createAbortError(externalSignal.reason);
    }

    // Step 1: Validate and normalize URL before any provider invocation.
    // Throws UrlValidationError on invalid/unsupported/credentialed/SSRF-blocked URLs.
    const validated = validateAndNormalizeUrl(request.url);

    // Step 2: Invoke all configured ThreatIntelProviders concurrently with bounded concurrency,
    // independent timeouts, and failure isolation using sanitizedUrl only.
    const rawProviderResults = await this.invokeAllProvidersSafely(
      validated,
      externalSignal,
    );

    // Step 3: Sanitize all provider-controlled evidence without mutating caller/provider objects.
    const sanitizedProviderResults = rawProviderResults.map((rawResult) =>
      sanitizeProviderResult(rawResult, request.url, validated),
    );

    // Step 4: Evaluate deterministic verdict using backend-owned thresholds & trust policy.
    const scanId = this.generateScanId();
    const scanNow = this.now();

    const scanResult = evaluateThreatVerdict(
      {
        scanId,
        scanType: 'URL',
        providerResults: sanitizedProviderResults,
        trustPolicy: this.trustPolicy,
        now: scanNow,
      },
      this.thresholds,
    );

    // Step 5: Return ScanResult paired with log-safe sanitized target metadata (no raw/normalized URL).
    return {
      ...scanResult,
      target: toSanitizedTarget(validated),
    };
  }

  private async invokeAllProvidersSafely(
    validated: ValidatedUrl,
    externalSignal?: AbortSignal,
  ): Promise<ProviderResult[]> {
    if (this.providers.length === 0) {
      return [];
    }

    const results = new Array<ProviderResult>(this.providers.length);
    let nextIndex = 0;
    const workerCount = Math.min(this.maxConcurrency, this.providers.length);

    const runWorker = async (): Promise<void> => {
      while (true) {
        if (externalSignal?.aborted) {
          throw createAbortError(externalSignal.reason);
        }
        const index = nextIndex;
        nextIndex += 1;
        if (index >= this.providers.length) {
          return;
        }
        const provider = this.providers[index]!;
        results[index] = await this.invokeSingleProviderSafely(
          provider,
          validated,
          externalSignal,
        );
      }
    };

    await Promise.all(
      Array.from({ length: workerCount }, () => runWorker()),
    );

    return results;
  }

  private async invokeSingleProviderSafely(
    provider: ThreatIntelProvider,
    validated: ValidatedUrl,
    externalSignal?: AbortSignal,
  ): Promise<ProviderResult> {
    if (externalSignal?.aborted) {
      throw createAbortError(externalSignal.reason);
    }

    const canonicalName = provider.name.trim();
    const internalController = new AbortController();
    let timedOut = false;
    let cancelledExternally = false;
    let timeoutId: ReturnType<typeof setTimeout> | undefined;
    let onExternalAbort: (() => void) | undefined;

    const racePromise = new Promise<ProviderResult>((resolve, reject) => {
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
        resolve(
          makeFailedProviderResult(canonicalName, 'TIMEOUT', 'TIMEOUT'),
        );
      }, this.providerTimeoutMs);

      Promise.resolve()
        .then(() =>
          provider.analyzeUrl(
            {
              sanitizedUrl: validated.sanitizedUrl,
              hostname: validated.hostname,
            },
            internalController.signal,
          ),
        )
        .then(
          (result) => {
            if (cancelledExternally) return;
            if (timedOut) {
              resolve(
                makeFailedProviderResult(canonicalName, 'TIMEOUT', 'TIMEOUT'),
              );
              return;
            }
            if (!isValidRuntimeProviderResult(result)) {
              resolve(
                makeFailedProviderResult(
                  canonicalName,
                  'MALFORMED_RESPONSE',
                  'MALFORMED_RESPONSE',
                ),
              );
              return;
            }
            if (
              result.providerName.trim().toLowerCase() !==
              canonicalName.toLowerCase()
            ) {
              resolve(
                makeFailedProviderResult(
                  canonicalName,
                  'MALFORMED_RESPONSE',
                  'MALFORMED_RESPONSE',
                ),
              );
              return;
            }
            resolve(
              result.providerName === canonicalName
                ? result
                : { ...result, providerName: canonicalName },
            );
          },
          (err) => {
            if (cancelledExternally) {
              reject(createAbortError(externalSignal?.reason));
              return;
            }
            if (timedOut || isAbortError(err)) {
              resolve(
                makeFailedProviderResult(canonicalName, 'TIMEOUT', 'TIMEOUT'),
              );
              return;
            }
            resolve(
              makeFailedProviderResult(canonicalName, 'ERROR', 'INTERNAL_ERROR'),
            );
          },
        );
    });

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
