import type { ProviderResult } from '../../domain/threat/threat.types.js';
import type {
  ThreatIntelProvider,
  UrlAnalysisInput,
} from '../../domain/threat/threatProvider.interface.js';

export const DEFAULT_PROVIDER_RPM_LIMIT = 3;
export const MAX_PROVIDER_RPM_LIMIT = 3;
export const DEFAULT_PROVIDER_DAILY_LIMIT = 400;
export const MAX_PROVIDER_DAILY_LIMIT = 400;
export const DEFAULT_PROVIDER_CACHE_TTL_MS = 900_000;
export const MAX_PROVIDER_CACHE_TTL_MS = 86_400_000;
export const DEFAULT_PROVIDER_MAX_CACHE_ENTRIES = 1000;
export const MAX_PROVIDER_CACHE_ENTRIES = 5000;

const MS_PER_MINUTE = 60_000;
const MS_PER_DAY = 86_400_000;

export interface ProviderQuotaCacheOptions {
  /** Maximum provider calls allowed per rolling 60-second window. */
  rpmLimit?: number;
  /** Maximum provider calls allowed per rolling 24-hour window. */
  dailyLimit?: number;
  /** Cache entry lifetime in milliseconds. */
  cacheTtlMs?: number;
  /** Maximum cached URL entries retained in memory. */
  maxCacheEntries?: number;
  /** Injectable epoch-millisecond clock for deterministic testing. */
  now?: () => number;
}

interface CacheEntry {
  result: ProviderResult;
  expiresAt: number;
}

function assertBoundedPositiveInt(
  value: number,
  name: string,
  max: number,
): number {
  if (!Number.isInteger(value) || value <= 0 || value > max) {
    throw new RangeError(
      `${name} must be a positive finite integer <= ${max}`,
    );
  }
  return value;
}

function isCacheableSuccess(result: ProviderResult): boolean {
  return (
    result.available &&
    result.queryStatus === 'COMPLETED' &&
    result.errorCategory === 'NONE'
  );
}

function createAbortError(reason?: unknown): Error {
  if (reason instanceof Error && reason.name === 'AbortError') {
    return reason;
  }
  const err = new Error('Provider request was aborted');
  err.name = 'AbortError';
  return err;
}

/**
 * Provider-independent rolling quota guard, bounded TTL cache, and in-flight
 * request deduplicator for external ThreatIntelProvider adapters.
 *
 * Note: State is in-process memory only (not shared across multiple instances).
 */
export class ProviderQuotaCache {
  private readonly rpmLimit: number;
  private readonly dailyLimit: number;
  private readonly cacheTtlMs: number;
  private readonly maxCacheEntries: number;
  private readonly now: () => number;

  private readonly minuteTimestamps: number[] = [];
  private readonly dayTimestamps: number[] = [];
  private readonly cache = new Map<string, CacheEntry>();
  private readonly inFlight = new Map<string, Promise<ProviderResult>>();

  constructor(options: ProviderQuotaCacheOptions = {}) {
    this.rpmLimit = assertBoundedPositiveInt(
      options.rpmLimit ?? DEFAULT_PROVIDER_RPM_LIMIT,
      'rpmLimit',
      MAX_PROVIDER_RPM_LIMIT,
    );
    this.dailyLimit = assertBoundedPositiveInt(
      options.dailyLimit ?? DEFAULT_PROVIDER_DAILY_LIMIT,
      'dailyLimit',
      MAX_PROVIDER_DAILY_LIMIT,
    );
    if (this.rpmLimit > this.dailyLimit) {
      throw new RangeError('rpmLimit cannot exceed dailyLimit');
    }

    this.cacheTtlMs = assertBoundedPositiveInt(
      options.cacheTtlMs ?? DEFAULT_PROVIDER_CACHE_TTL_MS,
      'cacheTtlMs',
      MAX_PROVIDER_CACHE_TTL_MS,
    );
    this.maxCacheEntries = assertBoundedPositiveInt(
      options.maxCacheEntries ?? DEFAULT_PROVIDER_MAX_CACHE_ENTRIES,
      'maxCacheEntries',
      MAX_PROVIDER_CACHE_ENTRIES,
    );
    this.now = options.now ?? (() => Date.now());
  }

  get cacheSize(): number {
    this.pruneExpiredCache(this.now());
    return this.cache.size;
  }

  getQuotaUsage(): { minuteCount: number; dayCount: number } {
    this.pruneTimestamps(this.now());
    return {
      minuteCount: this.minuteTimestamps.length,
      dayCount: this.dayTimestamps.length,
    };
  }

  async execute(
    providerName: string,
    cacheKey: string,
    operation: () => Promise<ProviderResult>,
    signal?: AbortSignal,
  ): Promise<ProviderResult> {
    if (signal?.aborted) {
      throw createAbortError(signal.reason);
    }

    const nowMs = this.now();
    const cached = this.getCached(cacheKey, nowMs);
    if (cached) {
      return cached;
    }

    let sharedPromise = this.inFlight.get(cacheKey);
    if (!sharedPromise) {
      if (!this.tryConsumeQuota(nowMs)) {
        return {
          providerName,
          available: false,
          queryStatus: 'RATE_LIMITED',
          errorCategory: 'RATE_LIMITED',
          evidence: [],
        };
      }

      sharedPromise = (async () => {
        try {
          const result = await operation();
          if (isCacheableSuccess(result)) {
            this.setCached(cacheKey, result, this.now());
          }
          return result;
        } finally {
          this.inFlight.delete(cacheKey);
        }
      })();

      this.inFlight.set(cacheKey, sharedPromise);
    }

    if (!signal) {
      const res = await sharedPromise;
      return structuredClone(res);
    }

    const result = await new Promise<ProviderResult>((resolve, reject) => {
      const onAbort = (): void => {
        reject(createAbortError(signal.reason));
      };
      signal.addEventListener('abort', onAbort, { once: true });

      sharedPromise!.then(
        (res) => {
          signal.removeEventListener('abort', onAbort);
          resolve(res);
        },
        (err) => {
          signal.removeEventListener('abort', onAbort);
          reject(err);
        },
      );
    });

    return structuredClone(result);
  }

  private pruneTimestamps(nowMs: number): void {
    const minuteCutoff = nowMs - MS_PER_MINUTE;
    while (
      this.minuteTimestamps.length > 0 &&
      this.minuteTimestamps[0]! <= minuteCutoff
    ) {
      this.minuteTimestamps.shift();
    }

    const dayCutoff = nowMs - MS_PER_DAY;
    while (
      this.dayTimestamps.length > 0 &&
      this.dayTimestamps[0]! <= dayCutoff
    ) {
      this.dayTimestamps.shift();
    }
  }

  private tryConsumeQuota(nowMs: number): boolean {
    this.pruneTimestamps(nowMs);
    if (
      this.minuteTimestamps.length >= this.rpmLimit ||
      this.dayTimestamps.length >= this.dailyLimit
    ) {
      return false;
    }
    this.minuteTimestamps.push(nowMs);
    this.dayTimestamps.push(nowMs);
    return true;
  }

  private pruneExpiredCache(nowMs: number): void {
    for (const [key, entry] of this.cache.entries()) {
      if (entry.expiresAt <= nowMs) {
        this.cache.delete(key);
      }
    }
  }

  private getCached(cacheKey: string, nowMs: number): ProviderResult | null {
    const entry = this.cache.get(cacheKey);
    if (!entry) return null;

    if (entry.expiresAt <= nowMs) {
      this.cache.delete(cacheKey);
      return null;
    }

    // Refresh LRU order
    this.cache.delete(cacheKey);
    this.cache.set(cacheKey, entry);
    return structuredClone(entry.result);
  }

  private setCached(
    cacheKey: string,
    result: ProviderResult,
    nowMs: number,
  ): void {
    this.pruneExpiredCache(nowMs);

    if (this.cache.has(cacheKey)) {
      this.cache.delete(cacheKey);
    } else if (this.cache.size >= this.maxCacheEntries) {
      const oldestKey = this.cache.keys().next().value;
      if (oldestKey !== undefined) {
        this.cache.delete(oldestKey);
      }
    }

    this.cache.set(cacheKey, {
      result: structuredClone(result),
      expiresAt: nowMs + this.cacheTtlMs,
    });
  }
}

export class QuotaCachedThreatProvider implements ThreatIntelProvider {
  public readonly name: string;
  private readonly inner: ThreatIntelProvider;
  private readonly quotaCache: ProviderQuotaCache;

  constructor(
    inner: ThreatIntelProvider,
    quotaCache: ProviderQuotaCache = new ProviderQuotaCache(),
  ) {
    this.name = inner.name;
    this.inner = inner;
    this.quotaCache = quotaCache;
  }

  analyzeUrl(
    input: UrlAnalysisInput,
    signal?: AbortSignal,
  ): Promise<ProviderResult> {
    return this.quotaCache.execute(
      this.name,
      input.sanitizedUrl,
      () => this.inner.analyzeUrl(input),
      signal,
    );
  }
}
