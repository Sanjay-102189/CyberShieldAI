import type {
  ProviderResult,
  ThreatEvidence,
} from '../../domain/threat/threat.types.js';
import type {
  FileHashAnalysisInput,
  ThreatIntelProvider,
  UrlAnalysisInput,
} from '../../domain/threat/threatProvider.interface.js';

export const DEFAULT_VIRUSTOTAL_BASE_URL = 'https://www.virustotal.com/api/v3';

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

const EMBEDDED_URL_REGEX = /https?:\/\/[^\s<>"'`]+/gi;

export interface VirusTotalProviderOptions {
  apiKey: string;
  baseUrl?: string;
  fetchFn?: typeof fetch;
  now?: () => Date;
}

export function encodeVirusTotalUrlId(url: string): string {
  return Buffer.from(url, 'utf8').toString('base64url');
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isNonNegativeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === 'AbortError';
}

function makeFailure(
  providerName: string,
  queryStatus: 'UNAVAILABLE' | 'TIMEOUT' | 'RATE_LIMITED' | 'MALFORMED_RESPONSE',
): ProviderResult {
  return {
    providerName,
    available: false,
    queryStatus,
    errorCategory: queryStatus,
    evidence: [],
  };
}

function sanitizeUrlInText(rawCandidate: string): string {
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

function sanitizeText(text: string, apiKey: string): string {
  let cleaned = text.replace(EMBEDDED_URL_REGEX, (urlMatch) =>
    sanitizeUrlInText(urlMatch),
  );
  if (apiKey && cleaned.includes(apiKey)) {
    cleaned = cleaned.split(apiKey).join('[REDACTED]');
  }
  return cleaned;
}

export class VirusTotalProvider implements ThreatIntelProvider {
  public readonly name = 'virustotal';
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly fetchFn: typeof fetch;
  private readonly now: () => Date;

  constructor(options: VirusTotalProviderOptions) {
    const trimmedKey = options.apiKey.trim();
    if (!trimmedKey) {
      throw new Error('VirusTotal API key must be a non-empty string');
    }

    this.apiKey = trimmedKey;
    this.baseUrl = (options.baseUrl ?? DEFAULT_VIRUSTOTAL_BASE_URL).replace(
      /\/+$/,
      '',
    );
    this.fetchFn = options.fetchFn ?? globalThis.fetch;
    this.now = options.now ?? (() => new Date());
  }

  async analyzeUrl(
    input: UrlAnalysisInput,
    signal?: AbortSignal,
  ): Promise<ProviderResult> {
    if (signal?.aborted) {
      return makeFailure(this.name, 'TIMEOUT');
    }

    const urlId = encodeVirusTotalUrlId(input.sanitizedUrl);
    const endpoint = `${this.baseUrl}/urls/${urlId}`;

    let response: Response;
    try {
      response = await this.fetchFn(endpoint, {
        method: 'GET',
        headers: {
          'x-apikey': this.apiKey,
          Accept: 'application/json',
        },
        signal,
      });
    } catch (err) {
      if (signal?.aborted || isAbortError(err)) {
        return makeFailure(this.name, 'TIMEOUT');
      }
      return makeFailure(this.name, 'UNAVAILABLE');
    }

    if (response.status === 404) {
      return {
        providerName: this.name,
        available: true,
        queryStatus: 'COMPLETED',
        errorCategory: 'NONE',
        detection: {
          maliciousCount: 0,
          suspiciousCount: 0,
          harmlessCount: 0,
          undetectedCount: 0,
          totalEngines: 0,
          categories: [],
        },
        evidence: [],
      };
    }

    if (response.status === 429) {
      return makeFailure(this.name, 'RATE_LIMITED');
    }

    if (
      response.status === 401 ||
      response.status === 403 ||
      response.status >= 500 ||
      !response.ok
    ) {
      return makeFailure(this.name, 'UNAVAILABLE');
    }

    let payload: unknown;
    try {
      payload = await response.json();
    } catch {
      return makeFailure(this.name, 'MALFORMED_RESPONSE');
    }

    return this.normalizePayload(payload, {
      indicatorType: 'URL',
      indicatorValue: sanitizeText(input.hostname, this.apiKey),
      targetLabel: input.sanitizedUrl,
    });
  }

  async analyzeFileHash(
    input: FileHashAnalysisInput,
    signal?: AbortSignal,
  ): Promise<ProviderResult> {
    if (signal?.aborted) {
      return makeFailure(this.name, 'TIMEOUT');
    }

    const normalizedSha256 = input.sha256.trim().toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(normalizedSha256)) {
      return makeFailure(this.name, 'MALFORMED_RESPONSE');
    }

    const endpoint = `${this.baseUrl}/files/${encodeURIComponent(normalizedSha256)}`;

    let response: Response;
    try {
      response = await this.fetchFn(endpoint, {
        method: 'GET',
        headers: {
          'x-apikey': this.apiKey,
          Accept: 'application/json',
        },
        signal,
      });
    } catch (err) {
      if (signal?.aborted || isAbortError(err)) {
        return makeFailure(this.name, 'TIMEOUT');
      }
      return makeFailure(this.name, 'UNAVAILABLE');
    }

    if (response.status === 404) {
      return {
        providerName: this.name,
        available: true,
        queryStatus: 'COMPLETED',
        errorCategory: 'NONE',
        detection: {
          maliciousCount: 0,
          suspiciousCount: 0,
          harmlessCount: 0,
          undetectedCount: 0,
          totalEngines: 0,
          categories: [],
        },
        evidence: [],
      };
    }

    if (response.status === 429) {
      return makeFailure(this.name, 'RATE_LIMITED');
    }

    if (
      response.status === 401 ||
      response.status === 403 ||
      response.status >= 500 ||
      !response.ok
    ) {
      return makeFailure(this.name, 'UNAVAILABLE');
    }

    let payload: unknown;
    try {
      payload = await response.json();
    } catch {
      return makeFailure(this.name, 'MALFORMED_RESPONSE');
    }

    return this.normalizePayload(payload, {
      indicatorType: 'FILE_HASH',
      targetLabel: `uploaded .${input.fileExtension} file`,
    });
  }

  private normalizePayload(
    payload: unknown,
    context: {
      indicatorType: 'URL' | 'FILE_HASH';
      indicatorValue?: string;
      targetLabel: string;
    },
  ): ProviderResult {
    if (!isPlainObject(payload) || !isPlainObject(payload.data)) {
      return makeFailure(this.name, 'MALFORMED_RESPONSE');
    }

    const attributes = payload.data.attributes;
    if (!isPlainObject(attributes)) {
      return makeFailure(this.name, 'MALFORMED_RESPONSE');
    }

    const stats = attributes.last_analysis_stats;
    if (!isPlainObject(stats)) {
      return makeFailure(this.name, 'MALFORMED_RESPONSE');
    }

    const malicious = stats.malicious;
    const suspicious = stats.suspicious;
    const harmless = stats.harmless;
    const undetected = stats.undetected;
    const timeout = stats.timeout ?? 0;

    if (
      !isNonNegativeInt(malicious) ||
      !isNonNegativeInt(suspicious) ||
      !isNonNegativeInt(harmless) ||
      !isNonNegativeInt(undetected) ||
      !isNonNegativeInt(timeout)
    ) {
      return makeFailure(this.name, 'MALFORMED_RESPONSE');
    }

    const totalEngines =
      malicious + suspicious + harmless + undetected + timeout;
    const undetectedCount = undetected + timeout;

    let categories: string[] = [];
    if (attributes.categories !== undefined) {
      if (!isPlainObject(attributes.categories)) {
        return makeFailure(this.name, 'MALFORMED_RESPONSE');
      }
      const uniqueCategories = new Set<string>();
      for (const value of Object.values(attributes.categories)) {
        if (typeof value === 'string' && value.trim().length > 0) {
          uniqueCategories.add(sanitizeText(value.trim(), this.apiKey));
        }
      }
      categories = Array.from(uniqueCategories);
    }

    const evidence: ThreatEvidence[] = [];
    if (malicious > 0 || suspicious > 0) {
      const severity = malicious >= 3 ? 'HIGH' : 'MEDIUM';
      const confidence = malicious >= 3 ? 'HIGH' : 'MEDIUM';
      const rawExplanation = `VirusTotal reported ${malicious} malicious and ${suspicious} suspicious engine detections across ${totalEngines} engines for ${context.targetLabel}.`;

      evidence.push({
        source: this.name,
        origin: 'PROVIDER',
        indicatorType: context.indicatorType,
        ...(context.indicatorValue !== undefined
          ? { indicatorValue: context.indicatorValue }
          : {}),
        severity,
        confidence,
        reliability: 'MEDIUM',
        timestamp: this.now().toISOString(),
        explanation: sanitizeText(rawExplanation, this.apiKey),
      });
    }

    return {
      providerName: this.name,
      available: true,
      queryStatus: 'COMPLETED',
      errorCategory: 'NONE',
      detection: {
        maliciousCount: malicious,
        suspiciousCount: suspicious,
        harmlessCount: harmless,
        undetectedCount,
        totalEngines,
        categories,
      },
      evidence,
    };
  }
}
