import type { ProviderResult } from './threat.types.js';

export interface UrlAnalysisInput {
  /**
   * Sanitized URL with configured sensitive query parameters redacted and fragments
   * removed. Protects user secrets from external providers, though exact URL
   * reputation matching on redacted query parameters may be reduced.
   */
  sanitizedUrl: string;
  hostname: string;
}

export interface FileHashAnalysisInput {
  /** Lowercase hex SHA-256 digest computed server-side from validated file bytes. */
  sha256: string;
  fileExtension: string;
  detectedMimeType: string;
  sizeBytes: number;
}

/**
 * Provider-independent threat intelligence contract.
 * Implementations (e.g. MockThreatIntelProvider, future VirusTotalProvider)
 * must handle their own credentials internally and never expose API keys here.
 */
export interface ThreatIntelProvider {
  readonly name: string;
  analyzeUrl(
    input: UrlAnalysisInput,
    signal?: AbortSignal,
  ): Promise<ProviderResult>;
  analyzeFileHash?(
    input: FileHashAnalysisInput,
    signal?: AbortSignal,
  ): Promise<ProviderResult>;
}
