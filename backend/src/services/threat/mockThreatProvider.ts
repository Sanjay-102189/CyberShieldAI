import type { ProviderResult } from '../../domain/threat/threat.types.js';
import type {
  FileHashAnalysisInput,
  ThreatIntelProvider,
  UrlAnalysisInput,
} from '../../domain/threat/threatProvider.interface.js';

export type MockProviderScenario =
  | 'SAFE_CLEAN'
  | 'MALICIOUS_STRONG'
  | 'SUSPICIOUS_LOW'
  | 'UNAVAILABLE'
  | 'TIMEOUT'
  | 'RATE_LIMITED'
  | 'MALFORMED_RESPONSE'
  | 'LOW_COVERAGE_EMPTY';

export class MockThreatIntelProvider implements ThreatIntelProvider {
  public readonly name: string;
  private readonly scenarioByHost: Record<string, MockProviderScenario>;
  private readonly scenarioBySha256: Record<string, MockProviderScenario>;
  private readonly defaultScenario: MockProviderScenario;
  private readonly defaultFileScenario: MockProviderScenario;

  constructor(options?: {
    name?: string;
    scenarioByHost?: Record<string, MockProviderScenario>;
    scenarioBySha256?: Record<string, MockProviderScenario>;
    defaultScenario?: MockProviderScenario;
    defaultFileScenario?: MockProviderScenario;
  }) {
    this.name = options?.name ?? 'mock-threat-intel';
    this.scenarioByHost = options?.scenarioByHost ?? {};
    this.scenarioBySha256 = options?.scenarioBySha256 ?? {};
    this.defaultScenario = options?.defaultScenario ?? 'LOW_COVERAGE_EMPTY';
    this.defaultFileScenario =
      options?.defaultFileScenario ?? 'LOW_COVERAGE_EMPTY';
  }

  async analyzeUrl(
    input: UrlAnalysisInput,
    _signal?: AbortSignal,
  ): Promise<ProviderResult> {
    const scenario =
      this.scenarioByHost[input.hostname] ?? this.defaultScenario;
    return this.buildScenarioResult(scenario, 'URL', input.hostname);
  }

  async analyzeFileHash(
    input: FileHashAnalysisInput,
    _signal?: AbortSignal,
  ): Promise<ProviderResult> {
    const normalizedHash = input.sha256.trim().toLowerCase();
    const scenario =
      this.scenarioBySha256[normalizedHash] ?? this.defaultFileScenario;
    return this.buildScenarioResult(scenario, 'FILE_HASH');
  }

  private buildScenarioResult(
    scenario: MockProviderScenario,
    kind: 'URL' | 'FILE_HASH',
    hostname?: string,
  ): ProviderResult {
    const now = new Date().toISOString();

    switch (scenario) {
      case 'MALICIOUS_STRONG':
        return {
          providerName: this.name,
          available: true,
          queryStatus: 'COMPLETED',
          errorCategory: 'NONE',
          detection: {
            maliciousCount: 18,
            suspiciousCount: 2,
            harmlessCount: 50,
            undetectedCount: 2,
            totalEngines: 72,
            categories: kind === 'URL' ? ['phishing', 'malware'] : ['malware'],
          },
          evidence: [
            {
              source: this.name,
              origin: 'PROVIDER',
              indicatorType: kind === 'URL' ? 'DOMAIN' : 'FILE_HASH',
              ...(kind === 'URL' && hostname ? { indicatorValue: hostname } : {}),
              severity: 'CRITICAL',
              confidence: 'HIGH',
              reliability: 'HIGH',
              timestamp: now,
              explanation:
                kind === 'URL'
                  ? 'Mock provider flagged domain with strong malicious detections.'
                  : 'Mock provider flagged file hash with strong malicious detections.',
            },
          ],
        };

      case 'SUSPICIOUS_LOW':
        return {
          providerName: this.name,
          available: true,
          queryStatus: 'COMPLETED',
          errorCategory: 'NONE',
          detection: {
            maliciousCount: 1,
            suspiciousCount: 2,
            harmlessCount: 60,
            undetectedCount: 9,
            totalEngines: 72,
            categories: ['suspicious'],
          },
          evidence: [
            {
              source: this.name,
              origin: 'PROVIDER',
              indicatorType: kind,
              severity: 'MEDIUM',
              confidence: 'MEDIUM',
              reliability: 'MEDIUM',
              timestamp: now,
              explanation:
                'Mock provider reported low-volume suspicious detections.',
            },
          ],
        };

      case 'SAFE_CLEAN':
        return {
          providerName: this.name,
          available: true,
          queryStatus: 'COMPLETED',
          errorCategory: 'NONE',
          detection: {
            maliciousCount: 0,
            suspiciousCount: 0,
            harmlessCount: 68,
            undetectedCount: 4,
            totalEngines: 72,
            categories: [],
          },
          evidence: [],
        };

      case 'UNAVAILABLE':
        return {
          providerName: this.name,
          available: false,
          queryStatus: 'UNAVAILABLE',
          errorCategory: 'UNAVAILABLE',
          evidence: [],
        };

      case 'TIMEOUT':
        return {
          providerName: this.name,
          available: false,
          queryStatus: 'TIMEOUT',
          errorCategory: 'TIMEOUT',
          evidence: [],
        };

      case 'RATE_LIMITED':
        return {
          providerName: this.name,
          available: false,
          queryStatus: 'RATE_LIMITED',
          errorCategory: 'RATE_LIMITED',
          evidence: [],
        };

      case 'MALFORMED_RESPONSE':
        return {
          providerName: this.name,
          available: false,
          queryStatus: 'MALFORMED_RESPONSE',
          errorCategory: 'MALFORMED_RESPONSE',
          evidence: [],
        };

      case 'LOW_COVERAGE_EMPTY':
      default:
        return {
          providerName: this.name,
          available: true,
          queryStatus: 'COMPLETED',
          errorCategory: 'NONE',
          detection: {
            maliciousCount: 0,
            suspiciousCount: 0,
            harmlessCount: 3,
            undetectedCount: 0,
            totalEngines: 3,
            categories: [],
          },
          evidence: [],
        };
    }
  }
}
