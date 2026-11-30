import { describe, expect, it } from 'vitest';
import type { ProviderResult, ThreatEvidence } from '../../src/domain/threat/threat.types.js';
import {
  DEFAULT_VERDICT_THRESHOLDS,
  evaluateThreatVerdict,
  type VerdictThresholds,
} from '../../src/domain/threat/verdictEngine.js';
import { MockThreatIntelProvider } from '../../src/services/threat/mockThreatProvider.js';

const NOW = new Date('2026-11-30T12:00:00.000Z');

function makeProvider(overrides: Partial<ProviderResult>): ProviderResult {
  return {
    providerName: 'test-provider',
    available: true,
    queryStatus: 'COMPLETED',
    errorCategory: 'NONE',
    evidence: [],
    ...overrides,
  };
}

describe('Deterministic Threat Verdict Engine', () => {
  it('classifies strong malicious evidence as MALICIOUS', () => {
    const result = evaluateThreatVerdict({
      scanId: 'scan-1',
      scanType: 'URL',
      now: NOW,
      providerResults: [
        makeProvider({
          detection: {
            maliciousCount: 15,
            suspiciousCount: 2,
            harmlessCount: 50,
            undetectedCount: 5,
            totalEngines: 72,
            categories: ['phishing'],
          },
          evidence: [
            {
              source: 'test-provider',
              indicatorType: 'DOMAIN',
              indicatorValue: 'evil.example',
              severity: 'CRITICAL',
              confidence: 'HIGH',
              reliability: 'HIGH',
              timestamp: NOW.toISOString(),
              explanation: 'Confirmed phishing domain.',
            },
          ],
        }),
      ],
    });

    expect(result.verdict).toBe('MALICIOUS');
    expect(result.assessmentLevel).toBe('HIGH_COVERAGE');
    expect(result.appliedRules).toContain('STRONG_MALICIOUS_EVIDENCE');
    expect(result.evidenceSummary).toHaveLength(1);
  });

  it('classifies low-volume or unconfirmed indicators as SUSPICIOUS', () => {
    const result = evaluateThreatVerdict({
      scanId: 'scan-2',
      scanType: 'URL',
      now: NOW,
      providerResults: [
        makeProvider({
          detection: {
            maliciousCount: 1,
            suspiciousCount: 1,
            harmlessCount: 60,
            undetectedCount: 10,
            totalEngines: 72,
            categories: ['suspicious'],
          },
        }),
      ],
    });

    expect(result.verdict).toBe('SUSPICIOUS');
    expect(result.appliedRules).toContain('SUSPICIOUS_INDICATORS_PRESENT');
  });

  it('classifies sufficient high-coverage clean evidence as SAFE', () => {
    const result = evaluateThreatVerdict({
      scanId: 'scan-3',
      scanType: 'URL',
      now: NOW,
      providerResults: [
        makeProvider({
          detection: {
            maliciousCount: 0,
            suspiciousCount: 0,
            harmlessCount: 65,
            undetectedCount: 7,
            totalEngines: 72,
            categories: [],
          },
        }),
      ],
    });

    expect(result.verdict).toBe('SAFE');
    expect(result.assessmentLevel).toBe('HIGH_COVERAGE');
    expect(result.appliedRules).toContain('SAFE_MINIMUM_EVIDENCE_MET');
  });

  it('classifies empty provider list (no evidence) as INCONCLUSIVE, never SAFE', () => {
    const result = evaluateThreatVerdict({
      scanId: 'scan-4',
      scanType: 'URL',
      now: NOW,
      providerResults: [],
    });

    expect(result.verdict).toBe('INCONCLUSIVE');
    expect(result.assessmentLevel).toBe('INSUFFICIENT_EVIDENCE');
    expect(result.appliedRules).toContain('NO_PROVIDER_EVIDENCE');
  });

  it('classifies empty detections with insufficient engine coverage as INCONCLUSIVE', () => {
    const result = evaluateThreatVerdict({
      scanId: 'scan-5',
      scanType: 'URL',
      now: NOW,
      providerResults: [
        makeProvider({
          detection: {
            maliciousCount: 0,
            suspiciousCount: 0,
            harmlessCount: 4,
            undetectedCount: 0,
            totalEngines: 4,
            categories: [],
          },
        }),
      ],
    });

    expect(result.verdict).toBe('INCONCLUSIVE');
    expect(result.assessmentLevel).toBe('LOW_COVERAGE');
    expect(result.appliedRules).toContain('INSUFFICIENT_ENGINE_COVERAGE');
  });

  it('treats unavailable, timed-out, rate-limited, and malformed providers as INCONCLUSIVE (never MALICIOUS or SAFE)', () => {
    for (const status of [
      'UNAVAILABLE',
      'TIMEOUT',
      'RATE_LIMITED',
      'MALFORMED_RESPONSE',
    ] as const) {
      const result = evaluateThreatVerdict({
        scanId: `scan-${status}`,
        scanType: 'URL',
        now: NOW,
        providerResults: [
          makeProvider({
            available: false,
            queryStatus: status,
            errorCategory: status,
          }),
        ],
      });

      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.appliedRules).toContain('ALL_PROVIDERS_UNAVAILABLE_OR_FAILED');
      expect(result.providerStatus[0]?.queryStatus).toBe(status);
    }
  });

  it('prevents SAFE when one provider is clean and another provider failed/unavailable', () => {
    const result = evaluateThreatVerdict({
      scanId: 'scan-partial',
      scanType: 'URL',
      now: NOW,
      providerResults: [
        makeProvider({
          providerName: 'provider-a',
          detection: {
            maliciousCount: 0,
            suspiciousCount: 0,
            harmlessCount: 65,
            undetectedCount: 7,
            totalEngines: 72,
            categories: [],
          },
        }),
        makeProvider({
          providerName: 'provider-b',
          available: false,
          queryStatus: 'RATE_LIMITED',
          errorCategory: 'RATE_LIMITED',
        }),
      ],
    });

    expect(result.verdict).toBe('INCONCLUSIVE');
    expect(result.appliedRules).toContain('INCOMPLETE_PROVIDER_COVERAGE');
  });

  it('classifies conflicting strong malicious vs. strong safe provider results as SUSPICIOUS', () => {
    const result = evaluateThreatVerdict({
      scanId: 'scan-conflict',
      scanType: 'URL',
      now: NOW,
      providerResults: [
        makeProvider({
          providerName: 'provider-mal',
          detection: {
            maliciousCount: 10,
            suspiciousCount: 0,
            harmlessCount: 40,
            undetectedCount: 20,
            totalEngines: 70,
            categories: ['phishing'],
          },
        }),
        makeProvider({
          providerName: 'provider-clean',
          detection: {
            maliciousCount: 0,
            suspiciousCount: 0,
            harmlessCount: 68,
            undetectedCount: 4,
            totalEngines: 72,
            categories: [],
          },
        }),
      ],
    });

    expect(result.verdict).toBe('SUSPICIOUS');
    expect(result.appliedRules).toContain('CONFLICTING_PROVIDER_EVIDENCE');
  });

  it('integrates with MockThreatIntelProvider via ThreatIntelProvider interface', async () => {
    const provider = new MockThreatIntelProvider({
      scenarioByHost: {
        'clean.example': 'SAFE_CLEAN',
        'bad.example': 'MALICIOUS_STRONG',
        'ratelimit.example': 'RATE_LIMITED',
      },
    });

    const cleanRes = evaluateThreatVerdict({
      scanId: 'mock-clean',
      scanType: 'URL',
      providerResults: [
        await provider.analyzeUrl({
          sanitizedUrl: 'https://clean.example/',
          hostname: 'clean.example',
        }),
      ],
    });
    expect(cleanRes.verdict).toBe('SAFE');

    const badRes = evaluateThreatVerdict({
      scanId: 'mock-bad',
      scanType: 'URL',
      providerResults: [
        await provider.analyzeUrl({
          sanitizedUrl: 'https://bad.example/',
          hostname: 'bad.example',
        }),
      ],
    });
    expect(badRes.verdict).toBe('MALICIOUS');

    const rateLimitRes = evaluateThreatVerdict({
      scanId: 'mock-rl',
      scanType: 'URL',
      providerResults: [
        await provider.analyzeUrl({
          sanitizedUrl: 'https://ratelimit.example/',
          hostname: 'ratelimit.example',
        }),
      ],
    });
    expect(rateLimitRes.verdict).toBe('INCONCLUSIVE');
  });

  it('escalates local medium evidence to SUSPICIOUS even if provider is clean', () => {
    const localEvidence: ThreatEvidence[] = [
      {
        source: 'url-heuristics',
        indicatorType: 'HEURISTIC_RULE',
        severity: 'MEDIUM',
        confidence: 'MEDIUM',
        reliability: 'MEDIUM',
        timestamp: NOW.toISOString(),
        explanation: 'Suspicious homograph character pattern detected.',
      },
    ];

    const result = evaluateThreatVerdict({
      scanId: 'scan-local-med',
      scanType: 'URL',
      now: NOW,
      localEvidence,
      providerResults: [
        makeProvider({
          detection: {
            maliciousCount: 0,
            suspiciousCount: 0,
            harmlessCount: 65,
            undetectedCount: 7,
            totalEngines: 72,
            categories: [],
          },
        }),
      ],
    });

    expect(result.verdict).toBe('SUSPICIOUS');
  });

  describe('Direct malicious-count threshold boundaries', () => {
    function expectedVerdictFromCountRule(
      maliciousCount: number,
      thresholds: VerdictThresholds,
    ): 'MALICIOUS' | 'SUSPICIOUS' {
      return maliciousCount >= thresholds.minMaliciousEngines
        ? 'MALICIOUS'
        : 'SUSPICIOUS';
    }

    it.each([
      { totalEngines: 5, maliciousCount: 1 },
      { totalEngines: 5, maliciousCount: 2 },
      { totalEngines: 10, maliciousCount: 1 },
      { totalEngines: 20, maliciousCount: 2 },
      { totalEngines: 50, maliciousCount: 3 },
      { totalEngines: 50, maliciousCount: 8 },
    ])(
      'classifies $maliciousCount/$totalEngines solely by direct malicious count (1 or 2 detections stay SUSPICIOUS)',
      ({ totalEngines, maliciousCount }) => {
        const expected = expectedVerdictFromCountRule(
          maliciousCount,
          DEFAULT_VERDICT_THRESHOLDS,
        );
        const result = evaluateThreatVerdict({
          scanId: `count-${totalEngines}-${maliciousCount}`,
          scanType: 'URL',
          now: NOW,
          providerResults: [
            makeProvider({
              detection: {
                maliciousCount,
                suspiciousCount: 0,
                harmlessCount: totalEngines - maliciousCount,
                undetectedCount: 0,
                totalEngines,
                categories: [],
              },
            }),
          ],
        });

        expect(result.verdict).toBe(expected);
      },
    );

    it('respects custom minMaliciousEngines boundaries immediately below and at the threshold', () => {
      const thresholds: VerdictThresholds = {
        ...DEFAULT_VERDICT_THRESHOLDS,
        minMaliciousEngines: 5,
      };

      for (const maliciousCount of [1, 4, 5, 6]) {
        const expected = expectedVerdictFromCountRule(maliciousCount, thresholds);
        const result = evaluateThreatVerdict(
          {
            scanId: `custom-floor-${maliciousCount}`,
            scanType: 'URL',
            now: NOW,
            providerResults: [
              makeProvider({
                detection: {
                  maliciousCount,
                  suspiciousCount: 0,
                  harmlessCount: 50 - maliciousCount,
                  undetectedCount: 0,
                  totalEngines: 50,
                  categories: [],
                },
              }),
            ],
          },
          thresholds,
        );

        expect(result.verdict).toBe(expected);
      }
    });
  });

  describe('Provider detection metric validation', () => {
    it.each([
      {
        label: 'NaN maliciousCount',
        detection: {
          maliciousCount: Number.NaN,
          suspiciousCount: 0,
          harmlessCount: 60,
          undetectedCount: 0,
          totalEngines: 60,
          categories: [],
        },
      },
      {
        label: 'Infinity totalEngines',
        detection: {
          maliciousCount: 0,
          suspiciousCount: 0,
          harmlessCount: 60,
          undetectedCount: 0,
          totalEngines: Number.POSITIVE_INFINITY,
          categories: [],
        },
      },
      {
        label: 'negative suspiciousCount',
        detection: {
          maliciousCount: 0,
          suspiciousCount: -1,
          harmlessCount: 60,
          undetectedCount: 0,
          totalEngines: 60,
          categories: [],
        },
      },
      {
        label: 'fractional harmlessCount',
        detection: {
          maliciousCount: 0,
          suspiciousCount: 0,
          harmlessCount: 59.5,
          undetectedCount: 0,
          totalEngines: 60,
          categories: [],
        },
      },
      {
        label: 'zero totalEngines',
        detection: {
          maliciousCount: 0,
          suspiciousCount: 0,
          harmlessCount: 0,
          undetectedCount: 0,
          totalEngines: 0,
          categories: [],
        },
      },
      {
        label: 'sum of categories greater than totalEngines',
        detection: {
          maliciousCount: 1,
          suspiciousCount: 1,
          harmlessCount: 59,
          undetectedCount: 0,
          totalEngines: 60,
          categories: [],
        },
      },
    ])(
      'classifies $label as MALFORMED_RESPONSE (INCONCLUSIVE, never SAFE) without mutating input',
      ({ detection }) => {
        const inputProvider = makeProvider({ detection });
        const snapshot = structuredClone(inputProvider);

        const result = evaluateThreatVerdict({
          scanId: 'scan-malformed-metrics',
          scanType: 'URL',
          now: NOW,
          providerResults: [inputProvider],
        });

        expect(result.verdict).toBe('INCONCLUSIVE');
        expect(result.providerStatus[0]?.queryStatus).toBe('MALFORMED_RESPONSE');
        expect(result.providerStatus[0]?.errorCategory).toBe('MALFORMED_RESPONSE');
        expect(inputProvider).toEqual(snapshot);
      },
    );

    it('preserves SAFE for a valid completed result with zero malicious and suspicious detections', () => {
      const result = evaluateThreatVerdict({
        scanId: 'scan-valid-zero',
        scanType: 'URL',
        now: NOW,
        providerResults: [
          makeProvider({
            detection: {
              maliciousCount: 0,
              suspiciousCount: 0,
              harmlessCount: 55,
              undetectedCount: 5,
              totalEngines: 60,
              categories: [],
            },
          }),
        ],
      });

      expect(result.verdict).toBe('SAFE');
    });

    it('preserves MALICIOUS from a valid malicious provider alongside a malformed provider', () => {
      const result = evaluateThreatVerdict({
        scanId: 'scan-malformed-and-malicious',
        scanType: 'URL',
        now: NOW,
        providerResults: [
          makeProvider({
            providerName: 'malformed-provider',
            detection: {
              maliciousCount: Number.NaN,
              suspiciousCount: 0,
              harmlessCount: 60,
              undetectedCount: 0,
              totalEngines: 60,
              categories: [],
            },
          }),
          makeProvider({
            providerName: 'valid-malicious-provider',
            detection: {
              maliciousCount: 5,
              suspiciousCount: 0,
              harmlessCount: 55,
              undetectedCount: 0,
              totalEngines: 60,
              categories: ['malware'],
            },
          }),
        ],
      });

      expect(result.verdict).toBe('MALICIOUS');
      expect(result.providerStatus[0]?.queryStatus).toBe('MALFORMED_RESPONSE');
      expect(result.providerStatus[1]?.queryStatus).toBe('COMPLETED');
    });
  });

  describe('Duplicate provider identity handling', () => {
    it('rejects duplicate providers returning identical clean results (never false SAFE)', () => {
      const cleanDetection = {
        maliciousCount: 0,
        suspiciousCount: 0,
        harmlessCount: 65,
        undetectedCount: 5,
        totalEngines: 70,
        categories: [],
      };
      const result = evaluateThreatVerdict({
        scanId: 'dup-clean',
        scanType: 'URL',
        now: NOW,
        providerResults: [
          makeProvider({ providerName: 'dup-provider', detection: cleanDetection }),
          makeProvider({ providerName: 'DUP-PROVIDER', detection: cleanDetection }),
        ],
      });

      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.assessmentLevel).toBe('INSUFFICIENT_EVIDENCE');
      expect(result.appliedRules).toContain('DUPLICATE_PROVIDER_IDENTITY');
      expect(result.providerStatus.every((p) => p.queryStatus === 'MALFORMED_RESPONSE')).toBe(true);
    });

    it('rejects duplicate providers returning conflicting results (malicious vs. clean)', () => {
      const result = evaluateThreatVerdict({
        scanId: 'dup-conflict',
        scanType: 'URL',
        now: NOW,
        providerResults: [
          makeProvider({
            providerName: 'dup-provider',
            detection: {
              maliciousCount: 10,
              suspiciousCount: 0,
              harmlessCount: 50,
              undetectedCount: 10,
              totalEngines: 70,
              categories: ['phishing'],
            },
          }),
          makeProvider({
            providerName: 'dup-provider',
            detection: {
              maliciousCount: 0,
              suspiciousCount: 0,
              harmlessCount: 65,
              undetectedCount: 5,
              totalEngines: 70,
              categories: [],
            },
          }),
        ],
      });

      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.appliedRules).toContain('DUPLICATE_PROVIDER_IDENTITY');
    });

    it('prevents SAFE when a duplicate provider appears alongside a distinct clean provider', () => {
      const cleanDetection = {
        maliciousCount: 0,
        suspiciousCount: 0,
        harmlessCount: 65,
        undetectedCount: 5,
        totalEngines: 70,
        categories: [],
      };
      const result = evaluateThreatVerdict({
        scanId: 'dup-plus-clean',
        scanType: 'URL',
        now: NOW,
        providerResults: [
          makeProvider({ providerName: 'valid-provider', detection: cleanDetection }),
          makeProvider({ providerName: 'dup-provider', detection: cleanDetection }),
          makeProvider({ providerName: 'dup-provider', detection: cleanDetection }),
        ],
      });

      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.appliedRules).toContain('DUPLICATE_PROVIDER_IDENTITY');
      expect(result.appliedRules).toContain('INCOMPLETE_PROVIDER_COVERAGE');
    });
  });

  describe('Evidence reliability provenance and trust policy', () => {
    it('prevents untrusted provider CRITICAL or HIGH-reliability evidence from escalating to MALICIOUS', () => {
      for (const severity of ['CRITICAL', 'HIGH'] as const) {
        const result = evaluateThreatVerdict({
          scanId: `untrusted-provider-${severity}`,
          scanType: 'URL',
          now: NOW,
          providerResults: [
            makeProvider({
              providerName: 'untrusted-provider',
              detection: {
                maliciousCount: 0,
                suspiciousCount: 0,
                harmlessCount: 65,
                undetectedCount: 5,
                totalEngines: 70,
                categories: [],
              },
              evidence: [
                {
                  source: 'untrusted-provider',
                  origin: 'PROVIDER',
                  indicatorType: 'DOMAIN',
                  severity,
                  confidence: 'HIGH',
                  reliability: 'HIGH',
                  timestamp: NOW.toISOString(),
                  explanation: 'Unverified provider claim.',
                },
              ],
            }),
          ],
        });

        expect(result.verdict).toBe('SUSPICIOUS');
        expect(result.appliedRules).toContain('SUSPICIOUS_INDICATORS_PRESENT');
      }
    });

    it('allows explicitly trusted provider evidence to escalate to MALICIOUS per trustPolicy', () => {
      const result = evaluateThreatVerdict({
        scanId: 'trusted-provider-critical',
        scanType: 'URL',
        now: NOW,
        trustPolicy: {
          trustedProviders: ['trusted-provider'],
          trustedLocalSources: ['url-heuristics'],
        },
        providerResults: [
          makeProvider({
            providerName: 'trusted-provider',
            detection: {
              maliciousCount: 0,
              suspiciousCount: 0,
              harmlessCount: 65,
              undetectedCount: 5,
              totalEngines: 70,
              categories: [],
            },
            evidence: [
              {
                source: 'trusted-provider',
                origin: 'PROVIDER',
                indicatorType: 'DOMAIN',
                severity: 'CRITICAL',
                confidence: 'HIGH',
                reliability: 'HIGH',
                timestamp: NOW.toISOString(),
                explanation: 'Trusted provider critical feed match.',
              },
            ],
          }),
        ],
      });

      expect(result.verdict).toBe('MALICIOUS');
      expect(result.appliedRules).toContain('STRONG_MALICIOUS_EVIDENCE');
    });

    it('enforces local evidence trust rules and blocks spoofed provider-origin local evidence', () => {
      const trustedLocal = evaluateThreatVerdict({
        scanId: 'trusted-local',
        scanType: 'URL',
        now: NOW,
        localEvidence: [
          {
            source: 'url-heuristics',
            origin: 'LOCAL',
            indicatorType: 'LOCAL_BLOCKLIST',
            severity: 'CRITICAL',
            confidence: 'HIGH',
            reliability: 'HIGH',
            timestamp: NOW.toISOString(),
            explanation: 'Confirmed local blocklist match.',
          },
        ],
        providerResults: [],
      });
      expect(trustedLocal.verdict).toBe('MALICIOUS');

      const untrustedLocal = evaluateThreatVerdict({
        scanId: 'untrusted-local',
        scanType: 'URL',
        now: NOW,
        localEvidence: [
          {
            source: 'experimental-heuristic',
            origin: 'LOCAL',
            indicatorType: 'HEURISTIC_RULE',
            severity: 'CRITICAL',
            confidence: 'HIGH',
            reliability: 'HIGH',
            timestamp: NOW.toISOString(),
            explanation: 'Untrusted local heuristic.',
          },
        ],
        providerResults: [],
      });
      expect(untrustedLocal.verdict).toBe('SUSPICIOUS');

      const providerOriginInLocal = evaluateThreatVerdict({
        scanId: 'spoofed-local',
        scanType: 'URL',
        now: NOW,
        localEvidence: [
          {
            source: 'url-heuristics',
            origin: 'PROVIDER',
            indicatorType: 'DOMAIN',
            severity: 'CRITICAL',
            confidence: 'HIGH',
            reliability: 'HIGH',
            timestamp: NOW.toISOString(),
            explanation: 'Provider-originated evidence must not trigger local trust.',
          },
        ],
        providerResults: [],
      });
      expect(providerOriginInLocal.verdict).toBe('SUSPICIOUS');
    });
  });
});
