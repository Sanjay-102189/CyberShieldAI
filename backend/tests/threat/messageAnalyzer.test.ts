import { describe, expect, it } from 'vitest';
import {
  analyzeMessageText,
  MAX_MESSAGE_LENGTH,
  MessageValidationError,
} from '../../src/domain/threat/messageAnalyzer.js';
import { evaluateThreatVerdict } from '../../src/domain/threat/verdictEngine.js';

describe('analyzeMessageText', () => {
  const fixedNow = () => new Date('2026-11-30T15:00:00.000Z');

  it('detects credential harvesting combined with urgency/impersonation as HIGH local evidence', () => {
    const message =
      'Bank alert: unauthorized login detected. Your account will be suspended within 24 hours unless you verify your OTP and password at the link.';
    const result = analyzeMessageText(message, {
      now: fixedNow,
      hasExternalUrls: true,
    });

    expect(result.categories).toContain('CREDENTIAL_REQUEST');
    expect(result.categories).toContain('URGENCY');
    expect(result.categories).toContain('IMPERSONATION');
    expect(result.ruleCodes).toContain('MESSAGE_CREDENTIAL_HARVESTING_COMBO');
    expect(
      result.evidence.some(
        (ev) =>
          ev.source === 'message-heuristics' &&
          ev.origin === 'LOCAL' &&
          ev.severity === 'HIGH' &&
          ev.confidence === 'HIGH' &&
          ev.reliability === 'HIGH',
      ),
    ).toBe(true);
  });

  it('suppresses credential-harvesting classification for defensive security warnings', () => {
    const warnings = [
      'Never share your OTP or password with anyone, including support staff.',
      'Your bank will never ask you to send your PIN or verification code.',
      'Do not share your recovery phrase or CVV via SMS.',
    ];

    for (const warning of warnings) {
      const result = analyzeMessageText(warning, { now: fixedNow });
      expect(result.categories).not.toContain('CREDENTIAL_REQUEST');
      expect(result.evidence.some((ev) => ev.severity === 'HIGH')).toBe(false);
    }
  });

  it('does not classify isolated keywords (OTP, bank, urgent, verify) as MALICIOUS', () => {
    const benignMessages = [
      'Your OTP for login is 482910.',
      'I am heading to the bank after lunch.',
      'Please verify if the meeting is still urgent for tomorrow.',
      'Can you verify the document before Friday?',
    ];

    for (const msg of benignMessages) {
      const analysis = analyzeMessageText(msg, { now: fixedNow });
      expect(analysis.evidence.some((ev) => ev.severity === 'HIGH' || ev.severity === 'CRITICAL')).toBe(false);

      const verdict = evaluateThreatVerdict({
        scanId: '11111111-2222-4333-8444-555555555555',
        scanType: 'MESSAGE',
        providerResults: [],
        localEvidence: analysis.evidence,
      });
      expect(verdict.verdict).not.toBe('MALICIOUS');
    }
  });

  it('escalates to HIGH on 3+ co-occurring phishing categories even without explicit credential request', () => {
    const message =
      'Official notice from tax department: you have won a tax refund! Your account will be closed within 24 hours unless you click the link below via bit.ly/claim.';
    const result = analyzeMessageText(message, { now: fixedNow });

    expect(result.categories.length).toBeGreaterThanOrEqual(3);
    expect(result.ruleCodes).toContain('MESSAGE_MULTI_SIGNAL_PHISHING');
    expect(result.evidence.some((ev) => ev.severity === 'HIGH')).toBe(true);
  });

  it('never leaks raw message excerpts, OTPs, emails, or phone numbers into evidence', () => {
    const sensitiveMsg =
      'Bank alert: user alice.secret@example.com phone +1-555-019-8877, share OTP 994411 and password SuperSecretPass123! Account will be suspended within 24 hours.';
    const result = analyzeMessageText(sensitiveMsg, { now: fixedNow });
    const serialized = JSON.stringify(result);

    expect(serialized).not.toContain('alice.secret@example.com');
    expect(serialized).not.toContain('555-019-8877');
    expect(serialized).not.toContain('994411');
    expect(serialized).not.toContain('SuperSecretPass123');
    for (const ev of result.evidence) {
      expect(ev.indicatorValue).toBeUndefined();
    }
  });

  it('enforces empty and 10,000-character length limits and resists ReDoS on adversarial input', () => {
    expect(() => analyzeMessageText('   ')).toThrow(MessageValidationError);
    expect(() => analyzeMessageText('a'.repeat(MAX_MESSAGE_LENGTH + 1))).toThrow(
      MessageValidationError,
    );

    const adversarial = `${'verify '.repeat(1400)} ${'urgent '.repeat(20)}`;
    expect(adversarial.length).toBeLessThanOrEqual(MAX_MESSAGE_LENGTH);

    const start = performance.now();
    const res = analyzeMessageText(adversarial, { now: fixedNow });
    const elapsedMs = performance.now() - start;

    expect(res.characterLength).toBe(adversarial.trim().length);
    expect(elapsedMs).toBeLessThan(100);
  });

  it('preserves existing URL verdict behavior while trusting message-heuristics for MESSAGE scans', () => {
    const urlResult = evaluateThreatVerdict({
      scanId: '11111111-2222-4333-8444-555555555555',
      scanType: 'URL',
      providerResults: [
        {
          providerName: 'virustotal',
          available: true,
          queryStatus: 'COMPLETED',
          errorCategory: 'NONE',
          detection: {
            maliciousCount: 0,
            suspiciousCount: 0,
            harmlessCount: 60,
            undetectedCount: 10,
            totalEngines: 70,
            categories: [],
          },
          evidence: [],
        },
      ],
    });
    expect(urlResult.verdict).toBe('SAFE');

    const analysis = analyzeMessageText(
      'Security team: unauthorized login detected! Confirm your password and OTP immediately.',
      { now: fixedNow, hasExternalUrls: true },
    );
    const msgVerdict = evaluateThreatVerdict({
      scanId: '22222222-2222-4333-8444-555555555555',
      scanType: 'MESSAGE',
      providerResults: [],
      localEvidence: analysis.evidence,
    });
    expect(msgVerdict.verdict).toBe('MALICIOUS');
  });
});
