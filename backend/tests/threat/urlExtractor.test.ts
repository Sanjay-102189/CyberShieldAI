import { describe, expect, it } from 'vitest';
import {
  extractAndValidateMessageUrls,
  MAX_MESSAGE_URLS_TO_SCAN,
} from '../../src/domain/threat/urlExtractor.js';

describe('extractAndValidateMessageUrls', () => {
  const fixedNow = () => new Date('2026-11-30T15:00:00.000Z');

  it('extracts explicit HTTP/HTTPS URLs, strips trailing punctuation, and ignores non-HTTP schemes', () => {
    const msg =
      'Check https://example.com/path?a=1, and (http://test.org/login)! Ignore ftp://files.example.com and javascript:alert(1).';
    const result = extractAndValidateMessageUrls(msg, { now: fixedNow });

    expect(result.totalCandidates).toBe(2);
    expect(result.validUniqueCount).toBe(2);
    expect(result.scannedCount).toBe(2);
    expect(result.malformedOrBlockedCount).toBe(0);
    expect(result.truncated).toBe(false);
    expect(result.urlsToScan.map((u) => u.sanitizedUrl)).toEqual([
      'https://example.com/path?a=1',
      'http://test.org/login',
    ]);
  });

  it('deduplicates URLs using normalized sanitizedUrl (case, fragments, sensitive params)', () => {
    const msg =
      'Visit https://Example.COM/verify?token=secret1#frag1 and https://example.com/verify?token=secret2#frag2';
    const result = extractAndValidateMessageUrls(msg, { now: fixedNow });

    expect(result.totalCandidates).toBe(2);
    expect(result.validUniqueCount).toBe(1);
    expect(result.scannedCount).toBe(1);
    expect(result.urlsToScan[0]!.sanitizedUrl).toBe(
      'https://example.com/verify?token=%5BREDACTED%5D',
    );
  });

  it('caps scanning at 3 unique valid URLs and reports truncation', () => {
    const msg = [
      'https://one.example.com',
      'https://two.example.com',
      'https://three.example.com',
      'https://four.example.com',
      'https://five.example.com',
    ].join(' ');

    const result = extractAndValidateMessageUrls(msg, { now: fixedNow });

    expect(result.totalCandidates).toBe(5);
    expect(result.validUniqueCount).toBe(5);
    expect(result.scannedCount).toBe(MAX_MESSAGE_URLS_TO_SCAN);
    expect(result.truncated).toBe(true);
    expect(result.ruleCodes).toContain('MESSAGE_URL_LIMIT_EXCEEDED');
    expect(result.urlsToScan.map((u) => u.hostname)).toEqual([
      'one.example.com',
      'two.example.com',
      'three.example.com',
    ]);
  });

  it('converts malformed, credential-bearing, and SSRF-blocked URLs to sanitized LOCAL evidence without leaking raw URLs', () => {
    const secretUser = 'victimUser';
    const secretPass = 'SuperSecretPwd99';
    const msg = [
      `https://${secretUser}:${secretPass}@phish.example.com/login?api_key=leak123`,
      'http://127.0.0.1:8080/admin',
      'http://169.254.169.254/latest/meta-data',
      'https://[invalid-ipv6/path',
    ].join(' ');

    const result = extractAndValidateMessageUrls(msg, { now: fixedNow });
    const serializedEvidence = JSON.stringify(result.evidence);

    expect(result.scannedCount).toBe(0);
    expect(result.malformedOrBlockedCount).toBe(4);
    expect(result.ruleCodes).toContain('MESSAGE_BLOCKED_OR_CREDENTIAL_URL');
    expect(result.ruleCodes).toContain('MESSAGE_MALFORMED_URL');
    expect(serializedEvidence).not.toContain(secretUser);
    expect(serializedEvidence).not.toContain(secretPass);
    expect(serializedEvidence).not.toContain('leak123');
    expect(serializedEvidence).not.toContain('127.0.0.1');
    expect(serializedEvidence).not.toContain('169.254.169.254');

    for (const ev of result.evidence) {
      expect(ev.origin).toBe('LOCAL');
      expect(ev.source).toBe('message-heuristics');
      expect(ev.indicatorValue).toBeUndefined();
    }
  });
});
