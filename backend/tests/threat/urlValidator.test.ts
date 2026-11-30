import { describe, expect, it } from 'vitest';
import {
  isBlockedIpAddress,
  UrlValidationError,
  validateAndNormalizeUrl,
} from '../../src/domain/threat/urlValidator.js';

describe('URL Validator, Normalizer & SSRF Guard', () => {
  it('accepts valid HTTP and HTTPS URLs and normalizes hostnames', () => {
    const res = validateAndNormalizeUrl('https://Example.COM./Path/Sub?page=2');
    expect(res.originalScheme).toBe('https');
    expect(res.hostname).toBe('example.com');
    expect(res.normalizedUrl).toBe('https://example.com/Path/Sub?page=2');
    expect(res.sanitizedUrl).toBe('https://example.com/Path/Sub?page=2');
    expect(res.isIpLiteral).toBe(false);
  });

  it('normalizes internationalized domain names safely to ASCII punycode', () => {
    const res = validateAndNormalizeUrl('https://münchen.de/login');
    expect(res.hostname).toBe('xn--mnchen-3ya.de');
    expect(res.normalizedUrl).toBe('https://xn--mnchen-3ya.de/login');
  });

  it('redacts sensitive query parameters in sanitizedUrl while keeping safe ones', () => {
    const res = validateAndNormalizeUrl(
      'https://app.example.com/callback?token=secret123&api_key=key999&page=3&code=abc',
    );
    expect(res.redactedQueryParams).toEqual(['token', 'api_key', 'code']);
    expect(res.sanitizedUrl).toContain('token=%5BREDACTED%5D');
    expect(res.sanitizedUrl).toContain('api_key=%5BREDACTED%5D');
    expect(res.sanitizedUrl).toContain('code=%5BREDACTED%5D');
    expect(res.sanitizedUrl).toContain('page=3');
    expect(res.sanitizedUrl).not.toContain('secret123');
    expect(res.sanitizedUrl).not.toContain('key999');
  });

  it('rejects unsupported URL schemes', () => {
    for (const bad of [
      'javascript:alert(1)',
      'file:///etc/passwd',
      'data:text/html,<script>alert(1)</script>',
      'ftp://files.example.com/a.zip',
    ]) {
      expect(() => validateAndNormalizeUrl(bad)).toThrow(UrlValidationError);
      try {
        validateAndNormalizeUrl(bad);
      } catch (err) {
        expect((err as UrlValidationError).code).toBe('UNSUPPORTED_SCHEME');
      }
    }
  });

  it('rejects malformed URLs, empty inputs, and embedded credentials', () => {
    expect(() => validateAndNormalizeUrl('')).toThrow(UrlValidationError);
    expect(() => validateAndNormalizeUrl('not a url')).toThrow(
      UrlValidationError,
    );
    expect(() =>
      validateAndNormalizeUrl('https://user:pass@example.com/login'),
    ).toThrow(UrlValidationError);
  });

  it('rejects localhost and internal hostnames', () => {
    for (const url of [
      'http://localhost/admin',
      'http://sub.localhost:8080/',
      'http://localhost.localdomain/',
      'http://metadata.internal/latest',
      'http://printer.local/',
    ]) {
      expect(() => validateAndNormalizeUrl(url)).toThrow(UrlValidationError);
    }
  });

  it('rejects loopback, private, link-local, multicast, and reserved IPv4 addresses (including integer/hex forms)', () => {
    for (const url of [
      'http://127.0.0.1/',
      'http://127.0.1.1:3000/',
      'http://2130706433/',     // 127.0.0.1 as integer
      'http://0x7f000001/',     // 127.0.0.1 as hex
      'http://0.0.0.0/',
      'http://10.0.0.1/',
      'http://172.16.0.1/',
      'http://172.31.255.254/',
      'http://192.168.1.1/',
      'http://169.254.169.254/latest/meta-data/',
      'http://100.64.0.1/',
      'http://224.0.0.1/',
      'http://255.255.255.255/',
    ]) {
      expect(() => validateAndNormalizeUrl(url)).toThrow(UrlValidationError);
    }
  });

  it('rejects loopback, private, link-local, multicast, and IPv4-mapped IPv6 addresses', () => {
    for (const url of [
      'http://[::1]/',
      'http://[::]/',
      'http://[fe80::1]/',
      'http://[fc00::1]/',
      'http://[fd12:3456:789a::1]/',
      'http://[ff02::1]/',
      'http://[::ffff:127.0.0.1]/',
      'http://[::ffff:169.254.169.254]/',
      'http://[::ffff:10.0.0.1]/',
      'http://[64:ff9b::1]/',
      'http://[100::1]/',
      'http://[2001::1]/',
    ]) {
      expect(() => validateAndNormalizeUrl(url)).toThrow(UrlValidationError);
    }
  });

  it('strips URL fragments completely from sanitizedUrl while preserving query redaction', () => {
    const accessFrag = validateAndNormalizeUrl(
      'https://app.example.com/cb#access_token=secret',
    );
    expect(accessFrag.sanitizedUrl).toBe('https://app.example.com/cb');
    expect(accessFrag.sanitizedUrl).not.toContain('#');
    expect(accessFrag.sanitizedUrl).not.toContain('secret');

    const idFrag = validateAndNormalizeUrl(
      'https://app.example.com/cb#id_token=secret',
    );
    expect(idFrag.sanitizedUrl).toBe('https://app.example.com/cb');

    const multiFrag = validateAndNormalizeUrl(
      'https://app.example.com/cb#access_token=abc&token_type=bearer&expires_in=3600',
    );
    expect(multiFrag.sanitizedUrl).toBe('https://app.example.com/cb');

    const queryAndFrag = validateAndNormalizeUrl(
      'https://app.example.com/cb?token=qsecret&page=2#id_token=fsecret',
    );
    expect(queryAndFrag.redactedQueryParams).toEqual(['token']);
    expect(queryAndFrag.sanitizedUrl).toBe(
      'https://app.example.com/cb?token=%5BREDACTED%5D&page=2',
    );
    expect(queryAndFrag.sanitizedUrl).not.toContain('qsecret');
    expect(queryAndFrag.sanitizedUrl).not.toContain('fsecret');
    expect(queryAndFrag.sanitizedUrl).not.toContain('#');

    const normalFrag = validateAndNormalizeUrl(
      'https://example.com/docs#section-2',
    );
    expect(normalFrag.sanitizedUrl).toBe('https://example.com/docs');
    expect(normalFrag.sanitizedUrl).not.toContain('#');
  });

  it('allows public IPv4 and IPv6 addresses', () => {
    expect(isBlockedIpAddress('8.8.8.8')).toBe(false);
    expect(isBlockedIpAddress('1.1.1.1')).toBe(false);
    expect(isBlockedIpAddress('[2606:4700:4700::1111]')).toBe(false);

    const v4 = validateAndNormalizeUrl('https://8.8.8.8/dns-query');
    expect(v4.isIpLiteral).toBe(true);
    expect(v4.hostname).toBe('8.8.8.8');
  });
});
