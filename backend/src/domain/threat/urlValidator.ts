import net from 'node:net';
import { domainToASCII } from 'node:url';

/**
 * SECURITY NOTE — DNS REBINDING (TOCTOU):
 * This validator inspects URL syntax, schemes, hostnames, and literal IPv4/IPv6
 * addresses without performing network or DNS calls. If a future feature fetches
 * user-submitted URLs from the backend, it MUST:
 *   1. Resolve DNS immediately before opening a socket,
 *   2. Validate EVERY resolved IPv4/IPv6 address with `isBlockedIpAddress`,
 *   3. Connect directly to the validated IP (pinning Host/SNI) and disable or
 *      re-validate HTTP redirects so an attacker cannot rebind DNS between check
 *      and connect.
 */

const ALLOWED_SCHEMES = new Set(['http:', 'https:']);

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
]);

const SENSITIVE_QUERY_PARAMS = new Set([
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

export type UrlValidationErrorCode =
  | 'EMPTY_URL'
  | 'URL_TOO_LONG'
  | 'MALFORMED_URL'
  | 'UNSUPPORTED_SCHEME'
  | 'EMBEDDED_CREDENTIALS'
  | 'INVALID_HOSTNAME'
  | 'SSRF_BLOCKED_DESTINATION';

export class UrlValidationError extends Error {
  public readonly code: UrlValidationErrorCode;

  constructor(code: UrlValidationErrorCode, message: string) {
    super(message);
    this.name = 'UrlValidationError';
    this.code = code;
  }
}

export interface ValidatedUrl {
  originalScheme: 'http' | 'https';
  normalizedUrl: string;
  sanitizedUrl: string;
  hostname: string;
  port: string;
  isIpLiteral: boolean;
  redactedQueryParams: string[];
}

function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value;
}

function ipv4InCidr(ipNum: number, network: string, prefixLen: number): boolean {
  const netNum = parseIpv4ToUint32(network);
  if (netNum === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

export function isBlockedIpv4(ip: string): boolean {
  const ipNum = parseIpv4ToUint32(ip);
  if (ipNum === null) return true;

  const blockedCidrs: Array<[string, number]> = [
    ['0.0.0.0', 8],       // "This" network
    ['10.0.0.0', 8],      // Private RFC 1918
    ['100.64.0.0', 10],   // Shared / CGNAT RFC 6598
    ['127.0.0.0', 8],     // Loopback
    ['169.254.0.0', 16],  // Link-local & cloud metadata
    ['172.16.0.0', 12],   // Private RFC 1918
    ['192.0.0.0', 24],    // IETF protocol assignments
    ['192.0.2.0', 24],    // TEST-NET-1
    ['192.88.99.0', 24],  // 6to4 relay anycast
    ['192.168.0.0', 16],  // Private RFC 1918
    ['198.18.0.0', 15],   // Benchmarking
    ['198.51.100.0', 24], // TEST-NET-2
    ['203.0.113.0', 24],  // TEST-NET-3
    ['224.0.0.0', 4],     // Multicast
    ['240.0.0.0', 4],     // Reserved & broadcast
  ];

  return blockedCidrs.some(([netAddr, prefix]) =>
    ipv4InCidr(ipNum, netAddr, prefix),
  );
}

function expandIpv6(rawIp: string): number[] | null {
  const withoutZone = rawIp.split('%')[0]?.toLowerCase() ?? '';
  if (!withoutZone) return null;

  const parts = withoutZone.split('::');
  if (parts.length > 2) return null;

  const parseGroups = (segment: string): number[] | null => {
    if (!segment) return [];
    const tokens = segment.split(':');
    const groups: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i]!;
      if (token.includes('.')) {
        // Embedded IPv4 in last position (e.g. ::ffff:127.0.0.1)
        if (i !== tokens.length - 1) return null;
        const ipv4 = parseIpv4ToUint32(token);
        if (ipv4 === null) return null;
        groups.push((ipv4 >>> 16) & 0xffff, ipv4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
        groups.push(parseInt(token, 16));
      }
    }
    return groups;
  };

  if (parts.length === 1) {
    const groups = parseGroups(parts[0]!);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseGroups(parts[0]!);
  const right = parseGroups(parts[1]!);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;

  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export function isBlockedIpv6(ip: string): boolean {
  const groups = expandIpv6(ip);
  if (!groups) return true;

  const isAllZero = groups.every((g) => g === 0);
  if (isAllZero) return true; // :: unspecified

  const isLoopback =
    groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
  if (isLoopback) return true; // ::1

  // IPv4-mapped IPv6 (::ffff:0:0/96) or IPv4-compatible (::/96)
  const isV4Mapped =
    groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff;
  const isV4Compatible = groups.slice(0, 6).every((g) => g === 0);
  if (isV4Mapped || isV4Compatible) {
    const ipv4 = [
      (groups[6]! >>> 8) & 0xff,
      groups[6]! & 0xff,
      (groups[7]! >>> 8) & 0xff,
      groups[7]! & 0xff,
    ].join('.');
    return isBlockedIpv4(ipv4);
  }

  const first = groups[0]!;
  // fc00::/7 (Unique Local Addresses)
  if ((first & 0xfe00) === 0xfc00) return true;
  // fe80::/10 (Link-Local)
  if ((first & 0xffc0) === 0xfe80) return true;
  // ff00::/8 (Multicast)
  if ((first & 0xff00) === 0xff00) return true;
  // 2001:db8::/32 (Documentation)
  if (first === 0x2001 && groups[1] === 0x0db8) return true;
  // 64:ff9b::/96 (NAT64 well-known prefix)
  if (
    first === 0x0064 &&
    groups[1] === 0xff9b &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0
  ) {
    return true;
  }
  // 100::/64 (Discard-only prefix)
  if (
    first === 0x0100 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0
  ) {
    return true;
  }
  // 2001::/32 (Teredo tunneling)
  if (first === 0x2001 && groups[1] === 0x0000) return true;

  return false;
}

export function isBlockedIpAddress(host: string): boolean {
  const bare = host.startsWith('[') && host.endsWith(']')
    ? host.slice(1, -1)
    : host;
  const clean = bare.split('%')[0] ?? bare;

  if (net.isIPv4(clean)) {
    return isBlockedIpv4(clean);
  }
  if (net.isIPv6(clean)) {
    return isBlockedIpv6(clean);
  }
  return false;
}

export function validateAndNormalizeUrl(rawInput: string): ValidatedUrl {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new UrlValidationError('EMPTY_URL', 'URL must not be empty');
  }
  if (trimmed.length > 2048) {
    throw new UrlValidationError('URL_TOO_LONG', 'URL exceeds 2048 characters');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new UrlValidationError('MALFORMED_URL', 'URL is malformed');
  }

  if (!ALLOWED_SCHEMES.has(parsed.protocol)) {
    throw new UrlValidationError(
      'UNSUPPORTED_SCHEME',
      `Unsupported URL scheme: ${parsed.protocol}`,
    );
  }

  if (parsed.username || parsed.password) {
    throw new UrlValidationError(
      'EMBEDDED_CREDENTIALS',
      'URLs with embedded credentials are not permitted',
    );
  }

  const rawHostname = parsed.hostname.replace(/\.+$/, '').toLowerCase();
  if (!rawHostname) {
    throw new UrlValidationError('INVALID_HOSTNAME', 'URL hostname is missing');
  }

  const asciiHostname = rawHostname.startsWith('[')
    ? rawHostname
    : domainToASCII(rawHostname).toLowerCase();

  if (!asciiHostname) {
    throw new UrlValidationError(
      'INVALID_HOSTNAME',
      'URL hostname could not be normalized safely',
    );
  }

  if (
    BLOCKED_HOSTNAMES.has(asciiHostname) ||
    asciiHostname.endsWith('.localhost') ||
    asciiHostname.endsWith('.local') ||
    asciiHostname.endsWith('.internal')
  ) {
    throw new UrlValidationError(
      'SSRF_BLOCKED_DESTINATION',
      'Local or internal hostnames are not permitted',
    );
  }

  const bareHost =
    asciiHostname.startsWith('[') && asciiHostname.endsWith(']')
      ? asciiHostname.slice(1, -1)
      : asciiHostname;
  const isIpLiteral = net.isIP(bareHost.split('%')[0] ?? bareHost) !== 0;

  if (isIpLiteral && isBlockedIpAddress(asciiHostname)) {
    throw new UrlValidationError(
      'SSRF_BLOCKED_DESTINATION',
      'Private, loopback, link-local, multicast, or reserved IP addresses are not permitted',
    );
  }

  // Reconstruct normalized URL with ASCII/lowercase hostname while preserving path & query meaning.
  const normalizedObj = new URL(parsed.toString());
  normalizedObj.hostname = asciiHostname;
  const normalizedUrl = normalizedObj.toString();

  // Redact sensitive query parameter values and strip URL fragments for safe persistence/logging.
  const redactedParams: string[] = [];
  const sanitizedObj = new URL(normalizedUrl);
  sanitizedObj.hash = '';
  for (const key of Array.from(new Set(sanitizedObj.searchParams.keys()))) {
    if (SENSITIVE_QUERY_PARAMS.has(key.toLowerCase())) {
      redactedParams.push(key);
      sanitizedObj.searchParams.set(key, '[REDACTED]');
    }
  }

  return {
    originalScheme: parsed.protocol === 'https:' ? 'https' : 'http',
    normalizedUrl,
    sanitizedUrl: sanitizedObj.toString(),
    hostname: asciiHostname,
    port: parsed.port,
    isIpLiteral,
    redactedQueryParams: redactedParams,
  };
}
