import { describe, expect, it, vi } from 'vitest';
import { FileScanService } from '../../src/services/threat/fileScan.service.js';
import { MockThreatIntelProvider } from '../../src/services/threat/mockThreatProvider.js';
import { VirusTotalProvider } from '../../src/services/threat/virusTotalProvider.js';

const CLEAN_PDF = Buffer.from('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF');
const RISKY_PDF = Buffer.from(
  '%PDF-1.7\n/OpenAction << /S /JavaScript /JS (app.alert(1)) >>\n%%EOF',
);

describe('FileScanService & VirusTotal hash reputation', () => {
  it('disables hash lookup by default and requires both backend enablement and allowHashLookup=true', async () => {
    const fetchSpy = vi.fn<typeof fetch>();
    const vt = new VirusTotalProvider({
      apiKey: 'vt-test-key',
      fetchFn: fetchSpy,
    });

    // 1. Backend disabled, allowHashLookup=true -> no external call, INCONCLUSIVE
    const disabledService = new FileScanService({
      providers: [vt],
      hashLookupEnabledByConfig: false,
    });
    const r1 = await disabledService.scanFile({
      fileName: 'private-contract.pdf',
      buffer: CLEAN_PDF,
      allowHashLookup: true,
    });
    expect(r1.verdict).toBe('INCONCLUSIVE');
    expect(r1.fileSummary.hashLookupPerformed).toBe(false);
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(JSON.stringify(r1)).not.toContain('private-contract.pdf');

    // 2. Backend enabled, allowHashLookup omitted/false -> no external call, INCONCLUSIVE
    const optOutService = new FileScanService({
      providers: [vt],
      hashLookupEnabledByConfig: true,
    });
    const r2 = await optOutService.scanFile({
      fileName: 'private-contract.pdf',
      buffer: CLEAN_PDF,
    });
    expect(r2.verdict).toBe('INCONCLUSIVE');
    expect(r2.fileSummary.hashLookupPerformed).toBe(false);
    expect(fetchSpy).not.toHaveBeenCalled();

    // 3. Static indicators without hash lookup -> SUSPICIOUS (never SAFE, never MALICIOUS alone)
    const r3 = await optOutService.scanFile({
      fileName: 'risky.pdf',
      buffer: RISKY_PDF,
    });
    expect(r3.verdict).toBe('SUSPICIOUS');
    expect(r3.fileSummary.staticIndicators).toEqual([
      'PDF_JAVASCRIPT',
      'PDF_OPEN_ACTION',
    ]);
  });

  it('handles VirusTotal 200 (malicious/suspicious/safe), 404 (unknown -> INCONCLUSIVE), 429, and timeout', async () => {
    let mode: 'MALICIOUS' | 'SUSPICIOUS' | 'SAFE' | '404' | '429' | 'TIMEOUT' =
      'MALICIOUS';

    const fetchFn: typeof fetch = async (input, init) => {
      const url = String(input);
      expect(url).toMatch(/\/files\/[a-f0-9]{64}$/);
      expect(init?.method).toBe('GET');

      if (mode === 'TIMEOUT') {
        throw new DOMException('Aborted', 'AbortError');
      }
      if (mode === '404') {
        return new Response(JSON.stringify({ error: { code: 'NotFoundError' } }), {
          status: 404,
        });
      }
      if (mode === '429') {
        return new Response(JSON.stringify({ error: { code: 'QuotaExceededError' } }), {
          status: 429,
        });
      }

      const stats =
        mode === 'MALICIOUS'
          ? { malicious: 12, suspicious: 1, harmless: 50, undetected: 7, timeout: 0 }
          : mode === 'SUSPICIOUS'
            ? { malicious: 1, suspicious: 1, harmless: 60, undetected: 8, timeout: 0 }
            : { malicious: 0, suspicious: 0, harmless: 65, undetected: 5, timeout: 0 };

      return new Response(
        JSON.stringify({
          data: {
            attributes: {
              last_analysis_stats: stats,
              categories: { engineA: 'trojan' },
            },
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    };

    const vt = new VirusTotalProvider({ apiKey: 'vt-test-key', fetchFn });
    const service = new FileScanService({
      providers: [vt],
      hashLookupEnabledByConfig: true,
    });

    mode = 'MALICIOUS';
    const mal = await service.scanFile({
      fileName: 'sample.pdf',
      buffer: CLEAN_PDF,
      allowHashLookup: true,
    });
    expect(mal.verdict).toBe('MALICIOUS');
    expect(mal.fileSummary.hashLookupPerformed).toBe(true);

    mode = 'SUSPICIOUS';
    const susp = await service.scanFile({
      fileName: 'sample.pdf',
      buffer: CLEAN_PDF,
      allowHashLookup: true,
    });
    expect(susp.verdict).toBe('SUSPICIOUS');

    mode = 'SAFE';
    const safe = await service.scanFile({
      fileName: 'sample.pdf',
      buffer: CLEAN_PDF,
      allowHashLookup: true,
    });
    expect(safe.verdict).toBe('SAFE');

    // Clean VT result + suspicious static indicators must remain SUSPICIOUS, never SAFE
    const riskyWithCleanVt = await service.scanFile({
      fileName: 'risky.pdf',
      buffer: RISKY_PDF,
      allowHashLookup: true,
    });
    expect(riskyWithCleanVt.verdict).toBe('SUSPICIOUS');

    mode = '404';
    const unknownHash = await service.scanFile({
      fileName: 'sample.pdf',
      buffer: CLEAN_PDF,
      allowHashLookup: true,
    });
    expect(unknownHash.verdict).toBe('INCONCLUSIVE');

    mode = '429';
    const rateLimited = await service.scanFile({
      fileName: 'sample.pdf',
      buffer: CLEAN_PDF,
      allowHashLookup: true,
    });
    expect(rateLimited.verdict).toBe('INCONCLUSIVE');

    mode = 'TIMEOUT';
    const timedOut = await service.scanFile({
      fileName: 'sample.pdf',
      buffer: CLEAN_PDF,
      allowHashLookup: true,
    });
    expect(timedOut.verdict).toBe('INCONCLUSIVE');
  });

  it('never produces fake SAFE verdicts from default MockThreatIntelProvider', async () => {
    const mock = new MockThreatIntelProvider();
    const service = new FileScanService({
      providers: [mock],
      hashLookupEnabledByConfig: true,
    });

    const res = await service.scanFile({
      fileName: 'clean.pdf',
      buffer: CLEAN_PDF,
      allowHashLookup: true,
    });
    expect(res.verdict).toBe('INCONCLUSIVE');
  });
});
