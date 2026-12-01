import { deflateRawSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import {
  analyzeFileBuffer,
  FileValidationError,
  MAX_FILE_BYTES,
  MAX_OOXML_ENTRIES,
} from '../../src/domain/threat/fileAnalyzer.js';

interface ZipEntryInput {
  name: string;
  data: Buffer;
  flags?: number;
  declaredUncompressedSize?: number;
  compress?: boolean;
}

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i]!;
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildZipBuffer(entries: ZipEntryInput[]): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const compressed = entry.compress ? deflateRawSync(entry.data) : entry.data;
    const method = entry.compress ? 8 : 0;
    const flags = entry.flags ?? 0;
    const crc = crc32(entry.data);
    const uncompressedSize = entry.declaredUncompressedSize ?? entry.data.length;

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(flags, 6);
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(uncompressedSize, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);

    localParts.push(localHeader, nameBuf, compressed);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(flags, 8);
    centralHeader.writeUInt16LE(method, 10);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(uncompressedSize, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

describe('fileAnalyzer', () => {
  it('validates supported formats via magic bytes and computes sha256', async () => {
    const pdf = await analyzeFileBuffer({
      fileName: 'report.pdf',
      buffer: Buffer.from('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF'),
    });
    expect(pdf.fileExtension).toBe('pdf');
    expect(pdf.detectedMimeType).toBe('application/pdf');
    expect(pdf.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(pdf.staticIndicators).toEqual([]);

    const png = await analyzeFileBuffer({
      fileName: 'image.png',
      buffer: Buffer.from([
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00,
      ]),
    });
    expect(png.detectedMimeType).toBe('image/png');

    const jpg = await analyzeFileBuffer({
      fileName: 'photo.JPG',
      buffer: Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]),
    });
    expect(jpg.fileExtension).toBe('jpg');
    expect(jpg.detectedMimeType).toBe('image/jpeg');

    const txt = await analyzeFileBuffer({
      fileName: 'notes.txt',
      buffer: Buffer.from('Hello CyberShield', 'utf8'),
    });
    expect(txt.detectedMimeType).toBe('text/plain');
  });

  it('rejects empty, oversized, unsupported, and magic-byte mismatched files', async () => {
    await expect(
      analyzeFileBuffer({ fileName: 'empty.txt', buffer: Buffer.alloc(0) }),
    ).rejects.toMatchObject({ code: 'EMPTY_FILE' });

    await expect(
      analyzeFileBuffer({
        fileName: 'huge.txt',
        buffer: Buffer.alloc(MAX_FILE_BYTES + 1, 0x41),
      }),
    ).rejects.toMatchObject({ code: 'FILE_TOO_LARGE' });

    for (const badName of ['payload.exe', 'archive.zip', 'macro.docm', 'noext']) {
      await expect(
        analyzeFileBuffer({
          fileName: badName,
          buffer: Buffer.from('MZ\x90\x00', 'latin1'),
        }),
      ).rejects.toMatchObject({ code: 'UNSUPPORTED_FILE_TYPE' });
    }

    await expect(
      analyzeFileBuffer({
        fileName: 'spoofed.pdf',
        buffer: Buffer.from('MZ\x90\x00not a pdf', 'latin1'),
      }),
    ).rejects.toMatchObject({ code: 'MAGIC_BYTE_MISMATCH' });

    await expect(
      analyzeFileBuffer({
        fileName: 'binary.csv',
        buffer: Buffer.from([0x41, 0x00, 0x42]),
      }),
    ).rejects.toMatchObject({ code: 'MAGIC_BYTE_MISMATCH' });
  });

  it('detects PDF static indicators without false-matching similar names', async () => {
    const cleanPdf = await analyzeFileBuffer({
      fileName: 'clean.pdf',
      buffer: Buffer.from('%PDF-1.7\n/Author (JSmith)\n%%EOF'),
    });
    expect(cleanPdf.staticIndicators).toEqual([]);

    const riskyPdf = await analyzeFileBuffer({
      fileName: 'invoice.pdf',
      buffer: Buffer.from(
        '%PDF-1.7\n/OpenAction << /S /JavaScript /JS (app.alert(1)) >>\n/Launch /EmbeddedFile\n%%EOF',
      ),
    });
    expect(riskyPdf.staticIndicators).toEqual([
      'PDF_JAVASCRIPT',
      'PDF_OPEN_ACTION',
      'PDF_LAUNCH_ACTION',
      'PDF_EMBEDDED_FILE',
    ]);
    expect(
      riskyPdf.localEvidence.every(
        (ev) => ev.origin === 'LOCAL' && ev.severity === 'MEDIUM',
      ),
    ).toBe(true);
  });

  it('inspects OOXML archives for macros, embeddings, and external relationships', async () => {
    const docx = buildZipBuffer([
      { name: '[Content_Types].xml', data: Buffer.from('<Types/>') },
      { name: 'word/document.xml', data: Buffer.from('<w:document/>') },
      { name: 'word/vbaProject.bin', data: Buffer.from('vba') },
      { name: 'word/embeddings/oleObject1.bin', data: Buffer.from('ole') },
      {
        name: 'word/_rels/document.xml.rels',
        data: Buffer.from(
          '<Relationships><Relationship Target="https://evil.example/t.dotm" TargetMode="External"/></Relationships>',
        ),
      },
    ]);

    const result = await analyzeFileBuffer({
      fileName: 'doc.docx',
      buffer: docx,
    });
    expect(result.fileExtension).toBe('docx');
    expect(result.staticIndicators).toEqual(
      expect.arrayContaining([
        'OOXML_MACRO_PRESENT',
        'OOXML_EMBEDDED_OBJECT',
        'OOXML_EXTERNAL_REL',
      ]),
    );
  });

  it('rejects encrypted, malformed, nested-archive, and resource-limit-violating OOXML ZIPs', async () => {
    const encryptedZip = buildZipBuffer([
      {
        name: '[Content_Types].xml',
        data: Buffer.from('123456789012<Types/>'),
        flags: 1,
        declaredUncompressedSize: 8,
      },
      { name: 'word/document.xml', data: Buffer.from('<w:document/>') },
    ]);
    await expect(
      analyzeFileBuffer({ fileName: 'enc.docx', buffer: encryptedZip }),
    ).rejects.toMatchObject({ code: 'ENCRYPTED_ARCHIVE' });

    const malformedZip = Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00, 0x01, 0x02]);
    await expect(
      analyzeFileBuffer({ fileName: 'bad.xlsx', buffer: malformedZip }),
    ).rejects.toMatchObject({ code: 'MALFORMED_ARCHIVE' });

    const nestedZip = buildZipBuffer([
      { name: '[Content_Types].xml', data: Buffer.from('<Types/>') },
      { name: 'ppt/slides/slide1.xml', data: Buffer.from('<p:sld/>') },
      { name: 'ppt/embeddings/payload.zip', data: Buffer.from('PK') },
    ]);
    await expect(
      analyzeFileBuffer({ fileName: 'nested.pptx', buffer: nestedZip }),
    ).rejects.toMatchObject({ code: 'NESTED_ARCHIVE_NOT_ALLOWED' });

    // Entry count limit (> 250)
    const tooManyEntries: ZipEntryInput[] = [
      { name: '[Content_Types].xml', data: Buffer.from('<Types/>') },
      { name: 'word/document.xml', data: Buffer.from('<w:document/>') },
    ];
    for (let i = 0; i < MAX_OOXML_ENTRIES; i++) {
      tooManyEntries.push({ name: `word/item-${i}.xml`, data: Buffer.from('x') });
    }
    await expect(
      analyzeFileBuffer({
        fileName: 'many.docx',
        buffer: buildZipBuffer(tooManyEntries),
      }),
    ).rejects.toBeInstanceOf(FileValidationError);

    // Compression ratio limit (> 50:1)
    const highlyCompressible = Buffer.alloc(10_000, 0x41);
    const ratioBomb = buildZipBuffer([
      { name: '[Content_Types].xml', data: Buffer.from('<Types/>') },
      {
        name: 'word/document.xml',
        data: highlyCompressible,
        compress: true,
      },
    ]);
    await expect(
      analyzeFileBuffer({ fileName: 'bomb.docx', buffer: ratioBomb }),
    ).rejects.toMatchObject({ code: 'ARCHIVE_LIMIT_EXCEEDED' });

    // Uncompressed aggregate size limit (> 50 MB)
    const oversizedDeclared = buildZipBuffer([
      { name: '[Content_Types].xml', data: Buffer.from('<Types/>') },
      {
        name: 'word/document.xml',
        data: Buffer.from('x'),
        compress: true,
        declaredUncompressedSize: 60 * 1024 * 1024,
      },
    ]);
    await expect(
      analyzeFileBuffer({
        fileName: 'oversized-uncompressed.docx',
        buffer: oversizedDeclared,
      }),
    ).rejects.toMatchObject({ code: 'ARCHIVE_LIMIT_EXCEEDED' });

    // Central directory size limit (> 256 KB) with <= 250 entries
    const longNameEntries: ZipEntryInput[] = [
      { name: '[Content_Types].xml', data: Buffer.from('<Types/>') },
      { name: 'word/document.xml', data: Buffer.from('<w:document/>') },
    ];
    for (let i = 0; i < 200; i++) {
      longNameEntries.push({
        name: `word/${'a'.repeat(1400)}-${i}.xml`,
        data: Buffer.from('x'),
      });
    }
    await expect(
      analyzeFileBuffer({
        fileName: 'huge-cd.docx',
        buffer: buildZipBuffer(longNameEntries),
      }),
    ).rejects.toMatchObject({ code: 'ARCHIVE_LIMIT_EXCEEDED' });
  });
});
