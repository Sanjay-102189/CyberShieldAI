import { createHash } from 'node:crypto';
import * as yauzl from 'yauzl';
import type { ThreatEvidence } from './threat.types.js';

export const MIN_FILE_BYTES = 1;
export const MAX_FILE_BYTES = 10 * 1024 * 1024; // 10 MB

export const MAX_OOXML_ENTRIES = 250;
export const MAX_OOXML_CENTRAL_DIR_BYTES = 256 * 1024; // 256 KB
export const MAX_OOXML_UNCOMPRESSED_BYTES = 50 * 1024 * 1024; // 50 MB
export const MAX_OOXML_COMPRESSION_RATIO = 50;
export const MAX_OOXML_RELS_ENTRY_BYTES = 64 * 1024; // 64 KB
export const MAX_OOXML_TOTAL_RELS_BYTES = 512 * 1024; // 512 KB

export const SUPPORTED_FILE_EXTENSIONS = [
  'pdf',
  'txt',
  'csv',
  'docx',
  'xlsx',
  'pptx',
  'png',
  'jpg',
  'jpeg',
] as const;

export type SupportedFileExtension = (typeof SUPPORTED_FILE_EXTENSIONS)[number];

export type StaticFileIndicatorCode =
  | 'PDF_JAVASCRIPT'
  | 'PDF_OPEN_ACTION'
  | 'PDF_AUTO_ACTION'
  | 'PDF_LAUNCH_ACTION'
  | 'PDF_EMBEDDED_FILE'
  | 'OOXML_MACRO_PRESENT'
  | 'OOXML_EXTERNAL_REL'
  | 'OOXML_EMBEDDED_OBJECT';

export type FileValidationErrorCode =
  | 'EMPTY_FILE'
  | 'FILE_TOO_LARGE'
  | 'UNSUPPORTED_FILE_TYPE'
  | 'MAGIC_BYTE_MISMATCH'
  | 'ENCRYPTED_ARCHIVE'
  | 'MALFORMED_ARCHIVE'
  | 'ARCHIVE_LIMIT_EXCEEDED'
  | 'NESTED_ARCHIVE_NOT_ALLOWED';

export class FileValidationError extends Error {
  public readonly code: FileValidationErrorCode;

  constructor(code: FileValidationErrorCode, message: string) {
    super(message);
    this.name = 'FileValidationError';
    this.code = code;
  }
}

export interface FileAnalysisInput {
  fileName: string;
  buffer: Buffer;
  now?: Date;
}

export interface AnalyzedFileResult {
  fileExtension: SupportedFileExtension;
  detectedMimeType: string;
  sizeBytes: number;
  sha256: string;
  staticIndicators: StaticFileIndicatorCode[];
  localEvidence: ThreatEvidence[];
}

const EXTENSION_SET = new Set<string>(SUPPORTED_FILE_EXTENSIONS);
const NESTED_ARCHIVE_EXTENSIONS = [
  '.zip',
  '.rar',
  '.7z',
  '.tar',
  '.gz',
  '.iso',
];

const MIME_BY_EXTENSION: Record<SupportedFileExtension, string> = {
  pdf: 'application/pdf',
  txt: 'text/plain',
  csv: 'text/csv',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
};

const OOXML_REQUIRED_DIR: Record<'docx' | 'xlsx' | 'pptx', string> = {
  docx: 'word/',
  xlsx: 'xl/',
  pptx: 'ppt/',
};

function extractExtension(fileName: string): SupportedFileExtension {
  const baseName = fileName.split(/[\\/]/).pop()?.trim() ?? '';
  const dotIdx = baseName.lastIndexOf('.');
  if (dotIdx <= 0 || dotIdx === baseName.length - 1) {
    throw new FileValidationError(
      'UNSUPPORTED_FILE_TYPE',
      'File must have a supported extension',
    );
  }
  const ext = baseName.slice(dotIdx + 1).toLowerCase();
  if (!EXTENSION_SET.has(ext)) {
    throw new FileValidationError(
      'UNSUPPORTED_FILE_TYPE',
      `Unsupported file extension: .${ext}`,
    );
  }
  return ext as SupportedFileExtension;
}

function hasPdfMagic(buf: Buffer): boolean {
  return buf.length >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-';
}

function hasPngMagic(buf: Buffer): boolean {
  const pngSig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (buf.length < pngSig.length) return false;
  return pngSig.every((byte, idx) => buf[idx] === byte);
}

function hasJpegMagic(buf: Buffer): boolean {
  return (
    buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff
  );
}

function hasZipMagic(buf: Buffer): boolean {
  return (
    buf.length >= 4 &&
    buf[0] === 0x50 &&
    buf[1] === 0x4b &&
    buf[2] === 0x03 &&
    buf[3] === 0x04
  );
}

function isValidPlainText(buf: Buffer): boolean {
  if (buf.includes(0x00)) {
    return false;
  }
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(buf);
    return true;
  } catch {
    return false;
  }
}

function validateMagicBytes(
  ext: SupportedFileExtension,
  buf: Buffer,
): void {
  switch (ext) {
    case 'pdf':
      if (!hasPdfMagic(buf)) {
        throw new FileValidationError(
          'MAGIC_BYTE_MISMATCH',
          'File content does not match PDF signature',
        );
      }
      return;
    case 'png':
      if (!hasPngMagic(buf)) {
        throw new FileValidationError(
          'MAGIC_BYTE_MISMATCH',
          'File content does not match PNG signature',
        );
      }
      return;
    case 'jpg':
    case 'jpeg':
      if (!hasJpegMagic(buf)) {
        throw new FileValidationError(
          'MAGIC_BYTE_MISMATCH',
          'File content does not match JPEG signature',
        );
      }
      return;
    case 'txt':
    case 'csv':
      if (!isValidPlainText(buf)) {
        throw new FileValidationError(
          'MAGIC_BYTE_MISMATCH',
          'File content is not valid UTF-8 plain text',
        );
      }
      return;
    case 'docx':
    case 'xlsx':
    case 'pptx':
      if (!hasZipMagic(buf)) {
        throw new FileValidationError(
          'MAGIC_BYTE_MISMATCH',
          'File content does not match OOXML container signature',
        );
      }
      return;
  }
}

function buildStaticEvidence(
  code: StaticFileIndicatorCode,
  explanation: string,
  timestamp: string,
): ThreatEvidence {
  return {
    source: 'file-static-analyzer',
    origin: 'LOCAL',
    indicatorType: 'STATIC_INDICATOR',
    indicatorValue: code,
    severity: 'MEDIUM',
    confidence: 'MEDIUM',
    reliability: 'MEDIUM',
    timestamp,
    explanation,
  };
}

function inspectPdfBytes(
  buf: Buffer,
  timestamp: string,
): { indicators: StaticFileIndicatorCode[]; evidence: ThreatEvidence[] } {
  const content = buf.toString('latin1');
  const checks: Array<{
    code: StaticFileIndicatorCode;
    pattern: RegExp;
    explanation: string;
  }> = [
    {
      code: 'PDF_JAVASCRIPT',
      pattern: /\/(?:JavaScript|JS)(?![A-Za-z0-9_])/,
      explanation: 'PDF structure contains embedded JavaScript action markers.',
    },
    {
      code: 'PDF_OPEN_ACTION',
      pattern: /\/OpenAction(?![A-Za-z0-9_])/,
      explanation: 'PDF structure defines an automatic OpenAction trigger.',
    },
    {
      code: 'PDF_AUTO_ACTION',
      pattern: /\/AA(?![A-Za-z0-9_])/,
      explanation: 'PDF structure defines additional automatic action triggers.',
    },
    {
      code: 'PDF_LAUNCH_ACTION',
      pattern: /\/Launch(?![A-Za-z0-9_])/,
      explanation: 'PDF structure contains a Launch action marker.',
    },
    {
      code: 'PDF_EMBEDDED_FILE',
      pattern: /\/EmbeddedFile(?![A-Za-z0-9_])/,
      explanation: 'PDF structure contains an embedded file stream marker.',
    },
  ];

  const indicators: StaticFileIndicatorCode[] = [];
  const evidence: ThreatEvidence[] = [];

  for (const check of checks) {
    if (check.pattern.test(content)) {
      indicators.push(check.code);
      evidence.push(buildStaticEvidence(check.code, check.explanation, timestamp));
    }
  }

  return { indicators, evidence };
}

function readBoundedRelsEntry(
  zipfile: yauzl.ZipFile,
  entry: yauzl.Entry,
  maxBytes: number,
): Promise<string> {
  return new Promise((resolve, reject) => {
    zipfile.openReadStream(entry, (openErr, stream) => {
      if (openErr || !stream) {
        reject(
          new FileValidationError(
            'MALFORMED_ARCHIVE',
            'Failed to read OOXML relationship entry',
          ),
        );
        return;
      }

      const chunks: Buffer[] = [];
      let total = 0;
      let settled = false;

      const fail = (err: Error) => {
        if (settled) return;
        settled = true;
        stream.destroy();
        reject(err);
      };

      stream.on('data', (chunk: Buffer) => {
        total += chunk.length;
        if (total > maxBytes) {
          fail(
            new FileValidationError(
              'ARCHIVE_LIMIT_EXCEEDED',
              'OOXML relationship entry exceeded maximum decompressed byte limit',
            ),
          );
          return;
        }
        chunks.push(chunk);
      });

      stream.on('error', () => {
        fail(
          new FileValidationError(
            'MALFORMED_ARCHIVE',
            'Corrupted OOXML relationship stream',
          ),
        );
      });

      stream.on('end', () => {
        if (settled) return;
        settled = true;
        resolve(Buffer.concat(chunks, total).toString('utf8'));
      });
    });
  });
}

function readCentralDirectorySize(buf: Buffer): number | null {
  const minOffset = Math.max(0, buf.length - 65_557);
  for (let i = buf.length - 22; i >= minOffset; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      return buf.readUInt32LE(i + 12);
    }
  }
  return null;
}

async function inspectOoxmlArchive(
  ext: 'docx' | 'xlsx' | 'pptx',
  buf: Buffer,
  timestamp: string,
): Promise<{ indicators: StaticFileIndicatorCode[]; evidence: ThreatEvidence[] }> {
  const centralDirBytes = readCentralDirectorySize(buf);
  if (centralDirBytes === null) {
    throw new FileValidationError(
      'MALFORMED_ARCHIVE',
      'Missing ZIP End of Central Directory record',
    );
  }
  if (centralDirBytes > MAX_OOXML_CENTRAL_DIR_BYTES) {
    throw new FileValidationError(
      'ARCHIVE_LIMIT_EXCEEDED',
      'OOXML central directory exceeds maximum allowed size',
    );
  }

  return new Promise((resolve, reject) => {
    yauzl.fromBuffer(buf, { lazyEntries: true }, (err, zipfile) => {
      if (err || !zipfile) {
        reject(
          new FileValidationError(
            'MALFORMED_ARCHIVE',
            'Invalid or corrupted OOXML ZIP container',
          ),
        );
        return;
      }

      let settled = false;
      const fail = (error: FileValidationError) => {
        if (settled) return;
        settled = true;
        try {
          zipfile.close();
        } catch {
          // ignore close errors
        }
        reject(error);
      };

      if (zipfile.entryCount > MAX_OOXML_ENTRIES) {
        fail(
          new FileValidationError(
            'ARCHIVE_LIMIT_EXCEEDED',
            'OOXML archive exceeds maximum allowed entry count',
          ),
        );
        return;
      }

      let seenEntries = 0;
      let totalUncompressedBytes = 0;
      let totalRelsBytes = 0;
      let hasContentTypes = false;
      let hasRequiredDir = false;
      const indicatorSet = new Set<StaticFileIndicatorCode>();
      const evidence: ThreatEvidence[] = [];

      const addIndicator = (
        code: StaticFileIndicatorCode,
        explanation: string,
      ) => {
        if (indicatorSet.has(code)) return;
        indicatorSet.add(code);
        evidence.push(buildStaticEvidence(code, explanation, timestamp));
      };

      zipfile.on('error', (zipErr: unknown) => {
        const msg = zipErr instanceof Error ? zipErr.message : '';
        if (/encrypt/i.test(msg)) {
          fail(
            new FileValidationError(
              'ENCRYPTED_ARCHIVE',
              'Encrypted OOXML entries are not permitted',
            ),
          );
          return;
        }
        fail(
          new FileValidationError(
            'MALFORMED_ARCHIVE',
            'Malformed OOXML archive structure',
          ),
        );
      });

      zipfile.on('entry', (entry: yauzl.Entry) => {
        if (settled) return;
        seenEntries += 1;
        if (seenEntries > MAX_OOXML_ENTRIES) {
          fail(
            new FileValidationError(
              'ARCHIVE_LIMIT_EXCEEDED',
              'OOXML archive exceeds maximum allowed entry count',
            ),
          );
          return;
        }

        if ((entry.generalPurposeBitFlag & 0x01) !== 0) {
          fail(
            new FileValidationError(
              'ENCRYPTED_ARCHIVE',
              'Encrypted OOXML entries are not permitted',
            ),
          );
          return;
        }

        const lowerName = entry.fileName.toLowerCase();
        if (
          NESTED_ARCHIVE_EXTENSIONS.some((archExt) =>
            lowerName.endsWith(archExt),
          )
        ) {
          fail(
            new FileValidationError(
              'NESTED_ARCHIVE_NOT_ALLOWED',
              'Nested archives inside OOXML documents are not permitted',
            ),
          );
          return;
        }

        totalUncompressedBytes += entry.uncompressedSize;
        if (totalUncompressedBytes > MAX_OOXML_UNCOMPRESSED_BYTES) {
          fail(
            new FileValidationError(
              'ARCHIVE_LIMIT_EXCEEDED',
              'OOXML total uncompressed size exceeds safety limit',
            ),
          );
          return;
        }

        if (
          (entry.compressedSize === 0 && entry.uncompressedSize > 0) ||
          (entry.compressedSize > 0 &&
            entry.uncompressedSize / entry.compressedSize >
              MAX_OOXML_COMPRESSION_RATIO)
        ) {
          fail(
            new FileValidationError(
              'ARCHIVE_LIMIT_EXCEEDED',
              'OOXML entry compression ratio exceeds safety limit',
            ),
          );
          return;
        }

        if (lowerName === '[content_types].xml') {
          hasContentTypes = true;
        }
        if (lowerName.startsWith(OOXML_REQUIRED_DIR[ext])) {
          hasRequiredDir = true;
        }

        if (
          lowerName.endsWith('vbaproject.bin') ||
          lowerName.endsWith('vbadata.xml')
        ) {
          addIndicator(
            'OOXML_MACRO_PRESENT',
            'OOXML document contains a VBA macro project binary.',
          );
        }

        if (
          lowerName.includes('/embeddings/') ||
          lowerName.startsWith('embeddings/')
        ) {
          addIndicator(
            'OOXML_EMBEDDED_OBJECT',
            'OOXML document contains embedded OLE or binary objects.',
          );
        }

        if (lowerName.endsWith('.rels')) {
          if (entry.uncompressedSize > MAX_OOXML_RELS_ENTRY_BYTES) {
            fail(
              new FileValidationError(
                'ARCHIVE_LIMIT_EXCEEDED',
                'OOXML relationship entry exceeds size limit',
              ),
            );
            return;
          }
          totalRelsBytes += entry.uncompressedSize;
          if (totalRelsBytes > MAX_OOXML_TOTAL_RELS_BYTES) {
            fail(
              new FileValidationError(
                'ARCHIVE_LIMIT_EXCEEDED',
                'Aggregate OOXML relationship XML size exceeds safety limit',
              ),
            );
            return;
          }

          readBoundedRelsEntry(zipfile, entry, MAX_OOXML_RELS_ENTRY_BYTES)
            .then((relsXml) => {
              if (settled) return;
              if (/TargetMode\s*=\s*["']External["']/i.test(relsXml)) {
                addIndicator(
                  'OOXML_EXTERNAL_REL',
                  'OOXML relationships reference an external remote target.',
                );
              }
              zipfile.readEntry();
            })
            .catch((readErr: unknown) => {
              if (readErr instanceof FileValidationError) {
                fail(readErr);
              } else {
                fail(
                  new FileValidationError(
                    'MALFORMED_ARCHIVE',
                    'Failed to inspect OOXML relationship XML',
                  ),
                );
              }
            });
          return;
        }

        zipfile.readEntry();
      });

      zipfile.on('end', () => {
        if (settled) return;
        settled = true;
        if (!hasContentTypes || !hasRequiredDir) {
          reject(
            new FileValidationError(
              'MAGIC_BYTE_MISMATCH',
              `ZIP container does not match expected .${ext} OOXML structure`,
            ),
          );
          return;
        }
        resolve({
          indicators: Array.from(indicatorSet),
          evidence,
        });
      });

      zipfile.readEntry();
    });
  });
}

export async function analyzeFileBuffer(
  input: FileAnalysisInput,
): Promise<AnalyzedFileResult> {
  const { fileName, buffer } = input;
  const timestamp = (input.now ?? new Date()).toISOString();

  if (buffer.length < MIN_FILE_BYTES) {
    throw new FileValidationError('EMPTY_FILE', 'Uploaded file cannot be empty');
  }

  if (buffer.length > MAX_FILE_BYTES) {
    throw new FileValidationError(
      'FILE_TOO_LARGE',
      `Uploaded file exceeds maximum allowed size of ${MAX_FILE_BYTES} bytes`,
    );
  }

  const fileExtension = extractExtension(fileName);
  validateMagicBytes(fileExtension, buffer);

  const sha256 = createHash('sha256').update(buffer).digest('hex');
  const detectedMimeType = MIME_BY_EXTENSION[fileExtension];

  let staticIndicators: StaticFileIndicatorCode[] = [];
  let localEvidence: ThreatEvidence[] = [];

  if (fileExtension === 'pdf') {
    const pdfResult = inspectPdfBytes(buffer, timestamp);
    staticIndicators = pdfResult.indicators;
    localEvidence = pdfResult.evidence;
  } else if (
    fileExtension === 'docx' ||
    fileExtension === 'xlsx' ||
    fileExtension === 'pptx'
  ) {
    const ooxmlResult = await inspectOoxmlArchive(
      fileExtension,
      buffer,
      timestamp,
    );
    staticIndicators = ooxmlResult.indicators;
    localEvidence = ooxmlResult.evidence;
  }

  return {
    fileExtension,
    detectedMimeType,
    sizeBytes: buffer.length,
    sha256,
    staticIndicators,
    localEvidence,
  };
}
