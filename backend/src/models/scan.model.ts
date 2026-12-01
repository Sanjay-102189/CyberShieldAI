import mongoose, { Schema, type InferSchemaType } from 'mongoose';

export const SCAN_RETENTION_DAYS = 90;
const SCAN_RETENTION_MS = SCAN_RETENTION_DAYS * 86_400_000;

const UUID_V4_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const sanitizedTargetSchema = new Schema(
  {
    sanitizedUrl: {
      type: String,
      required: true,
      trim: true,
      maxlength: 2048,
    },
    hostname: {
      type: String,
      required: true,
      lowercase: true,
      trim: true,
      maxlength: 253,
    },
    originalScheme: {
      type: String,
      enum: ['http', 'https'],
      required: true,
    },
    port: {
      type: String,
      default: '',
      maxlength: 5,
    },
    isIpLiteral: {
      type: Boolean,
      required: true,
    },
    redactedQueryParams: {
      type: [String],
      default: [],
    },
  },
  {
    _id: false,
    strict: 'throw',
  },
);

const messageSummarySchema = new Schema(
  {
    channel: {
      type: String,
      enum: ['sms', 'email', 'chat', 'other'],
      required: true,
      default: 'other',
    },
    characterLength: {
      type: Number,
      required: true,
      min: 1,
      max: 10_000,
      validate: {
        validator: Number.isInteger,
        message: 'characterLength must be an integer',
      },
    },
    extractedUrlCount: {
      type: Number,
      required: true,
      min: 0,
      validate: {
        validator: Number.isInteger,
        message: 'extractedUrlCount must be a non-negative integer',
      },
    },
    scannedUrlCount: {
      type: Number,
      required: true,
      min: 0,
      max: 3,
      validate: {
        validator: Number.isInteger,
        message: 'scannedUrlCount must be an integer between 0 and 3',
      },
    },
    malformedOrBlockedUrlCount: {
      type: Number,
      required: true,
      min: 0,
      validate: {
        validator: Number.isInteger,
        message: 'malformedOrBlockedUrlCount must be a non-negative integer',
      },
    },
    detectedCategories: {
      type: [String],
      default: [],
      validate: {
        validator: (value: string[]) => value.length <= 10,
        message: 'detectedCategories cannot exceed 10 items',
      },
    },
  },
  {
    _id: false,
    strict: 'throw',
  },
);

const fileSummarySchema = new Schema(
  {
    fileExtension: {
      type: String,
      enum: ['pdf', 'txt', 'csv', 'docx', 'xlsx', 'pptx', 'png', 'jpg', 'jpeg'],
      required: true,
    },
    detectedMimeType: {
      type: String,
      required: true,
      trim: true,
      maxlength: 128,
    },
    sizeBytes: {
      type: Number,
      required: true,
      min: 1,
      max: 10 * 1024 * 1024,
      validate: {
        validator: Number.isInteger,
        message: 'sizeBytes must be a positive integer',
      },
    },
    staticIndicators: {
      type: [String],
      default: [],
      validate: {
        validator: (value: string[]) => value.length <= 10,
        message: 'staticIndicators cannot exceed 10 items',
      },
    },
    hashLookupPerformed: {
      type: Boolean,
      required: true,
    },
  },
  {
    _id: false,
    strict: 'throw',
  },
);

const providerStatusSchema = new Schema(
  {
    providerName: {
      type: String,
      required: true,
      trim: true,
      maxlength: 64,
    },
    available: {
      type: Boolean,
      required: true,
    },
    queryStatus: {
      type: String,
      enum: [
        'COMPLETED',
        'UNAVAILABLE',
        'TIMEOUT',
        'RATE_LIMITED',
        'MALFORMED_RESPONSE',
        'ERROR',
      ],
      required: true,
    },
    errorCategory: {
      type: String,
      enum: [
        'NONE',
        'UNAVAILABLE',
        'TIMEOUT',
        'RATE_LIMITED',
        'MALFORMED_RESPONSE',
        'INTERNAL_ERROR',
      ],
      required: true,
    },
  },
  {
    _id: false,
    strict: 'throw',
  },
);

function validateStringArrayBounds(
  minItems: number,
  maxItems: number,
  maxItemLength: number,
) {
  return (value: unknown): boolean => {
    if (!Array.isArray(value)) return false;
    if (value.length < minItems || value.length > maxItems) return false;
    return value.every(
      (item) =>
        typeof item === 'string' &&
        item.trim().length > 0 &&
        item.trim().length <= maxItemLength,
    );
  };
}

const aiExplanationContentSchema = new Schema(
  {
    summary: {
      type: String,
      required: true,
      trim: true,
      minlength: 10,
      maxlength: 500,
    },
    keyFindings: {
      type: [String],
      required: true,
      validate: {
        validator: validateStringArrayBounds(1, 5, 240),
        message: 'keyFindings must contain 1 to 5 non-empty items (max 240 chars)',
      },
    },
    recommendedActions: {
      type: [String],
      required: true,
      validate: {
        validator: validateStringArrayBounds(1, 4, 240),
        message:
          'recommendedActions must contain 1 to 4 non-empty items (max 240 chars)',
      },
    },
    limitations: {
      type: String,
      required: true,
      trim: true,
      minlength: 5,
      maxlength: 300,
    },
  },
  {
    _id: false,
    strict: 'throw',
  },
);

const aiExplanationSchema = new Schema(
  {
    riskLevel: {
      type: String,
      enum: ['LOW', 'MEDIUM', 'HIGH', 'UNKNOWN'],
      required: true,
    },
    generatedBy: {
      type: String,
      enum: ['ai'],
      required: true,
    },
    providerName: {
      type: String,
      required: true,
      trim: true,
      minlength: 1,
      maxlength: 64,
    },
    generatedAt: {
      type: Date,
      required: true,
    },
    explanation: {
      type: aiExplanationContentSchema,
      required: true,
    },
  },
  {
    _id: false,
    strict: 'throw',
  },
);

const scanSchema = new Schema(
  {
    scanId: {
      type: String,
      required: true,
      trim: true,
      validate: {
        validator: (value: string) => UUID_V4_REGEX.test(value),
        message: 'scanId must be a valid UUID v4',
      },
    },
    firebaseUid: {
      type: String,
      required: true,
      trim: true,
      minlength: 1,
    },
    scanType: {
      type: String,
      enum: ['URL', 'MESSAGE', 'FILE'],
      required: true,
    },
    verdict: {
      type: String,
      enum: ['SAFE', 'MALICIOUS', 'SUSPICIOUS', 'INCONCLUSIVE'],
      required: true,
    },
    assessmentLevel: {
      type: String,
      enum: [
        'INSUFFICIENT_EVIDENCE',
        'LOW_COVERAGE',
        'MODERATE_COVERAGE',
        'HIGH_COVERAGE',
      ],
      required: true,
    },
    target: {
      type: sanitizedTargetSchema,
      required(this: { scanType?: string }) {
        return this.scanType === 'URL' || this.scanType === undefined;
      },
      validate: {
        validator(this: { scanType?: string }, value: unknown) {
          return !(
            this.scanType !== 'URL' &&
            this.scanType !== undefined &&
            value != null
          );
        },
        message: 'target is only permitted for URL scans',
      },
    },
    messageSummary: {
      type: messageSummarySchema,
      required(this: { scanType?: string }) {
        return this.scanType === 'MESSAGE';
      },
      validate: {
        validator(this: { scanType?: string }, value: unknown) {
          return !(this.scanType !== 'MESSAGE' && value != null);
        },
        message: 'messageSummary is only permitted for MESSAGE scans',
      },
    },
    fileSummary: {
      type: fileSummarySchema,
      required(this: { scanType?: string }) {
        return this.scanType === 'FILE';
      },
      validate: {
        validator(this: { scanType?: string }, value: unknown) {
          return !(this.scanType !== 'FILE' && value != null);
        },
        message: 'fileSummary is only permitted for FILE scans',
      },
    },
    evidenceCount: {
      type: Number,
      required: true,
      min: 0,
      validate: {
        validator: Number.isInteger,
        message: 'evidenceCount must be a non-negative integer',
      },
      default: 0,
    },
    providerStatus: {
      type: [providerStatusSchema],
      default: [],
    },
    appliedRules: {
      type: [String],
      default: [],
    },
    explanation: {
      type: String,
      required: true,
      maxlength: 1000,
    },
    aiExplanation: {
      type: aiExplanationSchema,
      required: false,
    },
    createdAt: {
      type: Date,
      required: true,
      default: () => new Date(),
    },
    expiresAt: {
      type: Date,
      required: true,
      validate: {
        validator(this: { createdAt?: Date }, value: Date) {
          if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
            return false;
          }
          if (
            !(this.createdAt instanceof Date) ||
            Number.isNaN(this.createdAt.getTime())
          ) {
            return false;
          }
          return value.getTime() === this.createdAt.getTime() + SCAN_RETENTION_MS;
        },
        message: `expiresAt must equal createdAt + ${SCAN_RETENTION_DAYS} days`,
      },
    },
  },
  {
    versionKey: false,
    strict: 'throw',
  },
);

scanSchema.index({ scanId: 1 }, { unique: true });
scanSchema.index({ firebaseUid: 1, createdAt: -1, _id: -1 });
scanSchema.index({ firebaseUid: 1, verdict: 1, createdAt: -1 });
scanSchema.index({ firebaseUid: 1, scanType: 1, createdAt: -1 });
scanSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

export type ScanDocument = InferSchemaType<typeof scanSchema>;

export const ScanModel =
  (mongoose.models.Scan as mongoose.Model<ScanDocument> | undefined) ??
  mongoose.model<ScanDocument>('Scan', scanSchema);
