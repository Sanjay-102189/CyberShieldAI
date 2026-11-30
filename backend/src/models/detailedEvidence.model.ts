import mongoose, { Schema, type InferSchemaType } from 'mongoose';

export const EVIDENCE_RETENTION_DAYS = 30;
const EVIDENCE_RETENTION_MS = EVIDENCE_RETENTION_DAYS * 86_400_000;

const UUID_V4_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const detailedEvidenceSchema = new Schema(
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
    source: {
      type: String,
      required: true,
      trim: true,
      maxlength: 64,
    },
    origin: {
      type: String,
      enum: ['LOCAL', 'PROVIDER'],
      required: true,
      default: 'PROVIDER',
    },
    indicatorType: {
      type: String,
      required: true,
      trim: true,
      maxlength: 64,
    },
    severity: {
      type: String,
      enum: ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
      required: true,
    },
    confidence: {
      type: String,
      enum: ['LOW', 'MEDIUM', 'HIGH'],
      required: true,
    },
    reliability: {
      type: String,
      enum: ['UNRELIABLE', 'LOW', 'MEDIUM', 'HIGH'],
      required: true,
    },
    sanitizedIndicatorValue: {
      type: String,
      maxlength: 2048,
    },
    sanitizedExplanation: {
      type: String,
      required: true,
      maxlength: 1000,
    },
    observedAt: {
      type: Date,
      required: true,
    },
    expiresAt: {
      type: Date,
      required: true,
      validate: {
        validator(this: { observedAt?: Date }, value: Date) {
          if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
            return false;
          }
          if (
            !(this.observedAt instanceof Date) ||
            Number.isNaN(this.observedAt.getTime())
          ) {
            return false;
          }
          return (
            value.getTime() === this.observedAt.getTime() + EVIDENCE_RETENTION_MS
          );
        },
        message: `expiresAt must equal observedAt + ${EVIDENCE_RETENTION_DAYS} days`,
      },
    },
  },
  {
    versionKey: false,
    strict: 'throw',
  },
);

detailedEvidenceSchema.index({ scanId: 1, firebaseUid: 1 });
detailedEvidenceSchema.index({ firebaseUid: 1, observedAt: -1 });
detailedEvidenceSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

export type DetailedEvidenceDocument = InferSchemaType<
  typeof detailedEvidenceSchema
>;

export const DetailedEvidenceModel =
  (mongoose.models.DetailedEvidence as
    | mongoose.Model<DetailedEvidenceDocument>
    | undefined) ??
  mongoose.model<DetailedEvidenceDocument>(
    'DetailedEvidence',
    detailedEvidenceSchema,
  );
