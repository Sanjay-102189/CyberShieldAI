# CyberShield AI — MongoDB Schema & Retention Design (Milestone 1, Step 1.4.1)

> [!NOTE]
> This is a **design specification** following existing Mongoose conventions in `backend/src/models/user.model.ts` (`versionKey: false`, `InferSchemaType`, strict enums). No Mongoose models are created in Step 1.4.1.

## 1. Data Minimization & Storage Prohibitions

To uphold privacy-by-design and prevent credential leakage, MongoDB documents **must never store**:
- Raw user-submitted URLs (`request.url`).
- Unredacted `normalizedUrl` values.
- Passwords, OAuth `code`s, `access_token`s, `id_token`s, or sensitive query values.
- Original uploaded files (temporary staging uses Firebase Storage with 1-hour expiry, never MongoDB).
- Unnecessary full message bodies (future message scanning stores sanitized indicators/summaries only).

Internal MongoDB `_id` (`ObjectId`) is kept internal for database indexing and cursor stability, and **must not** be exposed in public API responses (use UUID v4 `scanId` instead).

---

## 2. Collection 1: `scans` (`ScanModel`) — 90-Day Retention

Stores the top-level scan summary, verdict, sanitized target metadata, provider status, and static deterministic explanation.

### Design Schema (Mongoose Example)

```ts
import mongoose, { Schema, type InferSchemaType } from 'mongoose';

const sanitizedTargetSchema = new Schema(
  {
    sanitizedUrl: { type: String, required: true, maxlength: 2048 },
    hostname: { type: String, required: true, lowercase: true, trim: true, maxlength: 253 },
    originalScheme: { type: String, enum: ['http', 'https'], required: true },
    port: { type: String, default: '', maxlength: 5 },
    isIpLiteral: { type: Boolean, required: true },
    redactedQueryParams: { type: [String], default: [] },
  },
  { _id: false },
);

const providerStatusSchema = new Schema(
  {
    providerName: { type: String, required: true, trim: true, maxlength: 64 },
    available: { type: Boolean, required: true },
    queryStatus: {
      type: String,
      enum: ['COMPLETED', 'UNAVAILABLE', 'TIMEOUT', 'RATE_LIMITED', 'MALFORMED_RESPONSE', 'ERROR'],
      required: true,
    },
    errorCategory: {
      type: String,
      enum: ['NONE', 'UNAVAILABLE', 'TIMEOUT', 'RATE_LIMITED', 'MALFORMED_RESPONSE', 'INTERNAL_ERROR'],
      required: true,
    },
  },
  { _id: false },
);

const scanSchema = new Schema(
  {
    scanId: {
      type: String,
      required: true,
      unique: true,
      trim: true,
    },
    firebaseUid: {
      type: String,
      required: true,
      index: true,
      trim: true,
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
      enum: ['INSUFFICIENT_EVIDENCE', 'LOW_COVERAGE', 'MODERATE_COVERAGE', 'HIGH_COVERAGE'],
      required: true,
    },
    target: {
      type: sanitizedTargetSchema,
      required: true,
    },
    evidenceCount: {
      type: Number,
      required: true,
      min: 0,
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
    createdAt: {
      type: Date,
      required: true,
      default: () => new Date(),
    },
    expiresAt: {
      type: Date,
      required: true,
    },
  },
  {
    versionKey: false,
  },
);

// Indexes
scanSchema.index({ scanId: 1 }, { unique: true });
scanSchema.index({ firebaseUid: 1, createdAt: -1, _id: -1 });
scanSchema.index({ firebaseUid: 1, verdict: 1, createdAt: -1 });
scanSchema.index({ firebaseUid: 1, scanType: 1, createdAt: -1 });
scanSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
```

---

## 3. Collection 2: `detailed_evidences` (`DetailedEvidenceModel`) — 30-Day Retention

Stored in a separate collection so detailed threat indicators expire after **30 days** while parent scan history remains queryable for **90 days**.

### Design Schema (Mongoose Example)

```ts
const detailedEvidenceSchema = new Schema(
  {
    scanId: {
      type: String,
      required: true,
      trim: true,
    },
    firebaseUid: {
      type: String,
      required: true,
      trim: true,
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
    },
  },
  {
    versionKey: false,
  },
);

// Indexes
detailedEvidenceSchema.index({ scanId: 1, firebaseUid: 1 });
detailedEvidenceSchema.index({ firebaseUid: 1, observedAt: -1 });
detailedEvidenceSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
```

---

## 4. Index Summary

| Collection | Index | Purpose |
|---|---|---|
| `scans` | `{ scanId: 1 }` (`unique: true`) | Fast lookup by public UUID `scanId` |
| `scans` | `{ firebaseUid: 1, createdAt: -1, _id: -1 }` | Default user scan history pagination & sorting |
| `scans` | `{ firebaseUid: 1, verdict: 1, createdAt: -1 }` | Filtered history by `verdict` |
| `scans` | `{ firebaseUid: 1, scanType: 1, createdAt: -1 }` | Filtered history by `scanType` |
| `scans` | `{ expiresAt: 1 }` (`expireAfterSeconds: 0`) | 90-day TTL automatic cleanup |
| `detailed_evidences` | `{ scanId: 1, firebaseUid: 1 }` | Ownership-scoped evidence lookup & single-scan cascade delete |
| `detailed_evidences` | `{ firebaseUid: 1, observedAt: -1 }` | Ownership-scoped bulk delete (`DELETE /api/v1/scans`) |
| `detailed_evidences` | `{ expiresAt: 1 }` (`expireAfterSeconds: 0`) | 30-day TTL automatic cleanup |

---

## 5. Approved Retention Policy & Lifecycle Controls

| Data Category | Retention Window | Primary Storage | Cleanup Mechanism |
|---|---|---|---|
| Scan history (`scans`) | **90 days** | MongoDB Atlas | `expiresAt = createdAt + 90d` TTL index + query-time `expiresAt > now` filter + explicit `DELETE` endpoints |
| Detailed evidence (`detailed_evidences`) | **30 days** | MongoDB Atlas | `expiresAt = createdAt + 30d` TTL index + query-time `expiresAt > now` filter + explicit cascade `DELETE` |
| Temporary uploads | **1 hour** | Firebase Storage (future) | Object lifecycle / signed-URL expiry + immediate post-scan deletion |
| Security logs | **30 days** | Structured backend logs | Log rotation / retention policy (never contains raw URLs or tokens) |

### Handling Delayed MongoDB TTL Deletion
MongoDB's TTL background thread runs approximately every 60 seconds and is **not** instantaneous under load:
1. **Query-time enforcement:** Every `GET /api/v1/scans`, `GET /api/v1/scans/:scanId`, and `DELETE /api/v1/scans/:scanId` query **must** include `expiresAt: { $gt: new Date() }` for both `scans` and `detailed_evidences`, ensuring expired records are immediately invisible even if physical TTL deletion is delayed.
2. **Explicit user deletion:** `DELETE /api/v1/scans/:scanId` and `DELETE /api/v1/scans` execute immediate `deleteOne` / `deleteMany` operations on both collections without waiting for TTL.
3. **Atomic Persistence & Rollback:** Writing `scans` and `detailed_evidences` must execute atomically inside a MongoDB transaction where supported (rolling back partial writes on error). If transactions are unavailable (e.g., standalone local MongoDB), a compensating cleanup (`deleteMany({ scanId, firebaseUid })` on both collections) must run on failure. `persisted: true` is returned only after complete persistence succeeds, never leaving orphaned `detailed_evidences`.
4. **Backup & restoration implications:** MongoDB Atlas point-in-time snapshots/backups may retain documents that have since expired or been deleted by users. Upon any database restore from backup, an operational post-restore purge (`deleteMany({ expiresAt: { $lte: new Date() } })`) and/or TTL catch-up must be accounted for, and users should be informed in privacy documentation that backups age out on the backup retention schedule.
