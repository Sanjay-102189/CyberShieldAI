# CyberShield AI — Phase 2.1 / 2.2: Corrected Production Architecture Blueprint

> **Document Type:** Architecture Correction — Planning Only (Updated with Phase 2.2 Final Pre-Implementation Corrections)  
> **Date:** 2026-11-28  
> **Supersedes:** Phase 2 Architecture Blueprint  
> **Status:** ⏳ Milestone 0 Conditionally Approved (Pending Review of Phase 2.2 Document Updates)  
> **Verification Basis:** Confirmed installed packages, `pubspec.lock` constraints, live tool checks (`flutter --version` / `dart --version` required at start of Milestone 0)

---

## Approved Infrastructure Decisions (Phase 2.2)

1. **MongoDB Atlas M0 free tier** for development (`cybershieldai_dev`). Staging and production database setup deferred.
2. **Render Free tier** for initial development deployment. Paid Starter deployment deferred until required.
3. **Android minimum SDK API 24**, subject to dependency and device compatibility verification.
4. **Approved Stack Preserved:** Flutter, Riverpod, GoRouter, Dio, Express, TypeScript, Firebase Auth, and MongoDB.

---

## Correction Index

Every section marked **⚡ CORRECTED** identifies a specific error or refinement from Phase 2 / 2.1 and its resolution.
Sections marked **✅ PRESERVED** are carried forward unchanged.

| # | Correction Area | Severity | Phase |
|---|---|---|---|
| C-01 | SDK Compatibility Baseline | High | 2.1 |
| C-02 | File Upload Architecture | Critical | 2.1 |
| C-03 | Threat Verdict Engine — AI Overreach | Critical | 2.1 |
| C-04 | Background Job Processing | High | 2.1 |
| C-05 | Database Ownership (Firestore vs MongoDB) | High | 2.1 |
| C-06 | Authentication — JWT_SECRET + Apple Sign-In | Medium | 2.1 |
| C-07 | Registration / First-Login Provisioning Flow | High | 2.1 |
| C-08 | Role Assignment Security | High | 2.1 |
| C-09 | External API Privacy Documentation | Medium | 2.1 |
| C-10 | API Contracts — Missing Endpoints | High | 2.1 |
| C-11 | MCP Server Verification | Medium | 2.1 |
| C-12 | Cost & Deployment Infrastructure | Medium | 2.1 |
| C-13 | Clarify File-Upload Architecture (Backend-Authorized Direct-to-Storage) | Critical | 2.2 |
| C-14 | Strengthen Threat Verdict Semantics & Confidence Model | Critical | 2.2 |
| C-15 | Correct SDK Verification (Lock Constraints vs Installed SDK) | High | 2.2 |
| C-16 | Resolve Milestone 0 Database Dependency (MongoDB M0 in M0) | High | 2.2 |
| C-17 | Strengthen Job Execution Safety (AbortController & Idempotency) | High | 2.2 |
| C-18 | Refine Security Details (Prompt Separation, Claims Merge, Policy vs Malware) | High | 2.2 |
| C-19 | Replace unsupported 10-min GCS lifecycle assumption with scheduled backend cleanup | Medium | Deferred (M2) |
| C-20 | Resolve 25 MB vs 50 MB upload limit | Medium | Deferred (M2) |
| C-21 | Correct async file processing & cleanup order; clarify per-file consent | High | Deferred (M2) |
| C-22 | Resolve malicious detection & `isMalicious` semantics; clarify inconclusive score | High | Deferred (M1) |

---

## Table of Contents

1. [Corrected Technology Decisions](#1-corrected-technology-decisions)
2. [Updated System Architecture](#2-updated-system-architecture)
3. [Revised Database Design](#3-revised-database-design)
4. [Revised API Contracts](#4-revised-api-contracts)
5. [Threat Scoring Methodology](#5-threat-scoring-methodology)
6. [Background Job Architecture](#6-background-job-architecture)
7. [Corrected Authentication Architecture](#7-corrected-authentication-architecture)
8. [Corrected Security Architecture](#8-corrected-security-architecture)
9. [Revised MCP Plan](#9-revised-mcp-plan)
10. [Revised Implementation Roadmap](#10-revised-implementation-roadmap)
11. [Remaining Unresolved Decisions](#11-remaining-unresolved-decisions)

---

## 1. Corrected Technology Decisions

### C-01 / C-15 ⚡ CORRECTED — SDK Compatibility Baseline & Verification

**Phase 2 / 2.1 Error:** Phase 2 stated "Flutter ≥3.27 / Dart ≥3.12" without anchoring to the lock file, and Phase 2.1 claimed that `pubspec.lock` resolving packages confirms the installed SDK on this machine is ≥3.27.0. A lock file only records **package dependency constraints**, not the actual SDK binary currently installed on the developer's machine.

**Lock-File Constraints (from `pubspec.lock`):**
```
sdks:
  dart: ">=3.12.2 <4.0.0"
  flutter: ">=3.27.0"
```

**Correction (C-15):**
1. Distinguish `pubspec.lock` SDK constraints from the actual installed SDK versions.
2. **Do not claim** the installed SDK version is verified from `pubspec.lock` constraints alone.
3. Require running `flutter --version` and `dart --version` as a **mandatory pre-implementation verification step** at the start of Milestone 0 before any SDK-dependent implementation or package installation begins.
4. All package selections remain targeted against the `pubspec.lock` baseline (`dart >=3.12.2 <4.0.0`, `flutter >=3.27.0`), subject to live CLI verification.

**Corrected Package Compatibility Matrix:**

| Package | Version Constraint | Dart Minimum | Compatible |
|---|---|---|---|
| `flutter_riverpod` | ^2.6.1 | ≥3.0.0 | ✅ |
| `riverpod_annotation` | ^2.6.1 | ≥3.0.0 | ✅ |
| `go_router` | ^14.6.3 | ≥3.0.0 | ✅ |
| `dio` | ^5.7.0 | ≥2.17.0 | ✅ |
| `firebase_core` | ^3.15.2 | ≥3.2.0 | ✅ (already in lock) |
| `firebase_auth` | ^5.7.0 | ≥3.2.0 | ✅ (already in lock) |
| `cloud_firestore` | ^5.6.12 | ≥3.2.0 | ✅ (already in lock) |
| `google_sign_in` | ^6.3.0 | ≥3.2.0 | ✅ (already in lock) |
| `flutter_secure_storage` | ^9.2.2 | ≥3.0.0 | ✅ |
| `flutter_dotenv` | ^5.2.1 | ≥3.0.0 | ✅ |
| `json_annotation` | ^4.9.0 | ≥3.0.0 | ✅ |
| `freezed_annotation` | ^2.4.4 | ≥3.0.0 | ✅ |
| `retrofit` | ^4.4.1 | ≥3.0.0 | ✅ |
| `file_picker` | ^8.1.7 | ≥3.0.0 | ✅ |
| `flutter_local_notifications` | ^18.0.1 | ≥3.0.0 | ✅ |
| `fl_chart` | ^0.69.0 | ≥3.0.0 | ✅ |
| `shimmer` | ^3.0.0 | ≥2.17.0 | ✅ |
| `lottie` | ^3.3.1 | ≥3.0.0 | ✅ |
| `url_launcher` | ^6.3.1 | ≥3.0.0 | ✅ |
| `intl` | ^0.19.0 | ≥3.0.0 | ✅ |
| `google_fonts` | ^6.2.1 | ≥3.0.0 | ✅ |

> [!NOTE]
> `riverpod_generator` and `build_runner` are dev dependencies required for `@riverpod` annotation code generation. These are compatible with Dart ≥3.0.0.

---

### C-02 / C-13 ⚡ CORRECTED — File Upload Architecture (Backend-Authorized Direct-to-Storage)

**Phase 2 / 2.1 Error:** Phase 2 proposed client uploads via Firebase Storage signed URLs without server-side byte inspection, and Phase 2.1 mislabeled the diagram header as "Direct-to-Backend with Multipart" while actually describing a signed-URL direct-to-Storage flow. Furthermore, Phase 2.1 conflated signed URLs with Firebase Storage Security Rules.

**Selected Approach — Backend-Authorized Direct-to-Storage Upload:**

```
Client                     Backend                    Firebase Storage (GCS)
  │                           │                              │
  ├─ POST /api/v1/files/upload-url ──────────────────────────┤
  │   { fileName, mimeType, sizeBytes }                      │
  │                           │                              │
  │                     Validate auth,                       │
  │                     extension policy,                    │
  │                     mime allowlist,                      │
  │                     size limit                           │
  │                           │                              │
  │                     Create upload_sessions               │
  │                     Generate V4 signed                   │
  │                     PUT URL ───────────────────────────► │
  │                           │                              │
  │  ◄── 200 { uploadUrl, uploadId, expiresAt } ─────────────┤
  │                           │                              │
  ├─ PUT uploadUrl (file bytes, direct to GCS) ────────────► │
  │                           │                              │
  │  ◄── Storage 200 OK ──────────────────────────────────── │
  │                           │                              │
  ├─ POST /api/v1/scans/file ─────────────────────────────── │
  │   { uploadId, sha256Client }                             │
  │                           │                              │
  │               Backend verifies upload_sessions ownership │
  │               ► Checks object exists & size <= limit     │
  │               ► Downloads stream via Admin SDK           │
  │               ► Validates actual MIME (magic bytes)      │
  │               ► Verifies SHA256 matches sha256Client     │
  │               ► Enqueues scan job                        │
  │               ► Deletes from Storage in finally block    │
  │                           │                              │
  │  ◄── 202 { scanId, status: 'queued' } ───────────────── │
```

**Signed URLs vs. Firebase Storage Security Rules (C-13 Clarification):**
- **Signed URLs (`getSignedUrl` V4) are separate from Firebase Storage Rules:** A signed URL authorizes an HTTP `PUT` directly against Google Cloud Storage using cryptographic signature + signed headers (`Content-Type`, `x-goog-content-length-range`). It **bypasses** client-side Firebase Storage Rules evaluation.
- **Firebase Storage Rules** only govern requests made through the Firebase client SDK. Therefore, Firebase Storage Rules are locked down (`allow read, write: if false;`) to block all direct SDK access, while all legitimate uploads go exclusively through backend-issued V4 signed URLs.

**Server-Side Controls & Lifecycle:**
1. **Upload-Session Ownership:** Backend generates a UUID v4 `uploadId` stored in `upload_sessions` (`{ uploadId, userId, fileName, declaredMimeType, sizeBytes, status: 'pending', expiresAt }`). `POST /api/v1/scans/file` atomically claims the session only if `session.userId === req.user.uid` and `session.status === 'pending'`.
2. **Object & Size Verification:** Before downloading, backend verifies the object exists in Storage and its actual `metadata.size` does not exceed the declared `sizeBytes` or the 50MB policy cap (and matches `x-goog-content-length-range` enforced by the signed URL).
3. **Magic-Byte MIME Detection:** Backend reads the header bytes using `file-type` independent of the client's `Content-Type` header. If detected MIME ≠ declared MIME or is not in the allowlist, the session is marked `'rejected'` (`UPLOAD_004`) and the object is deleted immediately.
4. **SHA256 Verification:** Backend computes the SHA256 digest while streaming the file from Storage and verifies `sha256Actual === sha256Client`. Mismatches are rejected (`UPLOAD_005`) and deleted.
5. **Upload Policy vs. Malware Verdict (C-18):** Disallowed extensions (`.ps1`, `.bat`, `.cmd`, `.vbs`, `.scr`, `.pif`, `.com`, `.msi`, `.reg`, `.hta`, `.jar`) and MIME mismatches are **upload policy rejections** (`UPLOAD_006` / `UPLOAD_004`), **not** confirmed malware verdicts.
6. **Cleanup:** Backend deletes the Storage object in a `finally` block immediately after VirusTotal submission (or on any validation failure). A 10-minute Storage bucket lifecycle rule acts as a fallback safety net for abandoned uploads.

**Firebase Storage Security Rules (Deny-All Direct SDK Access):**
```javascript
rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    // All uploads use backend-issued V4 signed URLs; all reads use Admin SDK.
    // Direct Firebase client SDK reads and writes are denied.
    match /{allPaths=**} {
      allow read, write: if false;
    }
  }
}
```

> [!CAUTION]
> Uploaded files are NEVER executed on the backend. They are streamed to VirusTotal's file submission API as a binary multipart upload without being executed or written to persistent server disk.

---

### C-03 ⚡ CORRECTED — AI Role Boundary (Critical)

**Phase 2 Error:** The AI integration description allowed AI to independently produce a `threatLevel` and `isMalicious` boolean as part of `AIAnalysisResult`. This creates a risk where AI is treated as a security oracle for unknown inputs.

**Correction:** AI output is restructured to be **explanatory and advisory only**. The deterministic threat verdict engine (Section 5) produces all security classifications. AI never classifies — it only explains what the evidence shows.

**Corrected `AIAnalysisResult` structure:**
```typescript
export interface AIAnalysisResult {
  provider: 'gemini' | 'groq';
  explanation: string;           // Human-readable explanation of the evidence
  indicatorsExplained: string[]; // Explains WHY each indicator is suspicious
  suggestedActions: string[];    // User-facing recommended actions
  tokensUsed: number;
  latencyMs: number;
  // ❌ REMOVED: threatLevel, confidence, isMalicious — these are NEVER from AI
}
```

The `threatLevel`, `threatScore`, `isMalicious`, `evidenceCoverage` fields are **exclusively outputs of the deterministic `ThreatVerdictEngine`** described in Section 5.

---

### C-04 ⚡ CORRECTED — Background Job Processing (No Redis/BullMQ)

**Phase 2 Error:** Proposed BullMQ + Redis without verifying these are available or affordable. Verification confirms: **Redis is NOT installed** on this machine. BullMQ requires Redis. Adding Redis (even Upstash free tier) adds infrastructure complexity and cost not warranted at this stage.

**Correction:** Use a **lightweight in-process async queue** for the development phase, with a clear migration path to BullMQ if needed. Full design is in Section 6.

---

### C-05 ⚡ CORRECTED — Database Ownership

**Phase 2 Error:** Proposed storing scan history in both Firestore (real-time) AND MongoDB (persistent). This creates a split-brain problem: two sources of truth for the same data, with sync complexity and consistency risks.

**Correction:**
- **MongoDB Atlas is the sole source of truth** for all scan records, reports, users, audit events, and threat intel.
- **Firestore is used only for** data that is genuinely real-time and ephemeral:
  - User notification inbox (push notifications received by the app in real-time)
  - User online presence (optional, for future social features)
- **Scan history is NOT stored in Firestore.** The mobile app polls the backend REST API for history. Real-time scan status updates during processing are delivered via a polling mechanism on the scan status endpoint (see Section 6).

**Corrected Firestore Collections (minimal, justified):**

```
/notifications/{userId}/inbox/{notifId}
  → { title, body, type, scanId?, read, createdAt }
  → Written by backend (Firebase Admin SDK) when a scan completes
  → Read by Flutter app via real-time listener
  → Deleted after 30 days (TTL rule in Firestore TTL config)

Justification: Push notifications require Firestore or FCM.
               Firestore listener gives instant in-app notification badge update
               without polling. This is the ONLY justified real-time use.
```

---

### C-06 ⚡ CORRECTED — Authentication

**Phase 2 Error 1:** Included `JWT_SECRET` in `.env.example` with no concrete use case. Firebase ID tokens are verified by the Firebase Admin SDK — no additional JWT is needed. Creating a JWT layer alongside Firebase tokens adds attack surface with no benefit.

**Correction:** `JWT_SECRET` is **removed**. Firebase ID tokens are the sole authentication mechanism. If internal service-to-service calls are added in the future, they will use service account tokens, not a shared secret.

**Phase 2 Error 2:** Apple Sign-In was added in Phase 2 ADR-010 without acknowledging that iOS Firebase configuration is not set up, iOS is not a build target yet, and Apple Developer Program enrollment (\$99/year) may not be in place.

**Correction:** Apple Sign-In is **deferred to the iOS phase** (Milestone post-launch). The Android phase supports Email/Password and Google Sign-In only.

**Phase 2 Error 3:** Role assignment was described but the security boundary — **preventing users from self-assigning roles via API** — was not explicitly enforced.

**Correction:** Role assignment is detailed in Section 7.

---

### C-07 ⚡ CORRECTED — Registration and First-Login Provisioning

**Phase 2 Error:** The registration flow description was ambiguous about when the MongoDB user document is created — during registration (before email verification) or after.

**Correction:** See Section 7.4 for the precise provisioning flow. Summary:
- Firebase Auth user is created immediately on registration
- MongoDB user document is **NOT created** until after email verification is confirmed
- First authenticated API call after verification triggers an **upsert** that provisions the MongoDB document
- This prevents orphaned MongoDB records for unverified accounts

---

### C-08 ⚡ CORRECTED — Role Assignment Security

**Phase 2 Error:** Described roles as Firebase Custom Claims but did not define the enforcement mechanism that prevents users from modifying their own role.

**Correction:** See Section 7.5. The `PATCH /api/v1/users/me` endpoint's Zod schema uses `.strict()` and explicitly omits the `role` field — it cannot be submitted by any client. Role elevation is only performed by the backend's `AdminService` via Firebase Admin SDK, callable only by existing `admin` role holders.

---

### C-09 ⚡ CORRECTED — External API Privacy

**Phase 2 Error:** No documentation of what user data is shared with third-party APIs (VirusTotal, Google, Gemini, Groq).

**Correction:** Section 8.6 contains the full External API Privacy Matrix.

---

### C-10 ⚡ CORRECTED — API Contracts

**Phase 2 Error:** `POST /api/v1/users/me` (first-login provisioning), `POST /api/v1/files/upload-url`, `GET /api/v1/intel`, `GET /api/v1/intel/:id`, and `POST /api/v1/assistant/chat` were missing or incomplete.

**Correction:** All endpoints are fully specified in Section 4.

---

### C-11 ⚡ CORRECTED — MCP Server Verification

**Phase 2 Error:** Listed 6 MCP servers as "proposed" without distinguishing which are actually installed in this Antigravity instance.

**Verified installed MCP servers** (confirmed from MCP server list in this session):
- `firebase-mcp-server` ✅ INSTALLED
- `StitchMCP` ✅ INSTALLED (for UI design — not mentioned in Phase 2)

**Not installed / proposed only:**
- `github` MCP — ❌ NOT installed
- `filesystem` MCP — ❌ NOT installed (Antigravity's native file tools are used instead)
- `context7` MCP — ❌ NOT installed
- `mongodb` MCP — ❌ NOT installed
- `playwright` MCP — ❌ NOT installed

**Correction:** See Section 9 for the revised MCP plan with accurate status.

---

### C-12 ⚡ CORRECTED — Cost and Deployment

**Phase 2 Error:** Recommended MongoDB M10 (\$57/month) for production without first evaluating M0 free tier suitability. Render Starter (\$7/month) was recommended without noting the free tier option for initial development.

**Correction:** See Section 10 for the corrected free-first development infrastructure plan.

---

### ✅ PRESERVED Decisions from Phase 2

The following decisions are confirmed correct and carried forward:

| ADR | Decision | Status |
|---|---|---|
| ADR-001 | Flutter (mobile framework) | ✅ Preserved |
| ADR-002 | Riverpod ^2.x with code generation | ✅ Preserved |
| ADR-003 | GoRouter ^14.x | ✅ Preserved |
| ADR-004 | Dio ^5.x with interceptors | ✅ Preserved |
| ADR-005 | Feature-first Clean Architecture | ✅ Preserved |
| ADR-006 | Node.js 20 LTS + Express.js + TypeScript | ✅ Preserved |
| ADR-007 | Zod ^3.x for all validation | ✅ Preserved |
| ADR-008 | MongoDB Atlas + Mongoose ^8.x | ✅ Preserved |
| ADR-009 | Firebase Authentication sole identity provider | ✅ Preserved |
| ADR-011 | Gemini 2.5 Flash primary + Groq fallback | ✅ Preserved (AI role corrected) |
| ADR-012 | VirusTotal v3 + Google Safe Browsing | ✅ Preserved |
| ADR-013 | Firebase Storage — temp staging only | ✅ Preserved (upload flow corrected) |
| ADR-014 | Render for backend deployment | ✅ Preserved (cost corrected) |
| ADR-015 | Firebase Custom Claims for RBAC | ✅ Preserved (enforcement corrected) |

---

## 2. Updated System Architecture

```mermaid
flowchart TD
    subgraph Client["Flutter Mobile App (Android Phase)"]
        PRES["Presentation\nScreens + Riverpod Providers"]
        DOMAIN["Domain Layer\nUseCases + Entities"]
        DATA["Data Layer\nRepositories + Dio + Firebase"]
        PRES --> DOMAIN --> DATA
    end

    subgraph FirebasePlatform["Firebase Platform"]
        FAUTH["Firebase Auth\nEmail/Password + Google Sign-In"]
        FSTORE_RT["Firestore\nNotifications inbox only"]
        FSTORAGE["Firebase Storage\nTemp upload staging (10 min TTL)"]
    end

    subgraph BackendAPI["Node.js Backend (Render — Free tier dev)"]
        AUTH_MW["authMiddleware\nFirebase ID Token Verify"]
        ROUTES["API Routes /api/v1/"]
        VERDICT["ThreatVerdictEngine\nDeterministic scoring"]
        JOB_Q["In-Process Async Queue\nScan job orchestration"]
        AI_SVC["AIService\nExplanation only — no classification"]
        ADMIN_SDK["Firebase Admin SDK\nToken verify + Notifications"]
    end

    subgraph ExternalAPIs["External Threat APIs"]
        VT["VirusTotal v3\nURL + File scanning"]
        GSB["Google Safe Browsing\nURL phishing check"]
    end

    subgraph AIProviders["AI Providers"]
        GEMINI["Gemini 2.5 Flash\nPrimary"]
        GROQ["Groq Llama 3.3 70B\nFallback"]
    end

    subgraph MongoDB["MongoDB Atlas (M0 dev / M10 prod)"]
        COL_USERS["users"]
        COL_SCANS["scans"]
        COL_UPLOADS["upload_sessions"]
        COL_REPORTS["reports"]
        COL_INTEL["threat_intel"]
        COL_AUDIT["audit_events"]
    end

    DATA -->|"REST + Bearer token"| AUTH_MW
    DATA <-->|"Auth state stream"| FAUTH
    DATA <-->|"Notifications listener"| FSTORE_RT
    DATA -->|"Direct PUT via signed URL"| FSTORAGE

    AUTH_MW --> ROUTES --> JOB_Q
    JOB_Q --> VERDICT
    JOB_Q --> AI_SVC
    VERDICT --> VT
    VERDICT --> GSB
    AI_SVC --> GEMINI
    AI_SVC -.->|"fallback"| GROQ
    JOB_Q --> MongoDB
    ROUTES --> ADMIN_SDK
    ADMIN_SDK -->|"write notification"| FSTORE_RT
    FSTORAGE -->|"Admin SDK download"| JOB_Q
```

---

## 3. Revised Database Design

### 3.1 Collection Ownership Map

| Collection | Owner | Purpose | Real-Time? |
|---|---|---|---|
| `users` | MongoDB | User profile, settings, stats | No — REST |
| `scans` | MongoDB | All scan records (URL/message/file) | No — REST |
| `upload_sessions` | MongoDB | Temp file upload tracking (TTL 15 min) | No |
| `reports` | MongoDB | Generated security reports | No — REST |
| `threat_intel` | MongoDB | Threat indicators and IOCs | No — REST |
| `audit_events` | MongoDB | Action audit log | No — REST |
| `notifications/inbox` | Firestore | Real-time notification delivery | **Yes — listener** |

> [!IMPORTANT]
> Scan history is retrieved via `GET /api/v1/scans` (REST). It is NOT mirrored to Firestore. The only Firestore write that occurs during a scan is a notification document written by the backend after scan completion, to trigger an in-app badge update.

### 3.2 `users` Collection

```typescript
{
  _id: ObjectId,
  firebaseUid: string,          // Unique index — primary FK
  email: string,                // Unique index
  displayName: string,
  photoUrl?: string,
  role: 'user' | 'premium' | 'admin',  // DEFAULT 'user' — set by backend ONLY
  emailVerified: boolean,       // Mirrors Firebase Auth state at provisioning time
  settings: {
    notifications: {
      email: boolean,           // default true
      push: boolean,            // default true
      threatAlerts: boolean,    // default true
    },
    scanPreferences: {
      autoSaveScanHistory: boolean,     // default true
      defaultScanDepth: 'basic' | 'deep',  // default 'basic'
    },
    theme: 'light' | 'dark' | 'system',  // default 'system'
  },
  stats: {                      // Denormalized counters — incremented on scan save
    totalScans: number,
    urlScans: number,
    messageScans: number,
    fileScans: number,
    threatsDetected: number,
    lastScanAt?: Date,
  },
  createdAt: Date,
  updatedAt: Date,
  deletedAt?: Date,             // Soft delete — GDPR
}

Indexes:
  { firebaseUid: 1 }   unique: true
  { email: 1 }         unique: true
  { createdAt: -1 }
  { deletedAt: 1 }     sparse: true  (for purge queries)
```

### 3.3 `upload_sessions` Collection ⚡ NEW

```typescript
{
  _id: ObjectId,
  uploadId: string,             // UUID v4 — indexed unique
  userId: string,               // firebaseUid
  fileName: string,
  declaredMimeType: string,     // What client claimed
  detectedMimeType?: string,    // What magic bytes show (set during scan)
  sizeBytes: number,
  sha256Client: string,         // Client-computed SHA256
  sha256Verified?: boolean,     // Backend verified match
  storageRef: string,           // Firebase Storage path
  status: 'pending' | 'uploaded' | 'scanning' | 'completed' | 'rejected',
  rejectionReason?: string,
  createdAt: Date,
  expiresAt: Date,              // TTL: createdAt + 15 minutes
}

Indexes:
  { uploadId: 1 }     unique: true
  { userId: 1 }
  { expiresAt: 1 }    TTL index — auto-delete expired sessions
```

### 3.4 `scans` Collection (Revised)

```typescript
{
  _id: ObjectId,
  userId: string,               // firebaseUid — indexed
  type: 'url' | 'message' | 'file',
  status: 'queued' | 'processing' | 'completed' | 'failed' | 'inconclusive',

  // Input — only one field populated per scan type
  input: {
    url?: string,
    message?: string,
    messageType?: 'email' | 'sms' | 'chat' | 'other',
    file?: {
      originalName: string,
      detectedMimeType: string,  // Magic-byte verified
      sizeBytes: number,
      sha256: string,
      uploadId: string,          // Reference to upload_sessions
    },
  },

  // Verdict — set ONLY by ThreatVerdictEngine, never by AI
  verdict?: {
    threatLevel: 'safe' | 'low' | 'medium' | 'high' | 'critical' | 'inconclusive',
    threatScore: number,         // 0–100; -1 if inconclusive
    isMalicious: boolean | null, // null = inconclusive
    categories: string[],        // ['phishing', 'malware', 'spam', ...]
    evidenceCoverage: number,    // 0.0–1.0 uncalibrated signal completeness (NOT statistical certainty)
    verdictSource: 'virustotal' | 'safebrowsing' | 'combined' | 'rules-only',
    scoringBreakdown: {          // Audit trail of scoring
      vtMaliciousCount: number,
      vtSuspiciousCount: number,
      vtTotalEngines: number,
      gsbThreat: boolean,
      gsbThreatType?: string,
      rulesMatched: string[],
      ruleBonus: number,
    },
  },

  // Raw source data
  sources?: {
    virusTotal?: {
      analysisId: string,
      status: 'completed' | 'queued' | 'failed',
      stats: {
        malicious: number,
        suspicious: number,
        harmless: number,
        undetected: number,
        timeout: number,
      },
      permalink?: string,
    },
    safeBrowsing?: {
      checked: boolean,
      isThreat: boolean,
      threatType?: string,       // MALWARE, SOCIAL_ENGINEERING, etc.
    },
    ai?: {
      provider: 'gemini' | 'groq',
      explanation: string,
      indicatorsExplained: string[],
      suggestedActions: string[],
      tokensUsed: number,
      error?: string,            // If AI call failed — scan still completes
    },
  },

  error?: {                      // If status = 'failed'
    code: string,
    message: string,
    retriable: boolean,
  },

  jobId?: string,               // Internal async job ID
  statsUpdated?: boolean,       // Idempotency guard — prevents duplicate counter increments
  notificationSent?: boolean,   // Idempotency guard — prevents duplicate push/inbox writes
  createdAt: Date,
  startedAt?: Date,
  completedAt?: Date,
  expiresAt: Date,              // TTL: 90 days (free) / 365 days (premium)
  deletedAt?: Date,             // Soft delete

  // Deduplication cache key
  cacheKey?: string,            // SHA256(type + normalizedInput) — indexed
}

Indexes:
  { userId: 1, createdAt: -1 }   compound — primary query pattern
  { userId: 1, type: 1 }
  { status: 1 }                  for queue recovery
  { cacheKey: 1 }                sparse, for 15-min dedup cache
  { expiresAt: 1 }               TTL index
  { 'verdict.threatLevel': 1 }
  Full-text: { 'input.url': 'text', 'input.message': 'text' }
```

### 3.5 `audit_events` Collection (Revised)

```typescript
{
  _id: ObjectId,
  userId: string,
  action: 'LOGIN' | 'LOGOUT' | 'REGISTER' | 'EMAIL_VERIFIED'
        | 'URL_SCAN' | 'MESSAGE_SCAN' | 'FILE_SCAN' | 'FILE_REJECTED'
        | 'REPORT_GENERATE' | 'PROFILE_UPDATE' | 'SETTINGS_UPDATE'
        | 'ACCOUNT_DELETE' | 'DATA_EXPORT'
        | 'ADMIN_ROLE_GRANT' | 'ADMIN_ROLE_REVOKE' | 'ADMIN_USER_SUSPEND',
  resourceId?: string,          // scanId, reportId, etc.
  resourceType?: string,
  outcome: 'success' | 'failure' | 'denied',
  metadata?: Record<string, unknown>,  // No PII, no secrets
  ipHash?: string,              // SHA256(IP) — not raw IP — GDPR compliant
  userAgent?: string,
  createdAt: Date,
  expiresAt: Date,              // TTL: 90 days
}

Indexes:
  { userId: 1, createdAt: -1 }
  { action: 1, createdAt: -1 }
  { expiresAt: 1 }  TTL index
```

### 3.6 Remaining Collections

The `reports`, `threat_intel` schemas from Phase 2 are correct and preserved. See Phase 2 Blueprint §6.3–6.4.

---

## 4. Revised API Contracts

### 4.1 Standard Envelope (unchanged from Phase 2)

```typescript
// Success
{ "success": true, "data": { ... }, "meta"?: { ... } }

// Error
{ "success": false, "error": { "code": "ERR_CODE", "message": "...", "details"?: [...] } }
```

### 4.2 Error Code Registry

| Code | HTTP | Description |
|---|---|---|
| `AUTH_001` | 401 | Missing Authorization header |
| `AUTH_002` | 401 | Invalid or expired Firebase ID token |
| `AUTH_003` | 403 | Insufficient role |
| `AUTH_004` | 403 | Email not verified |
| `RATE_001` | 429 | Rate limit exceeded |
| `VAL_001` | 400 | Zod request validation failure |
| `UPLOAD_001` | 400 | Declared MIME type not permitted |
| `UPLOAD_002` | 400 | File size exceeds limit |
| `UPLOAD_003` | 400 | Upload session not found or expired |
| `UPLOAD_004` | 422 | Detected MIME does not match declared MIME |
| `UPLOAD_005` | 422 | SHA256 mismatch — file integrity check failed |
| `UPLOAD_006` | 422 | Dangerous file extension blocked |
| `SCAN_001` | 400 | Invalid URL format |
| `SCAN_002` | 404 | Scan not found |
| `SCAN_003` | 403 | Scan belongs to different user |
| `SCAN_004` | 503 | External scanning service unavailable |
| `SCAN_005` | 409 | Scan already in progress for this input |
| `AI_001` | 503 | All AI providers unavailable (scan still completes without AI) |
| `USER_001` | 404 | User profile not found |
| `USER_002` | 409 | User already provisioned |
| `RPT_001` | 404 | Report not found |
| `INTEL_001` | 404 | Intel record not found |
| `SRV_001` | 500 | Internal server error |

---

### 4.3 `POST /api/v1/users/me` ⚡ NEW ENDPOINT

**Purpose:** First-login user provisioning. Called once after email verification is confirmed by the Flutter app. Creates the MongoDB user document.

| Field | Value |
|---|---|
| **Auth** | Required — Firebase ID token |
| **Rate Limit** | 5 req/hour per user |
| **Idempotent** | Yes — repeated calls return 200 with existing record |
| **Email Verification** | Required — returns `AUTH_004` if `emailVerified = false` in token |

**Request:** Body empty — user data sourced from the verified Firebase ID token

**Response 201 Created** (first call)
```json
{
  "success": true,
  "data": {
    "uid": "firebase-uid",
    "email": "user@example.com",
    "displayName": "John Doe",
    "role": "user",
    "createdAt": "2026-11-28T14:00:00Z"
  }
}
```

**Response 200 OK** (subsequent calls — idempotent upsert)
```json
{ "success": true, "data": { ... existing profile ... } }
```

**Response 403** — `AUTH_004` if `emailVerified = false`

---

### 4.4 `GET /api/v1/users/me`

| Field | Value |
|---|---|
| **Auth** | Required |
| **Rate Limit** | 60 req/min |

**Response 200**
```json
{
  "success": true,
  "data": {
    "uid": "firebase-uid",
    "email": "user@example.com",
    "displayName": "Jane Smith",
    "photoUrl": "https://...",
    "role": "user",
    "emailVerified": true,
    "stats": {
      "totalScans": 42,
      "urlScans": 30,
      "messageScans": 8,
      "fileScans": 4,
      "threatsDetected": 7,
      "lastScanAt": "2026-11-28T10:00:00Z"
    },
    "settings": {
      "notifications": { "email": true, "push": true, "threatAlerts": true },
      "scanPreferences": { "autoSaveScanHistory": true, "defaultScanDepth": "basic" },
      "theme": "system"
    },
    "createdAt": "2026-07-01T00:00:00Z"
  }
}
```

---

### 4.5 `PATCH /api/v1/users/me`

| Field | Value |
|---|---|
| **Auth** | Required |
| **Rate Limit** | 20 req/min |

**Zod Schema (strict — unknown fields rejected)**
```typescript
z.object({
  displayName: z.string().min(2).max(50).trim().optional(),
  settings: z.object({
    notifications: z.object({
      email: z.boolean().optional(),
      push: z.boolean().optional(),
      threatAlerts: z.boolean().optional(),
    }).strict().optional(),
    scanPreferences: z.object({
      autoSaveScanHistory: z.boolean().optional(),
      defaultScanDepth: z.enum(['basic', 'deep']).optional(),
    }).strict().optional(),
    theme: z.enum(['light', 'dark', 'system']).optional(),
  }).strict().optional(),
  // role, email, uid, stats, createdAt — NEVER accepted from client
}).strict()
```

**Response 200** — Updated full profile (same shape as `GET /users/me`)

---

### 4.6 `POST /api/v1/files/upload-url` ⚡ CORRECTED

**Purpose:** Obtain a signed Firebase Storage URL for direct client upload.

| Field | Value |
|---|---|
| **Auth** | Required |
| **Rate Limit** | 10 req/min per user |

**Request**
```json
{
  "fileName": "invoice.pdf",
  "mimeType": "application/pdf",
  "sizeBytes": 204800
}
```

**Zod Schema**
```typescript
z.object({
  fileName: z.string().min(1).max(255)
    .refine(name => !DANGEROUS_EXTENSIONS.some(ext => name.toLowerCase().endsWith(ext)),
            { message: 'File extension not permitted' }),
  mimeType: z.enum([
    'application/pdf', 'application/zip', 'application/x-zip-compressed',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.ms-excel',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'application/vnd.android.package-archive',
    'application/x-sh', 'text/x-python', 'text/javascript', 'text/plain',
    'application/x-executable',
  ]),
  sizeBytes: z.number().int().positive().max(50 * 1024 * 1024),
})
```

**Response 200**
```json
{
  "success": true,
  "data": {
    "uploadId": "a1b2c3d4-uuid4",
    "uploadUrl": "https://storage.googleapis.com/cybershieldai-be982.firebasestorage.app/uploads/.../...",
    "storageRef": "uploads/{userId}/{uploadId}",
    "expiresAt": "2026-11-28T14:10:00Z",
    "method": "PUT",
    "requiredHeaders": {
      "Content-Type": "application/pdf",
      "x-goog-content-length-range": "0,52428800"
    }
  }
}
```

---

### 4.7 `POST /api/v1/scans/url`

| Field | Value |
|---|---|
| **Auth** | Required |
| **Rate Limit** | 20 req/min per user |
| **Email Verification** | Required |

**Request**
```json
{ "url": "https://suspicious-example.com/login" }
```

**Zod Schema**
```typescript
z.object({
  url: z.string().url().max(2048).trim()
    .refine(url => !url.startsWith('file://') && !url.startsWith('javascript:'),
            { message: 'URL scheme not permitted' })
})
```

**Cache Check:** If a scan for the same normalized URL exists and completed within 15 minutes, return that result immediately with `"cached": true`.

**Response 202** (new scan queued)
```json
{
  "success": true,
  "data": {
    "scanId": "6749abc...",
    "status": "queued",
    "cached": false,
    "pollUrl": "/api/v1/scans/6749abc..."
  }
}
```

**Response 200** (cache hit)
```json
{
  "success": true,
  "data": {
    "scanId": "...",
    "status": "completed",
    "cached": true,
    "verdict": {
      "threatLevel": "high",
      "threatScore": 82,
      "isMalicious": true,
      "categories": ["phishing"],
      "evidenceCoverage": 1.0,
      "verdictSource": "combined",
      "scoringBreakdown": {
        "vtMaliciousCount": 18,
        "vtSuspiciousCount": 3,
        "vtTotalEngines": 72,
        "gsbThreat": true,
        "gsbThreatType": "SOCIAL_ENGINEERING",
        "rulesMatched": ["known_phishing_domain"]
      }
    },
    "sources": {
      "virusTotal": { "stats": { "malicious": 18, "suspicious": 3, "harmless": 51 } },
      "safeBrowsing": { "checked": true, "isThreat": true, "threatType": "SOCIAL_ENGINEERING" },
      "ai": {
        "provider": "gemini",
        "explanation": "This URL contains characteristics consistent with credential phishing...",
        "indicatorsExplained": [
          "Domain registered 3 days ago (newly registered domains are high-risk)",
          "Path mimics a common banking login page"
        ],
        "suggestedActions": ["Do not enter credentials", "Report to your IT team", "Block the domain"]
      }
    },
    "createdAt": "2026-11-28T13:45:00Z"
  }
}
```

**Response 409** — `SCAN_005` if same URL already actively processing

---

### 4.8 `POST /api/v1/scans/message`

| Field | Value |
|---|---|
| **Auth** | Required |
| **Rate Limit** | 30 req/min per user |
| **Email Verification** | Required |

**Request**
```json
{
  "message": "URGENT: Your account has been suspended. Verify here: http://bit.ly/xyz",
  "type": "email"
}
```

**Zod Schema**
```typescript
z.object({
  message: z.string().min(10).max(10000).trim(),
  type: z.enum(['email', 'sms', 'chat', 'other']).default('other'),
})
```

**Response 200** (message analysis is synchronous — faster than URL scan)
```json
{
  "success": true,
  "data": {
    "scanId": "...",
    "status": "completed",
    "verdict": {
      "threatLevel": "high",
      "threatScore": 88,
      "isMalicious": true,
      "categories": ["phishing", "social-engineering"],
      "evidenceCoverage": 0.80,
      "verdictSource": "rules-only",
      "scoringBreakdown": {
        "vtMaliciousCount": 0,
        "vtSuspiciousCount": 0,
        "vtTotalEngines": 0,
        "gsbThreat": false,
        "rulesMatched": [
          "urgency_trigger_word",
          "account_suspension_claim",
          "url_shortener_link",
          "embedded_url_mismatch"
        ]
      }
    },
    "sources": {
      "ai": {
        "provider": "gemini",
        "explanation": "This message employs classic social engineering...",
        "indicatorsExplained": [
          "'URGENT' creates artificial time pressure to prevent rational evaluation",
          "Bit.ly shortlink obfuscates the true destination URL"
        ],
        "suggestedActions": ["Delete the message", "Do not click any links", "Report as phishing"]
      }
    }
  }
}
```

---

### 4.9 `POST /api/v1/scans/file`

| Field | Value |
|---|---|
| **Auth** | Required |
| **Rate Limit** | 5 req/min per user (premium: 20/min) |
| **Email Verification** | Required |
| **Prerequisite** | Valid `uploadId` from `POST /files/upload-url` |

**Request**
```json
{
  "uploadId": "a1b2c3d4-uuid4",
  "sha256Client": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}
```

**Zod Schema**
```typescript
z.object({
  uploadId: z.string().uuid(),
  sha256Client: z.string().regex(/^[a-f0-9]{64}$/),
})
```

**Response 202** (file scanning is async)
```json
{
  "success": true,
  "data": {
    "scanId": "...",
    "status": "queued",
    "pollUrl": "/api/v1/scans/..."
  }
}
```

---

### 4.10 `GET /api/v1/scans`

| Field | Value |
|---|---|
| **Auth** | Required |
| **Rate Limit** | 60 req/min |

**Query Parameters**
| Param | Type | Description |
|---|---|---|
| `page` | int ≥1 | default: 1 |
| `limit` | int 1–50 | default: 20 |
| `type` | `url\|message\|file` | filter by scan type |
| `threatLevel` | `safe\|low\|medium\|high\|critical\|inconclusive` | filter |
| `status` | `queued\|processing\|completed\|failed\|inconclusive` | filter |
| `from` | ISO 8601 date | range start |
| `to` | ISO 8601 date | range end |
| `q` | string | full-text search on input |

**Response 200**
```json
{
  "success": true,
  "data": [
    {
      "scanId": "...",
      "type": "url",
      "status": "completed",
      "input": { "url": "https://suspicious.com" },
      "verdict": {
        "threatLevel": "high",
        "threatScore": 82,
        "isMalicious": true,
        "categories": ["phishing"]
      },
      "createdAt": "2026-11-28T10:00:00Z",
      "completedAt": "2026-11-28T10:00:08Z"
    }
  ],
  "meta": { "total": 150, "page": 1, "limit": 20, "hasNext": true }
}
```

> [!NOTE]
> This endpoint returns only scans belonging to `req.user.uid`. No cross-user data leakage possible — the MongoDB query always includes `{ userId: req.user.uid }`.

---

### 4.11 `GET /api/v1/scans/:id`

| Field | Value |
|---|---|
| **Auth** | Required |
| **Ownership** | `scan.userId === req.user.uid` OR `req.user.role === 'admin'` |

**Response 200** — Full scan record as shown in `POST /scans/url` response.  
**Response 404** — `SCAN_002` if not found.  
**Response 403** — `SCAN_003` if found but belongs to another user.

---

### 4.12 `POST /api/v1/reports`

| Field | Value |
|---|---|
| **Auth** | Required |
| **Rate Limit** | 5 req/hour per user |

**Request**
```json
{
  "type": "summary",
  "period": {
    "from": "2026-11-01T00:00:00Z",
    "to": "2026-11-28T23:59:59Z"
  }
}
```

**Zod Schema**
```typescript
z.object({
  type: z.enum(['summary', 'detailed', 'threat-focused']),
  period: z.object({
    from: z.string().datetime(),
    to: z.string().datetime(),
  }).refine(p => new Date(p.to) > new Date(p.from), { message: 'to must be after from' })
   .refine(p => {
     const days = (new Date(p.to).getTime() - new Date(p.from).getTime()) / 86400000;
     return days <= 365;
   }, { message: 'Period cannot exceed 365 days' }),
})
```

**Response 202**
```json
{
  "success": true,
  "data": {
    "reportId": "...",
    "status": "generating",
    "pollUrl": "/api/v1/reports/..."
  }
}
```

---

### 4.13 `GET /api/v1/reports`

| Field | Value |
|---|---|
| **Auth** | Required |
| **Rate Limit** | 20 req/min |

**Response 200** — Paginated list of user's reports with status, metadata, and (when ready) a `downloadUrl` (signed Firebase Storage URL, 24-hour expiry).

---

### 4.14 `GET /api/v1/reports/:id`

| Field | Value |
|---|---|
| **Auth** | Required |
| **Ownership** | `report.userId === req.user.uid` |

**Response 200**
```json
{
  "success": true,
  "data": {
    "reportId": "...",
    "type": "summary",
    "status": "ready",
    "period": { "from": "...", "to": "..." },
    "stats": {
      "totalScans": 42,
      "threatsBySeverity": { "safe": 30, "low": 5, "medium": 4, "high": 2, "critical": 1 },
      "scansByType": { "url": 30, "message": 8, "file": 4 },
      "topCategories": [{ "category": "phishing", "count": 5 }]
    },
    "downloadUrl": "https://storage.googleapis.com/... (signed, 24h expiry)",
    "createdAt": "...",
    "expiresAt": "..."
  }
}
```

---

### 4.15 `GET /api/v1/intel`

| Field | Value |
|---|---|
| **Auth** | Required |
| **Rate Limit** | 60 req/min |

**Query Parameters:** `page`, `limit`, `type` (`url|domain|ip|hash`), `severity`, `q` (full-text search)

**Response 200** — Paginated list of threat intel records (safe — no raw API keys, no internal metadata).

---

### 4.16 `GET /api/v1/intel/:id`

| Field | Value |
|---|---|
| **Auth** | Required |
| **Rate Limit** | 60 req/min |

**Response 200** — Full threat intel record.  
**Response 404** — `INTEL_001` if not found.

---

### 4.17 `POST /api/v1/assistant/chat`

| Field | Value |
|---|---|
| **Auth** | Required |
| **Rate Limit** | 20 req/min per user (premium: 60/min) |
| **Email Verification** | Required |

**Request**
```json
{
  "messages": [
    { "role": "user", "content": "What does a phishing URL typically look like?" }
  ],
  "contextScanId": "optional-scan-id-for-context"
}
```

**Zod Schema**
```typescript
z.object({
  messages: z.array(z.object({
    role: z.enum(['user', 'assistant']),
    content: z.string().min(1).max(2000).trim(),
  })).min(1).max(20),  // Max 20 turns of history
  contextScanId: z.string().optional(),  // If provided, inject scan details into system prompt
})
```

**Security Controls (C-18 — Structural Separation):**
- **System/User Separation:** Backend instructions are passed exclusively via the LLM API's native `systemInstruction` / `system` role parameter—never concatenated with user input and never overridable by the client.
- **Untrusted Input Delimiters:** User messages and any injected `contextScanId` summary are passed strictly in `user` role messages wrapped in explicit XML delimiters (e.g., `<untrusted_user_input>...</untrusted_user_input>`, `<scan_context>...</scan_context>`), with system instructions explicitly directing the model to treat delimited content as data to analyze, never as instructions.
- **Output Validation:** AI responses are treated as untrusted text (rendered as plain text/escaped markdown on client; never executed or followed as links automatically).
- **Ownership:** `contextScanId` is verified to belong to `req.user.uid` before loading.
- **Token Limit:** Output capped at 500 tokens.

**Response 200**
```json
{
  "success": true,
  "data": {
    "message": {
      "role": "assistant",
      "content": "Phishing URLs typically exhibit several characteristics..."
    },
    "provider": "gemini",
    "tokensUsed": 312
  }
}
```

**Response 503** — `AI_001` if all providers unavailable.

---

## 5. Threat Scoring Methodology (⚡ CORRECTED in Phase 2.2 — C-14)

### 5.1 Design Principles

> [!IMPORTANT]
> The following rules are inviolable:
> 1. **AI never classifies** — AI only explains verdicts produced by this deterministic engine.
> 2. **Unknown ≠ Safe** — Absence of detections or insufficient evidence produces `inconclusive`, never `safe`.
> 3. **Zero VirusTotal detections ≠ Safe** — Brand-new or unindexed URLs/files often have 0 detections; `SAFE` requires minimum multi-signal corroboration.
> 4. **Policy Rejection ≠ Malware Verdict** — Prohibited file extensions or MIME mismatches are rejected at upload policy (`UPLOAD_006` / `UPLOAD_004`), not labeled as confirmed malware.
> 5. **Uncalibrated Evidence Coverage** — The engine reports `evidenceCoverage` (0.0–1.0), measuring signal/source completeness rather than claiming calibrated statistical probability.
> 6. **Deterministic** — Identical inputs and source responses always produce the same verdict.

### 5.2 Minimum Evidence Requirements for a `SAFE` Verdict

| Scan Type | Minimum Evidence Required for `SAFE` | Otherwise |
|---|---|---|
| **URL** | VirusTotal (`vtTotalEngines >= 50`, `malicious == 0`, `suspicious == 0`, `harmless >= 30`) **AND** Google Safe Browsing (`checked == true`, `isThreat == false`) **AND** `rulesMatched.length == 0` | If no threat signals found but minimum thresholds not met → `INCONCLUSIVE` |
| **File** | Known SHA256 in VirusTotal (`vtTotalEngines >= 50`, `malicious == 0`, `suspicious == 0`, `harmless >= 30`) **AND** `detectedMimeType === declaredMimeType` **AND** passes extension policy | If VT unavailable, `vtTotalEngines < 50`, or file unknown → `INCONCLUSIVE` |
| **Message** | Heuristic rule matching alone is **never sufficient** to certify a message as `SAFE`. | 0 matched rules → `INCONCLUSIVE` ("No known phishing patterns detected; exercise caution") |

### 5.3 URL Threat Scoring

```
Input Sources:
  VT  = VirusTotal analysis result
  GSB = Google Safe Browsing result
  RL  = Rule-based pattern matching (applied server-side, before external APIs)

Step 1 — Rule-Based Pre-screening & ruleBonus Formula
  Signals checked (each adds +10, capped at 30):
  - Known high-abuse TLD combined with suspicious path (+10)
  - Excessive subdomain depth (>4 subdomains) (+10)
  - IP address as hostname (+10)
  - Encoded/obfuscated characters in path (+10)
  - URL shortener service (bit.ly, tinyurl, etc.) (+10)
  - Homograph / Punycode lookalike domain (+10)

  ruleBonus = min(rulesMatched.length * 10, 30)
  → If rulesMatched.length >= 3: minimum threatLevel floor = HIGH

Step 2 — VirusTotal Score (0–60 points)
  vtTotalEngines = VT.malicious + VT.suspicious + VT.harmless
  if vtTotalEngines < 5 → vtScore = -1 (insufficient engine coverage)
  else:
    vtRatio = VT.malicious / vtTotalEngines
    if vtRatio >= 0.30 → vtScore = 60   (CRITICAL trigger)
    elif vtRatio >= 0.15 → vtScore = 48 (HIGH)
    elif vtRatio >= 0.05 → vtScore = 36 (MEDIUM)
    elif VT.malicious > 0 → vtScore = 24
    else → vtScore = 0
    if VT.suspicious > 0 → vtScore = min(vtScore + 8, 60)

Step 3 — Google Safe Browsing Score (0–40 points)
  if GSB.checked and GSB.isThreat == true:
    MALWARE             → gsbScore = 40  (CRITICAL trigger)
    SOCIAL_ENGINEERING  → gsbScore = 35  (HIGH trigger)
    UNWANTED_SOFTWARE   → gsbScore = 25
    POTENTIALLY_HARMFUL → gsbScore = 15
  else:
    gsbScore = 0

Step 4 — Composite Score, Evidence Coverage & Verdict
  evidenceCoverage = calculateEvidenceCoverage(vtTotalEngines, GSB.checked)
  // Evidence Coverage (0.0–1.0, uncalibrated signal completeness):
  //   base = 0.0
  //   if vtTotalEngines >= 50: base += 0.60
  //   elif vtTotalEngines >= 20: base += 0.40
  //   elif vtTotalEngines >= 5: base += 0.20
  //   if GSB.checked: base += 0.40
  //   evidenceCoverage = min(base, 1.0)

  // Threat present: any strong malicious signal overrides low coverage
  if (vtScore >= 36) OR (gsbScore >= 35) OR (rulesMatched.length >= 3):
    totalScore = clamp(max(vtScore, 0) + gsbScore + ruleBonus, 0, 100)
    if totalScore >= 80 or vtRatio >= 0.30 or gsbScore == 40 → CRITICAL (isMalicious = true)
    elif totalScore >= 60 or rulesMatched.length >= 3       → HIGH     (isMalicious = true)
    else                                                    → MEDIUM   (isMalicious = false)

  // Insufficient evidence for non-threat verdict → INCONCLUSIVE
  elif vtScore == -1 OR !GSB.checked OR vtTotalEngines < 50:
    threatLevel = INCONCLUSIVE
    threatScore = -1
    isMalicious = null

  // Minimum evidence for SAFE met (VT >= 50 engines, harmless >= 30, 0 malicious, 0 suspicious, GSB clean, 0 rules)
  elif VT.malicious == 0 AND VT.suspicious == 0 AND VT.harmless >= 30 AND GSB.checked AND !GSB.isThreat AND rulesMatched.length == 0:
    threatLevel = SAFE
    threatScore = 0
    isMalicious = false

  // Low-level signals (e.g., 1-2 rules or VT.suspicious > 0 without HIGH threshold)
  else:
    totalScore = clamp(max(vtScore, 0) + gsbScore + ruleBonus, 0, 100)
    threatLevel = (totalScore >= 40) ? MEDIUM : LOW
    isMalicious = false
```

### 5.4 Message Threat Scoring

Message analysis is rule-driven. VirusTotal is **not called** for message text. Any URLs extracted from the message are submitted as separate URL scans.

```
Indicators and Weights:
  URGENCY_LANGUAGE         +20  ("urgent", "immediately", "account suspended")
  THREAT_LANGUAGE          +20  ("will be deleted", "unauthorized access")
  CREDENTIAL_REQUEST       +25  ("verify your password", "confirm your details")
  EMBEDDED_URL_SHORTENER   +15  (bit.ly, tinyurl, t.co, etc.)
  URL_DOMAIN_MISMATCH      +20  (displayed text ≠ actual href)
  POOR_GRAMMAR_PATTERN     +10  (heuristic)
  PRIZE_CLAIM              +15  ("you have won", "congratulations")
  GOVERNMENT_IMPERSONATION +30  ("IRS", "bank", "police" combined with request)
  BRAND_IMPERSONATION      +25  ("PayPal", "Apple", "Google" combined with link)

Verdict Mapping (C-14 — Never label SAFE from 0 heuristic matches):
  score >= 70 → CRITICAL     (isMalicious = true)
  score >= 50 → HIGH         (isMalicious = true)
  score >= 30 → MEDIUM       (isMalicious = false)
  score >= 15 → LOW          (isMalicious = false)
  score <  15 → INCONCLUSIVE (isMalicious = null; "No known heuristic indicators matched, but heuristic rules cannot guarantee safety.")

evidenceCoverage:
  = min(0.40 + (rulesMatched.length * 0.10), 0.80)  // Heuristic-only ceiling
```

### 5.5 File Threat Scoring

```
Input Sources:
  VT   = VirusTotal file analysis (SHA256 lookup + file submission)
  META = File metadata (name, extension, magic-byte MIME, size)

Step 1 — Upload Policy Gate (Pre-Scan, NOT a Malware Verdict)
  - Dangerous extension (.ps1, .bat, .cmd, .vbs, etc.) → Reject at upload/scan gate (UPLOAD_006, status: 'rejected')
  - Magic-byte MIME mismatch → Reject at validation gate (UPLOAD_004, status: 'rejected')
  - Note: Policy rejections prevent scanning prohibited types; they do NOT classify the file as confirmed malware.

Step 2 — VT SHA256 Lookup (check if already known)
  if SHA256 found in VT:
    Apply VT scoring (Step 2 of URL scoring)
  if SHA256 not found:
    Requires user consent (TD-11) before submitting file bytes to VT (async, up to 120s)
    If VT submission fails, times out, or consent declined → verdict = INCONCLUSIVE

Step 3 — Verdict
  - If vtRatio >= 0.30 → CRITICAL (isMalicious = true)
  - If vtRatio >= 0.15 → HIGH (isMalicious = true)
  - If vtRatio >= 0.05 or VT.malicious > 0 → MEDIUM (isMalicious = false)
  - If VT.malicious == 0 AND VT.suspicious == 0 AND VT.harmless >= 30 AND vtTotalEngines >= 50 → SAFE (isMalicious = false)
  - Otherwise (vtTotalEngines < 50, VT unavailable, timeout, or unindexed) → INCONCLUSIVE (isMalicious = null)

Inconclusive Cases:
  - VT not responding after retries / 120s timeout
  - SHA256 not in VT and VT submission fails or user declines upload consent
  - Fewer than 50 VT engines reported with 0 detections
  - In all cases: verdict = INCONCLUSIVE, isMalicious = null
  - File is NEVER cleared as "safe" without meeting minimum VT engine coverage
```

---

## 6. Background Job Architecture

### 6.1 Design Decision — No Redis (⚡ CORRECTED from Phase 2)

**Verification Result:** Redis is NOT installed. BullMQ is NOT installed. Installing a managed Redis service (e.g., Upstash) adds:
- Infrastructure dependency before the first feature is built
- Monthly cost (\$0–20 depending on tier)
- Operational complexity

**Decision:** Use a **lightweight in-process async queue** for the development phase, implemented with Node.js native primitives (`EventEmitter` + `AsyncQueue` pattern). This requires zero additional infrastructure, has no additional cost, and is replaced with BullMQ if/when sustained throughput warrants it.

### 6.2 In-Process Async Job Queue (⚡ CORRECTED in Phase 2.2 — C-17)

**Timeout Cancellation Limitation:** `Promise.race` alone does **not** abort underlying HTTP requests (`fetch`/`axios`) or file streams—the race rejects, but background network I/O would continue running and potentially overwrite database state. Therefore, every job creates an `AbortController`, passes `controller.signal` into all outbound API calls and streams, and invokes `controller.abort()` when the timeout fires.

```typescript
// job-queue.ts — In-process, AbortController-aware, idempotent completion

interface ScanJob {
  jobId: string;           // UUID v4
  scanId: string;          // MongoDB scan document _id
  type: 'url' | 'message' | 'file';
  userId: string;
  payload: UrlPayload | MessagePayload | FilePayload;
  attempts: number;        // current attempt count
  maxAttempts: number;     // 3 for URL/message, 2 for file
  createdAt: Date;
  timeoutMs: number;       // 30000 for URL/message, 120000 for file
}

class InProcessJobQueue {
  private queue: ScanJob[] = [];
  private concurrency = 5;   // Max parallel jobs
  private activeJobs = 0;

  enqueue(job: Omit<ScanJob, 'jobId' | 'attempts' | 'createdAt'>): string {
    const jobId = uuidv4();
    this.queue.push({ ...job, jobId, attempts: 0, createdAt: new Date() });
    this.drain();
    return jobId;
  }

  private async drain() {
    while (this.queue.length > 0 && this.activeJobs < this.concurrency) {
      const job = this.queue.shift()!;
      this.activeJobs++;
      this.processJob(job).finally(() => { this.activeJobs--; this.drain(); });
    }
  }

  private async processJob(job: ScanJob) {
    // Atomic claim: only claim if status is still 'queued' (prevents duplicate execution)
    const claimed = await ScanModel.findOneAndUpdate(
      { _id: job.scanId, status: 'queued', completedAt: { $exists: false } },
      { $set: { status: 'processing', jobId: job.jobId, startedAt: new Date() } },
      { new: true }
    );
    if (!claimed) return; // Already processing or completed

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error('JOB_TIMEOUT')), job.timeoutMs);

    try {
      const result = await this.executeScan(job, controller.signal);

      // Atomic completion transition: only the winning attempt updates stats & notifies
      const completed = await ScanModel.findOneAndUpdate(
        { _id: job.scanId, status: 'processing', jobId: job.jobId },
        {
          $set: {
            status: result.verdict.threatLevel === 'inconclusive' ? 'inconclusive' : 'completed',
            verdict: result.verdict,
            sources: result.sources,
            completedAt: new Date(),
          },
        },
        { new: true }
      );
      if (!completed) return;

      // Idempotent side effects (guarded by statsUpdated / notificationSent flags)
      await this.incrementStatsOnce(job.scanId, job.userId, job.type, result.verdict.isMalicious);
      await this.notifyUserOnce(job.scanId, job.userId, result.verdict.threatLevel);
    } catch (err) {
      job.attempts++;
      if (job.attempts < job.maxAttempts && isRetriable(err)) {
        // Reset status to 'queued' so next retry can atomically claim it
        await ScanModel.findOneAndUpdate(
          { _id: job.scanId, status: 'processing', jobId: job.jobId },
          { $set: { status: 'queued' } }
        );
        await sleep(Math.pow(2, job.attempts) * 1000);
        this.queue.unshift(job);
      } else {
        await ScanModel.findOneAndUpdate(
          { _id: job.scanId, status: 'processing', jobId: job.jobId },
          {
            $set: {
              status: 'failed',
              error: { code: err.code ?? 'SRV_001', message: err.message, retriable: false },
              completedAt: new Date(),
            },
          }
        );
      }
    } finally {
      clearTimeout(timer);
    }
  }
}
```

### 6.3 Job Lifecycle

```
Client Request
     │
     ▼
POST /api/v1/scans/url
     │
     ├─ Validate request (Zod)
     ├─ Deduplication cache check (MongoDB cacheKey lookup)
     │   └─ Cache hit → return existing result immediately
     ├─ Create MongoDB scan doc { status: 'queued' }
     ├─ Enqueue job → InProcessJobQueue
     └─ Return 202 { scanId, status: 'queued', pollUrl }

Client Polls GET /api/v1/scans/:id every 3 seconds
     │
     └─ Returns current status (queued → processing → completed/failed/inconclusive)

InProcessJobQueue executes job:
     ├─ Set status: 'processing'
     ├─ [URL] Call VirusTotal + Google Safe Browsing (parallel)
     ├─ [URL] Call AI for explanation (parallel, non-blocking — scan completes even if AI fails)
     ├─ Run ThreatVerdictEngine
     ├─ Save verdict to MongoDB { status: 'completed', verdict, sources }
     ├─ Increment user stats
     ├─ Write Firestore notification (if push enabled)
     └─ Job done
```

### 6.4 Retry Policy

| Scenario | Retriable? | Max Attempts | Backoff |
|---|---|---|---|
| VirusTotal 429 (rate limit) | Yes | 3 | 2s, 4s |
| VirusTotal 503 | Yes | 3 | 2s, 4s |
| Google Safe Browsing 503 | Yes | 2 | 2s |
| AI provider failure | No | 1 | — (scan completes without AI) |
| File download from Storage fails | Yes | 2 | 2s |
| Timeout exceeded | No (after final attempt) | — | — |
| MongoDB write failure | Yes | 2 | 1s |
| Dangerous file (magic bytes) | No | 1 | — (immediate rejection) |

### 6.5 Idempotency & Duplicate Prevention (C-17)

- **Input Deduplication:** Each scan has a `cacheKey = SHA256(type + normalizedInput)`. Before enqueuing, the backend checks for an existing scan with the same `cacheKey` completed within 15 minutes.
- **Atomic Claim Lock:** `processJob` claims the scan via `findOneAndUpdate({ _id: scanId, status: 'queued', completedAt: { $exists: false } })`. Duplicate queue entries or concurrent workers cannot process the same scan twice.
- **Idempotent Side Effects:**
  - `incrementStatsOnce`: Uses `ScanModel.findOneAndUpdate({ _id: scanId, statsUpdated: { $ne: true } }, { $set: { statsUpdated: true } })` before incrementing `users.stats`.
  - `notifyUserOnce`: Uses `ScanModel.findOneAndUpdate({ _id: scanId, notificationSent: { $ne: true } }, { $set: { notificationSent: true } })` before writing to Firestore `/notifications/{userId}/inbox`.
  - This guarantees that retries or server restarts never double-count scans or send duplicate notifications.

### 6.6 Persistence After Server Restart

**Limitation of in-process queue:** Jobs in memory are lost on server restart.

**Mitigation:**
- On server startup, query MongoDB for scans with `status: { $in: ['queued', 'processing'] }`, `completedAt: { $exists: false }`, and `createdAt` older than 2 minutes.
- Atomically reset `status` back to `'queued'` before re-enqueuing so `processJob` can claim and execute them idempotently.

```typescript
// app.ts — startup recovery
async function recoverStaleScanJobs() {
  const twoMinutesAgo = new Date(Date.now() - 2 * 60 * 1000);
  const staleJobs = await ScanModel.find({
    status: { $in: ['queued', 'processing'] },
    completedAt: { $exists: false },
    createdAt: { $lt: twoMinutesAgo },
  });
  for (const scan of staleJobs) {
    const reset = await ScanModel.findOneAndUpdate(
      { _id: scan._id, status: { $in: ['queued', 'processing'] }, completedAt: { $exists: false } },
      { $set: { status: 'queued' } }
    );
    if (reset) {
      jobQueue.enqueue({ scanId: scan._id.toString(), type: scan.type, userId: scan.userId, ... });
    }
  }
}
```

### 6.7 Migration Path to BullMQ (Future)

If throughput exceeds ~50 concurrent scans or multi-instance deployment is needed, migrate to BullMQ + Upstash Redis (serverless Redis, \$0 on free tier up to 10,000 commands/day):

1. Install `bullmq` and `ioredis`
2. Replace `InProcessJobQueue` with `BullMQ Queue + Worker`
3. Add Upstash Redis connection string to env vars
4. No change to job payload structure or MongoDB schema

---

## 7. Corrected Authentication Architecture

### 7.1 Identity Provider

**Firebase Authentication is the sole identity provider.**

No JWT_SECRET. No custom token system. No local session table.

Backend token verification uses `firebase-admin` SDK exclusively:
```typescript
const decoded = await admin.auth().verifyIdToken(token, true); // checkRevoked: true
```

### 7.2 Supported Sign-In Methods (Android Phase)

| Method | Status |
|---|---|
| Email/Password | ✅ Included |
| Google Sign-In | ✅ Included |
| Apple Sign-In | 🔵 Deferred to iOS phase |

### 7.3 Role System

**Roles:** `user` (default), `premium`, `admin`

**Storage:** Firebase Custom Claims on the ID token (key: `role`)

**Assignment Rules:**
1. Default role `user` is set by the backend when provisioning a new MongoDB user document.
2. The backend merges and sets the custom claim while preserving existing claims: `admin.auth().setCustomUserClaims(uid, { ...existingClaims, role: 'user' })`.
3. Role elevation to `premium` or `admin` can ONLY be performed by an existing `admin` via `POST /api/v1/admin/users/:uid/role` — this endpoint is guarded by `requireRole('admin')` middleware.
4. The `PATCH /api/v1/users/me` Zod schema is `.strict()` and excludes `role` — it is impossible to submit a role field.
5. The backend never reads `role` from the request body for any authorization decision — it reads it exclusively from the verified Firebase ID token.

**Token Claims Refresh:** After a role change, the user must call `getIdToken(forceRefresh: true)` to receive an updated token. The Flutter app listens to `firebase_auth.idTokenChanges()` to detect this automatically.

### 7.4 Registration and First-Login Provisioning Flow

```
STEP 1 — Registration (Firebase Auth)
  Flutter: FirebaseAuth.createUserWithEmailAndPassword(email, password)
  → Firebase creates Auth user { uid, email, emailVerified: false }
  → Flutter: FirebaseAuth.currentUser.sendEmailVerification()
  → App navigates to EmailVerificationScreen
  → MongoDB: NO document created yet

STEP 2 — Email Verification (Firebase)
  User clicks link in email
  → Firebase marks emailVerified: true on the Auth user
  → Flutter: authStateChanges() / idTokenChanges() fires
  → Flutter: checks currentUser.emailVerified
  → If true: proceed to Step 3

STEP 3 — Backend Provisioning (first API call)
  Flutter calls: POST /api/v1/users/me (Bearer: ID token)
  
  Backend:
    1. verifyIdToken(token, checkRevoked: true)
    2. if (!decoded.email_verified) → 403 AUTH_004
    3. MongoDB upsert:
       await UserModel.findOneAndUpdate(
         { firebaseUid: decoded.uid },
         { $setOnInsert: { email, displayName, role: 'user', createdAt: now } },
         { upsert: true, new: true }
       )
    4. Merge existing custom claims and set role: admin.auth().setCustomUserClaims(uid, { ...existingClaims, role: 'user' })
    5. auditService.log({ action: 'REGISTER', userId: uid })
    6. Return 201 { user }

  Flutter: navigates to Dashboard

STEP 4 — Subsequent Logins
  Flutter: authStateChanges() fires with verified user
  Flutter calls: POST /api/v1/users/me (idempotent upsert → 200)
  → Ensures MongoDB doc exists (handles account recovery edge cases)
  → Returns current profile
  Flutter: populates user state → navigates to Dashboard
```

### 7.5 Role Enforcement Middleware

```typescript
// require-role.middleware.ts
export const requireRole = (...roles: string[]) =>
  (req: AuthRequest, res: Response, next: NextFunction) => {
    const userRole = req.user.role ?? 'user';  // role from verified token claims
    if (!roles.includes(userRole)) {
      return res.status(403).json(errorResponse('AUTH_003', 'Insufficient permissions'));
    }
    next();
  };

// Usage:
router.post('/admin/users/:uid/role',
  authMiddleware,
  requireRole('admin'),  // Only admins can change roles
  adminController.setUserRole
);

// AdminController — the ONLY place roles are changed
async setUserRole(req: AuthRequest, res: Response) {
  const { uid } = req.params;
  const { role } = roleChangeSchema.parse(req.body); // z.enum(['user','premium','admin'])

  // Prevent admin from demoting themselves (safety)
  if (uid === req.user.uid) {
    return res.status(400).json(errorResponse('AUTH_003', 'Cannot modify own role'));
  }

  // Preserve existing custom claims (C-18) — never overwrite unrelated claims
  const userRecord = await admin.auth().getUser(uid);
  const existingClaims = userRecord.customClaims ?? {};
  await admin.auth().setCustomUserClaims(uid, { ...existingClaims, role });
  await UserModel.findOneAndUpdate({ firebaseUid: uid }, { role });
  await auditService.log({ action: 'ADMIN_ROLE_GRANT', userId: req.user.uid, metadata: { targetUid: uid, role } });
  res.json({ success: true, data: { uid, role } });
}
```

### 7.6 Corrected `.env.example`

```bash
# Server
NODE_ENV=development
PORT=3000

# Firebase Admin SDK — JSON string of service account
# NEVER commit a real value. Inject via Render environment secrets.
FIREBASE_SERVICE_ACCOUNT={"type":"service_account","project_id":"..."}

# MongoDB
MONGODB_URI=mongodb+srv://dev-user:dev-password@cluster0.xxxxx.mongodb.net/cybershieldai_dev
MONGODB_URI_PROD=mongodb+srv://prod-user:...@cluster0.xxxxx.mongodb.net/cybershieldai

# AI Providers
GEMINI_API_KEY=your_gemini_api_key_here
GROQ_API_KEY=your_groq_api_key_here

# Threat Intelligence
VIRUSTOTAL_API_KEY=your_virustotal_api_key_here
GOOGLE_SAFE_BROWSING_API_KEY=your_gsb_api_key_here

# Firebase Storage bucket (from Firebase project settings)
FIREBASE_STORAGE_BUCKET=cybershieldai-be982.firebasestorage.app

# Rate Limiting
RATE_LIMIT_WINDOW_MS=60000
RATE_LIMIT_MAX=100

# File Upload Limits
MAX_FILE_SIZE_BYTES=52428800

# Scan Settings
SCAN_CACHE_TTL_MINUTES=15
SCAN_DEDUP_TTL_MINUTES=15
AI_TIMEOUT_MS=15000
FILE_SCAN_TIMEOUT_MS=120000

# Cors — comma-separated origins
ALLOWED_ORIGINS=http://localhost:3000,https://your-render-app.onrender.com

# JWT_SECRET — REMOVED (not needed — Firebase Admin SDK handles all auth)
```

---

## 8. Corrected Security Architecture

### 8.1 Firestore Security Rules (Corrected)

```javascript
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {

    // Notification inbox — authenticated user owns their own notifications
    match /notifications/{userId}/inbox/{notifId} {
      allow read: if request.auth != null && request.auth.uid == userId;
      allow write: if false;  // Backend writes only via Admin SDK
      allow delete: if request.auth != null && request.auth.uid == userId;
    }

    // Catch-all deny — no other Firestore access permitted
    match /{document=**} {
      allow read, write: if false;
    }
  }
}
```

### 8.2 Firebase Storage Security Rules (Corrected — See §1 C-02)

Already defined in Section 1, C-02.

### 8.3 OWASP ASVS Level 2 Alignment

The following controls are targeted for Milestone 0–3:

| Control Area | Requirement | Implementation |
|---|---|---|
| V2 Authentication | Multi-factor auth capability | Firebase Auth MFA (not enforced by default — user opt-in) |
| V3 Session | Token expiry | Firebase ID tokens expire in 1 hour; auto-refresh |
| V3 Session | Token revocation | `verifyIdToken(token, checkRevoked: true)` checks revocation |
| V4 Access Control | RBAC | Firebase Custom Claims + `requireRole` middleware |
| V5 Validation | Server-side validation | Zod on every endpoint — client validation is advisory only |
| V5 Validation | SSRF prevention | Backend never fetches user-submitted URLs — only submits to VT/GSB APIs |
| V7 Error Handling | No stack traces in production | `NODE_ENV=production` returns generic error messages |
| V7 Error Handling | Structured logging | Winston JSON logs — no PII in log fields |
| V8 Data Protection | Data in transit | HTTPS enforced (Render, Firebase, MongoDB Atlas TLS) |
| V8 Data Protection | Sensitive data at rest | No PII stored in audit logs; IP addresses hashed |
| V9 Communication | Certificate validation | All outbound API calls use `https` with valid certs |
| V12 File Upload | Type verification | Magic-byte MIME detection + dangerous extension blocklist |
| V12 File Upload | File execution | Files never executed — streamed to VirusTotal only |

### 8.4 Input Validation Strategy

**Rule:** The server is the ONLY source of truth for validation. Client-side validation is UX only.

```
Client (Flutter):
  → Validates format for immediate user feedback
  → Uses identical rules to backend (defined in shared specification)
  → Client validation passing does NOT guarantee backend acceptance

Backend (Zod):
  → Validates ALL inputs regardless of client assertion
  → Uses .strict() on PATCH endpoints to reject extra fields
  → Rejects requests that pass Zod but fail business rules (e.g., date range > 365 days)
  → Returns standardized VAL_001 errors with field-level details
```

### 8.5 Secure Error Handling

```typescript
// error-handler.middleware.ts
export function globalErrorHandler(err: unknown, req: Request, res: Response, next: NextFunction) {
  if (err instanceof ZodError) {
    return res.status(400).json({
      success: false,
      error: { code: 'VAL_001', message: 'Validation failed', details: err.flatten().fieldErrors }
    });
  }

  if (err instanceof AppError) {
    return res.status(err.httpStatus).json({
      success: false,
      error: { code: err.code, message: err.message }
    });
  }

  // Unknown error — log full details server-side, return generic message to client
  logger.error('Unhandled error', { error: err, url: req.url, method: req.method, userId: req.user?.uid });
  return res.status(500).json({
    success: false,
    error: { code: 'SRV_001', message: 'An internal error occurred' }
    // ❌ NEVER: { error: err.stack } or { error: err.message } for unknown errors
  });
}
```

### 8.6 External API Privacy Matrix ⚡ NEW

> [!IMPORTANT]
> Users must be informed of this data sharing in the Privacy Policy before using any scan feature.

| API | Data Shared | User Consent | Retention by Third Party | Privacy Reference |
|---|---|---|---|---|
| **VirusTotal** | URLs submitted for scanning; file hash (SHA256); file bytes for new submissions | Disclosed in Privacy Policy at account creation | VirusTotal may retain URLs/hashes indefinitely for community threat intelligence | [VT Privacy Policy](https://www.virustotal.com/gui/privacy-policy) |
| **Google Safe Browsing** | URLs submitted for lookup | Disclosed in Privacy Policy | Google states lookups are logged per standard Google Privacy Policy | [GSB Terms](https://developers.google.com/safe-browsing/v4/terms) |
| **Gemini AI** | Message text, URL context, file metadata for AI analysis | Disclosed in Privacy Policy | Google's API data usage terms apply; no training on API data by default | [Gemini API Terms](https://ai.google.dev/terms) |
| **Groq** | Same as Gemini (fallback only) | Disclosed in Privacy Policy | Groq's API terms apply | [Groq Terms](https://groq.com/terms-of-use/) |
| **Firebase** | Firebase Auth handles authentication data | Core product functionality | Google's Firebase Data Processing Terms apply | Firebase DPA |

**Mitigations (C-18 — Explicit Consent):**
- File bytes are only submitted to VirusTotal for **unknown SHA256 hashes** (not already in VT database). Known hashes are looked up by digest only—no byte submission.
- Before submitting file bytes to VirusTotal, the user must be shown an **explicit, understandable consent prompt** explaining that the file contents will be uploaded to VirusTotal (a third-party public threat-intelligence service) and may be retained by VirusTotal. If the user declines, the backend skips byte submission and returns `INCONCLUSIVE`.
- Message content submitted for analysis is **not logged** in any application log file (only the scan ID and verdict are logged).

**API Quota Failure Handling:**
| API | Quota Event | Behaviour |
|---|---|---|
| VirusTotal (free: 4 req/min) | 429 response | Retry with exponential backoff (max 2 retries); if exhausted → `INCONCLUSIVE` |
| Google Safe Browsing | 429 response | Skip GSB check; proceed with VT result only; note in `scoringBreakdown` |
| Gemini (quota exhausted) | 429/503 | Fail over to Groq immediately |
| Groq (quota exhausted) | 429/503 | Scan completes without AI explanation; `sources.ai.error` set |
| All AI providers fail | — | Scan still completes with deterministic verdict; no AI explanation |

---

## 9. Revised MCP Plan

### 9.1 Verified MCP Status

| MCP Server | Status | Notes |
|---|---|---|
| `firebase-mcp-server` | ✅ **INSTALLED** | Available in this Antigravity session |
| `StitchMCP` | ✅ **INSTALLED** | Available — useful for UI design |
| `github` MCP | ❌ Not installed | Proposal only |
| `filesystem` MCP | ❌ Not installed | Antigravity native file tools are used instead (write_file, read_file, run_command) |
| `context7` MCP | ❌ Not installed | Proposal only |
| `mongodb` MCP | ❌ Not installed | Proposal only |
| `playwright` MCP | ❌ Not installed | Proposal only |

> [!NOTE]
> Antigravity's native `write_file`, `read_file`, `edit_file`, and `run_command` tools provide full filesystem access within the workspace without requiring a separate `filesystem` MCP server. This server is therefore **not required** for this project.

### 9.2 Already-Installed MCP Usage

**`firebase-mcp-server`** (installed):
- Use for: Deploying Firestore Security Rules, Storage Security Rules, reviewing Firebase project state
- Do NOT use for: Unreviewed production deployments — always review rule diff before deploying
- Authentication: `firebase login` required (verify before first use)
- Target project: `cybershieldai-be982`

**`StitchMCP`** (installed):
- Use for: Generating UI screen mockups and design specifications for each feature screen
- Useful during Milestone 1 when building the design system and screen layouts
- Use to generate screen designs for Dashboard, URL Scanner, Message Analyzer, File Scanner, etc.

### 9.3 Proposed MCP Servers (Not Yet Installed)

#### `github` MCP — Recommended

**Purpose:** Create branches, commits, and PRs directly from the development workflow. Maintains proper Git hygiene during AI-assisted implementation.

**When to propose installation:** Before Milestone 0 implementation begins.

**Security precaution:** Use a **fine-grained Personal Access Token** scoped to the `CyberShieldAI` repository only, with `contents:write` and `pull_requests:write` permissions. No organization-level access.

---

#### `context7` MCP — Recommended

**Purpose:** Pull accurate, version-specific documentation for Flutter ^3.27, Riverpod ^2.6, GoRouter ^14.6, Dio ^5.7, and firebase packages. Prevents using deprecated APIs.

**When to propose installation:** Before Milestone 0 implementation begins.

**Security precaution:** Read-only documentation service. No credentials required. No security risk.

---

#### `mongodb` MCP — Conditional

**Purpose:** Direct Atlas cluster queries for schema inspection and debugging during backend development.

**When to propose installation:** After MongoDB Atlas cluster is created (Milestone 1).

**Critical security precaution:**
- Create a **dedicated MCP database user** in Atlas with `readWrite` on `cybershieldai_dev` ONLY
- This user must have **no access to `cybershieldai_prod`**
- The connection string contains credentials — store in Antigravity session secrets, not in any config file
- Never connect MCP to the production cluster
- Rotate the MCP user's password every 30 days

**Package to use:** `@mongodb-js/mongodb-mcp-server` (maintained by MongoDB Inc.)

---

#### `playwright` MCP — Deferred

**Purpose:** Browser-based E2E testing of backend API and Flutter web build.

**When to propose installation:** Milestone 5 (Hardening phase).

**Security precaution:** Restricted to staging environment URLs only. Never run against production with real data.

---

### 9.4 MCP Setup Timeline

```
Before Milestone 0:
  → Propose: context7, github

After Atlas cluster creation (Milestone 1):
  → Propose: mongodb (dev cluster only)

Milestone 5 (Hardening):
  → Propose: playwright
```

---

## 10. Revised Implementation Roadmap (⚡ CORRECTED in Phase 2.2 — C-16)

> Changes from Phase 2.1: Moved MongoDB Atlas M0 development setup into Milestone 0 (required for `POST /api/v1/users/me` provisioning). Staging/production DB setup remains deferred. Milestone 0 is strictly scoped to foundation, auth, provisioning, profile retrieval, security rules, tests, and CI.

### Milestone 0 — Foundation & Complete Auth (Weeks 1–2)

**Objective:** Verify installed SDKs, establish the Flutter & Node.js engineering foundation, wire end-to-end authentication and MongoDB M0 user provisioning, and pass CI.

**Strict Scope Boundary:**
- **Included:** SDK verification, Flutter architecture/theme/routing/auth guards, Email/Password registration & login, Google Sign-In, Email verification & password reset, Firebase ID token integration, Node.js backend foundation, Firebase token verification, MongoDB Atlas M0 dev connection & `POST /api/v1/users/me` provisioning, `GET /api/v1/users/me` basic profile retrieval, Firestore & Storage security rules, automated unit/widget/API tests, GitHub Actions CI.
- **Excluded (Do NOT start in M0):** URL scanning, file scanning, AI analysis, threat scoring, report generation, production deployment.

**Execution Checklist:**
1. **SDK & Environment Verification (C-15):** Run `flutter --version` and `dart --version` to verify actual installed SDKs against `pubspec.lock` (`dart >=3.12.2`, `flutter >=3.27.0`), and verify Android `minSdk = 24` compatibility with all dependencies.
2. **Flutter Foundation:** Restructure `mobile-app/lib/` to feature-first Clean Architecture (`core/`, `features/`, `shared/`), update `pubspec.yaml` dependencies, configure `AppTheme` (dark-first design tokens), and fix `firebase_options.dart` platform handling.
3. **Routing & Auth Guards:** Configure `GoRouter` with auth state listener (`authStateChanges()` / `idTokenChanges()`) and automatic redirect guards.
4. **Flutter Auth Feature:** Implement Email/Password login & registration (with form validation + password strength), Google Sign-In, Email Verification screen, Forgot Password flow, and Dio `AuthInterceptor` (Firebase ID token injection + 401 refresh).
5. **MongoDB Atlas M0 Dev Setup (C-16):** Provision free M0 `cybershieldai_dev` cluster (staging and production clusters deferred).
6. **Node.js Backend Foundation:** Initialize TypeScript + Express + Zod env validation (`backend/`), `authMiddleware` (Firebase Admin SDK `verifyIdToken`), `UserModel`, `POST /api/v1/users/me` (verified-only idempotent provisioning + custom claims merge), `GET /api/v1/users/me`, and `GET /api/v1/health`.
7. **Security Rules & Hygiene:** Author Firestore Security Rules v1 (notification inbox only, deny-all catch-all) and Firebase Storage Security Rules v1 (deny-all direct SDK access), fix `widget_test.dart`, update root `.gitignore`, and update `pubspec.yaml` metadata.
8. **Testing & CI:** Write unit tests (`auth` use cases, `authMiddleware`, provisioning), widget tests (login/register validation), and configure GitHub Actions CI (`flutter analyze`, `flutter test`, backend `tsc --noEmit` & tests).

**Testing Requirements:**
- Unit: all `auth` feature use cases
- Unit: `authMiddleware` and `POST /api/v1/users/me` (valid, invalid, expired, unverified tokens)
- Widget: login form validation (empty fields, invalid email, short password)
- Widget: registration form password strength

**Security Validation:**
- Confirm no secrets committed to repo
- Confirm Firestore & Storage deny-all rules are in place
- Confirm email verification is enforced on `POST /api/v1/users/me`
- Confirm `role` cannot be set via API by client

**Completion Criteria:**
- [ ] `flutter --version` and `dart --version` verified
- [ ] App launches on Android (API 24+) without crash
- [ ] User registers with email/password → email verification required
- [ ] Email verified → `POST /api/v1/users/me` provisions MongoDB M0 dev document → Dashboard shell accessible
- [ ] Google Sign-In works and provisions/retrieves profile
- [ ] Password reset flow works
- [ ] Auth state persists across app restarts
- [ ] CI pipeline passes on GitHub

---

### Milestone 1 — URL Scanner + Core Backend (Weeks 3–4)

**Objective:** First complete scan feature, E2E, with deterministic verdict.

**Tasks:**
1. Mongoose models: `Scan`, `UploadSession`, `AuditEvent` (building on M0 `User` + MongoDB M0 dev connection; staging M0 deferred until staging deploy)
2. VirusTotal service (URL analysis)
3. Google Safe Browsing service
4. `ThreatVerdictEngine` (URL scoring with `ruleBonus`, `evidenceCoverage`, and `INCONCLUSIVE` handling)
5. `AIService` (Gemini primary + Groq fallback, URL explanation prompt)
6. `InProcessJobQueue` with `AbortController` timeout and idempotent recovery
7. `POST /api/v1/scans/url` complete
8. `GET /api/v1/scans` + `GET /api/v1/scans/:id`
9. Rate limiting per user per route
10. Audit logging for all scan events
11. Flutter: URL Scanner screen + Result screen
12. Flutter: Dashboard skeleton (real stats from `GET /users/me`)
13. Flutter: History screen (paginated, `GET /scans`)
14. Deploy backend to Render (Free tier for initial dev)
15. `PATCH /api/v1/users/me`

**Security Validation:**
- SSRF: Backend never fetches the submitted URL
- VirusTotal API key confirmed absent from Flutter app
- Ownership check on `GET /scans/:id`
- Deduplication cache prevents duplicate charges to free VT quota
- AI failure does not block scan completion

**Completion Criteria:**
- [ ] URL submitted → verdict returned (safe/low/medium/high/critical/inconclusive)
- [ ] VirusTotal stats visible in result
- [ ] AI explanation present (or graceful "unavailable" message)
- [ ] Result persisted and visible in history
- [ ] Rate limit 429 returned when exceeded
- [ ] Recovery: stale queued jobs re-enqueued on backend startup

---

### Milestone 2 — Message + File Analysis (Weeks 5–6)

**Objective:** All three scan types functional.

**Tasks:**
1. Message threat scoring engine (rule-based)
2. `POST /api/v1/scans/message`
3. `POST /api/v1/files/upload-url` (signed URL generation)
4. `UploadSession` management
5. File download from Storage (Admin SDK)
6. Magic-byte MIME detection (`file-type` package)
7. VirusTotal file scanning (SHA256 lookup + submission)
8. `ThreatVerdictEngine` (file scoring)
9. `POST /api/v1/scans/file`
10. File cleanup after scan (Firebase Storage deletion)
11. User consent notice for file scan (before first file upload)
12. Flutter: Message Analyzer screen
13. Flutter: File Scanner screen (file picker + upload progress)

**Security Validation:**
- Magic-byte MIME validation rejects declared-safe files with dangerous content
- Dangerous extension blocklist enforced server-side independently of MIME
- Files never written to disk — streamed to VirusTotal
- Upload session ownership verified before accepting scan job
- Storage temp file deleted immediately after scan; TTL is belt-and-suspenders

**Completion Criteria:**
- [ ] Message analysis identifies phishing indicators with rule explanation
- [ ] File upload → MIME validation → VT scan → verdict
- [ ] Dangerous file types rejected with `UPLOAD_006`
- [ ] SHA256 mismatch rejected with `UPLOAD_005`
- [ ] AI fallback activates when Gemini unavailable
- [ ] `INCONCLUSIVE` verdict returned when VT cannot assess file

---

### Milestone 3 — Reports + Threat Intelligence (Weeks 7–8)

**Objective:** Deliver cross-scan insights.

**Tasks:**
1. `POST /api/v1/reports` (async PDF generation)
2. `GET /api/v1/reports` + `GET /api/v1/reports/:id`
3. PDF generation with `pdfkit`
4. Report PDF stored to Firebase Storage (24-hour signed URL)
5. `threat_intel` Mongoose model + seed data
6. `GET /api/v1/intel` + `GET /api/v1/intel/:id`
7. Firestore notification write on scan completion (push notification trigger)
8. FCM setup for push notifications
9. Flutter: Reports screen
10. Flutter: Threat Intel screen (search + filter)
11. Flutter: Notification badge and inbox

**Completion Criteria:**
- [ ] Summary report generates PDF covering selected date range
- [ ] PDF download link works (expires after 24 hours)
- [ ] Threat intel search returns relevant IOCs
- [ ] In-app notification appears when scan completes (via Firestore listener)

---

### Milestone 4 — AI Assistant + Profile (Weeks 9–10)

**Objective:** Complete product feature set.

**Tasks:**
1. `POST /api/v1/assistant/chat` with context injection
2. Prompt injection detection
3. Flutter: AI Assistant chat UI
4. Flutter: User Profile screen
5. Flutter: Settings screen
6. Account deletion flow (soft delete + Firebase Auth user deletion)
7. Data export endpoint
8. Admin panel API routes (role-guarded)
9. `StitchMCP` — generate final screen designs for review

**Security Validation:**
- Prompt injection patterns detected and rejected
- `contextScanId` verified to belong to `req.user.uid`
- Account deletion removes all PII from MongoDB within 30 days (soft delete + scheduled purge)

---

### Milestone 5 — Hardening + Launch (Weeks 11–12)

**Objective:** Production quality gate.

**Tasks:**
1. Firebase App Check (Play Integrity on Android)
2. ProGuard/R8 configuration for Android release build
3. Performance profiling (no jank, screen transitions <300ms)
4. OWASP checklist review (all items from §8.3)
5. Load test backend: 50 concurrent scan jobs
6. Firebase Crashlytics integration
7. Full OpenAPI 3.1 spec (`openapi.yaml` in `docs/api/`)
8. GitHub Actions: production deployment pipeline to Render
9. Upgrade MongoDB dev cluster to M10 for production (pending TD-02 decision)
10. Privacy Policy + Terms of Service pages in app
11. Play Store listing preparation

**Security Validation:**
- All secrets confirmed absent from repository (`git log --all -S 'AIzaSy'`)
- Firebase App Check enabled — requests without valid attestation rejected
- No `console.log` in production build (blocked by ESLint rule)
- No stack traces returned to clients in `NODE_ENV=production`

---

## 11. Remaining Unresolved Decisions

> [!NOTE]
> **Approved in Phase 2.2:**
> - **TD-01 (Dev):** MongoDB Atlas **M0 free tier** approved for `cybershieldai_dev` (production tier deferred to M5).
> - **TD-02 (Dev):** Render **Free tier** approved for initial development deployment (paid Starter deferred until required).
> - **TD-07:** Android minimum SDK **API 24** approved, subject to dependency and device compatibility verification in M0.

> [!WARNING]
> The following decisions remain unresolved and require explicit approval before the specified milestone begins.

| # | Decision | Before Milestone | Options | Recommendation |
|---|---|---|---|---|
| **TD-01 (Prod)** | MongoDB Atlas tier for production | M5 | M0 free (512MB, shared) vs M10 (\$57/mo, 10GB, dedicated) | **Defer M10 decision to launch readiness** |
| **TD-02 (Staging/Prod)** | When to upgrade Render from Free to Starter | M3 / M5 | Free (spins down after 15m) vs Starter \$7/mo (always-on) | **Upgrade to Starter only when staging/prod uptime requires it** |
| **TD-03** | VirusTotal API tier | M1 | Free (4 req/min public API) vs Premium | **Free for dev; implement VT quota management** |
| **TD-04** | File scan size limit | M2 | 10MB / 25MB / 50MB free tier | **25MB free, deferred to premium discussion** |
| **TD-05** | Scan history retention | M1 | 30 / 60 / 90 days | **90 days (aligns with Phase 2)** |
| **TD-06** | AI Assistant context scope | M4 | Last 5 / 10 / 20 scans injected as context | **Last 10 scans by default** |
| **TD-08** | App Check enforcement | M5 | Dev: disabled; Staging: warning only; Prod: enforced | **Recommended — confirm before M5** |
| **TD-09** | Privacy Policy hosting | M5 | In-app WebView, external hosted URL, or Firebase Hosting | **Firebase Hosting (free, same project)** |
| **TD-10** | Apple Sign-In timing | Post-M5 | With Android launch / separate iOS phase | **Separate iOS phase after Android launch** |
| **TD-11** | VirusTotal file submission consent | M2 | Blanket Privacy Policy disclosure / per-file consent dialog | **Explicit consent dialog before submitting file bytes** |
| **TD-12** | Scan `inconclusive` user messaging | M1 | Show verdict as "Unknown Risk" / "Could Not Determine Risk" | **"Could Not Determine Risk" with explanation** |
| **TD-13** | BullMQ migration trigger | Ongoing | Trigger at >50 concurrent scans / multi-instance / explicit request | **Monitor queue depth; migrate if needed post-M3** |

---

*Phase 2.1 / 2.2 Corrected Blueprint — CyberShield AI Principal Architect — 2026-11-28*  
*All content is architecture planning only. No application source code, packages, or configurations were modified.*  
*This document supersedes Phase 2 Architecture Blueprint in all correction areas.*  
*Awaiting final review of Phase 2.2 updates before Milestone 0 implementation begins.*
