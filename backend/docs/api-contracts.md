# CyberShield AI — Backend API Contracts (Milestone 1, Step 1.4.1 Design)

> [!NOTE]
> This is a **design specification** for Milestone 1, Step 1.4. No Express routes or controllers are implemented in this document.

## 1. Conventions & Security Baseline

All endpoints live under `/api/v1` and follow the existing Express middleware and response conventions in `backend/src/app.ts`, `backend/src/middleware/auth.middleware.ts`, `backend/src/middleware/accountAuth.middleware.ts`, `backend/src/middleware/errorHandler.ts`, and `backend/src/middleware/validate.middleware.ts`.

### Authentication & Authorization Stack

Every `/api/v1/scans*` endpoint requires:
1. `authenticate` (`createAuthMiddleware`): Verifies the Firebase ID token in `Authorization: Bearer <token>` with `checkRevoked = true`, deriving `req.user.uid` strictly from the verified token.
2. `requireVerifiedEmail`: Rejects unverified email accounts with `403 AUTH_004`.
3. `requireActiveAccount` (`createRequireActiveAccount`): Verifies an active MongoDB `User` record exists for `req.user.uid`, rejecting missing profiles (`404 USER_001`) and suspended/deleted accounts (`403 AUTH_005`).

### Never Accepted From Client Input

- `firebaseUid` / `userId` (always derived from `req.account.uid`)
- `verdict`, `assessmentLevel`, `appliedRules`, `providerStatus`, `evidenceSummary`
- `trustPolicy` or `thresholds`
- `scanId`, `createdAt`, `expiresAt`

### Standard Error Envelope

```json
{
  "success": false,
  "error": {
    "code": "VAL_001",
    "message": "Validation failed",
    "details": {
      "url": ["URL is required"]
    }
  }
}
```

---

## 2. Endpoint Summary Table

| Method | Path | Auth & Account | Rate Limit (Provisional Dev Values) | Purpose |
|---|---|---|---|---|
| `POST` | `/api/v1/scans/url` | Bearer + Verified Email + Active Account | **5 req / min / user** (+ global `RATE_001`) | Validate URL, run `UrlScanService`, atomically persist scan & evidence, return result |
| `GET` | `/api/v1/scans` | Bearer + Verified Email + Active Account | Global `RATE_001` (100 req / min) | List authenticated user's paginated scan history |
| `GET` | `/api/v1/scans/:scanId` | Bearer + Verified Email + Active Account | Global `RATE_001` (100 req / min) | Get single scan detail + non-expired detailed evidence |
| `POST` | `/api/v1/scans/:scanId/explain` | Bearer + Verified Email + Active Account | **5 req / 60s / user** (+ global `RATE_001`) | Generate AI or deterministic fallback explanation for a persisted scan |
| `DELETE` | `/api/v1/scans/:scanId` | Bearer + Verified Email + Active Account | Global `RATE_001` (100 req / min) | Delete single scan and its detailed evidence (`404 SCAN_002` if missing/non-owned) |
| `DELETE` | `/api/v1/scans` | Bearer + Verified Email + Active Account | **2 req / 5 min / user** (+ global `RATE_001`) | Delete all scan history & detailed evidence for authenticated user |

---

## 3. Endpoint Specifications

### A. `POST /api/v1/scans/url` — Submit URL Scan

#### Request Validation (Strict Zod Schema)
Rejects unknown keys (`.strict()`), enforces `url` string (`min(1).max(2048)` after trim).

```json
{
  "url": "https://example.com/login?page=2"
}
```

#### Success Response (`201 Created` when persisted)

```json
{
  "success": true,
  "data": {
    "scanId": "c7a6e1e0-8b2f-4b7b-9d91-3e5f8f94d1a2",
    "scanType": "URL",
    "verdict": "SAFE",
    "assessmentLevel": "HIGH_COVERAGE",
    "target": {
      "sanitizedUrl": "https://example.com/login?page=2",
      "hostname": "example.com",
      "originalScheme": "https",
      "port": "",
      "isIpLiteral": false,
      "redactedQueryParams": []
    },
    "evidenceSummary": [],
    "appliedRules": ["SAFE_MINIMUM_EVIDENCE_MET"],
    "explanation": "All queried providers completed with high engine coverage, zero malicious/suspicious detections, and no suspicious local indicators.",
    "providerStatus": [
      {
        "providerName": "mock-threat-intel",
        "available": true,
        "queryStatus": "COMPLETED",
        "errorCategory": "NONE"
      }
    ],
    "persisted": true,
    "createdAt": "2026-11-30T10:00:00.000Z",
    "expiresAt": "2027-02-28T10:00:00.000Z"
  }
}
```

#### Provider Failure Behavior
- Individual or total provider failures (`UNAVAILABLE`, `TIMEOUT`, `RATE_LIMITED`, `MALFORMED_RESPONSE`, `ERROR`) do **not** return `5xx`.
- `UrlScanService` isolates failures and returns `INCONCLUSIVE` (or `MALICIOUS`/`SUSPICIOUS` if another valid provider returned credible evidence).
- The scan record is still persisted with `201 Created` so the user has an audit trail of the attempt.

#### Persistence Failure Behavior (Approved Design)
- `Scan` and `DetailedEvidence` documents are persisted atomically (MongoDB transaction where supported, or compensating rollback cleanup on failure). `persisted: true` is returned **only** when the complete persistence operation succeeds.
- If `UrlScanService.scanUrl()` succeeds and persistence fails (after rollback/cleanup):
  - Return **`200 OK`** (not `201`) with the computed scan result, `persisted: false`, and a sanitized warning (`persistenceWarning: "Scan completed, but history could not be saved. This result may not appear in scan history."`).
  - Never claim that the scan was saved.
  - Log only `scanId`, `uid`, and error category—never the raw URL.
- If scanning itself fails before producing a valid result (e.g., `VAL_001`, `SCAN_001`, `AUTH_*`), preserve the appropriate error response (`400`/`401`/`403`).

#### Rate Limiting
- Per-user (keyed by `req.account.uid`, falling back to IP only before auth) scan limiter: **5 requests / 60 seconds** (`429 RATE_001`). This is a provisional development value subject to testing and production tuning.
- **Provider quota note:** Provider-specific global rate limits and quotas must be enforced separately in provider adapters; per-user API rate limits alone do not protect shared third-party provider quotas.

---

### B. `GET /api/v1/scans` — List Scan History

#### Query Parameters (Strict Zod Schema)
- `page`: integer `>= 1` (default `1`)
- `limit`: integer `1..50` (default `20`, hard maximum `50`)
- `sort`: `'newest' | 'oldest'` (default `'newest'`, maps to `{ createdAt: -1, _id: -1 }` or `{ createdAt: 1, _id: 1 }`)
- `verdict`: optional `'SAFE' | 'MALICIOUS' | 'SUSPICIOUS' | 'INCONCLUSIVE'`
- `scanType`: optional `'URL' | 'MESSAGE' | 'FILE'`

#### Ownership & Expiry Filter
Query always enforces:
```ts
{
  firebaseUid: req.account.uid,
  expiresAt: { $gt: new Date() },
  ...(verdict ? { verdict } : {}),
  ...(scanType ? { scanType } : {}),
}
```
This guarantees both strict tenant isolation and immediate hiding of expired scans even if MongoDB's background TTL monitor is delayed.

#### Success Response (`200 OK`)

```json
{
  "success": true,
  "data": {
    "items": [
      {
        "scanId": "c7a6e1e0-8b2f-4b7b-9d91-3e5f8f94d1a2",
        "scanType": "URL",
        "verdict": "SAFE",
        "assessmentLevel": "HIGH_COVERAGE",
        "target": {
          "sanitizedUrl": "https://example.com/login?page=2",
          "hostname": "example.com",
          "originalScheme": "https",
          "port": "",
          "isIpLiteral": false,
          "redactedQueryParams": []
        },
        "evidenceCount": 0,
        "createdAt": "2026-11-30T10:00:00.000Z",
        "expiresAt": "2027-02-28T10:00:00.000Z"
      }
    ],
    "pagination": {
      "page": 1,
      "limit": 20,
      "totalItems": 1,
      "totalPages": 1,
      "hasNextPage": false,
      "hasPreviousPage": false
    }
  }
}
```

---

### C. `GET /api/v1/scans/:scanId` — Individual Scan Details

#### Path Parameter Validation
- `scanId`: strict UUID v4 validation via Zod (`z.string().uuid()`). Malformed `scanId` returns `400 VAL_001`.

#### Ownership & IDOR Protection
- Queries `{ scanId, firebaseUid: req.account.uid, expiresAt: { $gt: now } }`.
- If not found (whether nonexistent, expired, or owned by another user), returns **`404 SCAN_002`** (`"Scan not found"`). Never returns `403` for another user's `scanId`, preventing IDOR existence enumeration.

#### Evidence Visibility & Retention Behavior
- Queries `DetailedEvidence` with `{ scanId, firebaseUid: req.account.uid, expiresAt: { $gt: now } }`.
- If the scan is between **31 and 90 days old**, the scan summary remains available, `evidenceAvailable: false`, `evidenceRetentionExpired: true`, and `evidenceSummary: []`.

#### Success Response (`200 OK`)

```json
{
  "success": true,
  "data": {
    "scanId": "c7a6e1e0-8b2f-4b7b-9d91-3e5f8f94d1a2",
    "scanType": "URL",
    "verdict": "MALICIOUS",
    "assessmentLevel": "HIGH_COVERAGE",
    "target": {
      "sanitizedUrl": "https://evil.example/cb?token=%5BREDACTED%5D",
      "hostname": "evil.example",
      "originalScheme": "https",
      "port": "",
      "isIpLiteral": false,
      "redactedQueryParams": ["token"]
    },
    "evidenceAvailable": true,
    "evidenceRetentionExpired": false,
    "evidenceSummary": [
      {
        "source": "mock-threat-intel",
        "origin": "PROVIDER",
        "indicatorType": "DOMAIN",
        "indicatorValue": "evil.example",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "reliability": "HIGH",
        "timestamp": "2026-11-30T10:00:00.000Z",
        "explanation": "Mock provider flagged domain with strong malicious detections."
      }
    ],
    "appliedRules": ["STRONG_MALICIOUS_EVIDENCE"],
    "explanation": "Credible high-severity threat detections met the deterministic MALICIOUS threshold.",
    "providerStatus": [
      {
        "providerName": "mock-threat-intel",
        "available": true,
        "queryStatus": "COMPLETED",
        "errorCategory": "NONE"
      }
    ],
    "createdAt": "2026-11-30T10:00:00.000Z",
    "expiresAt": "2027-02-28T10:00:00.000Z"
  }
}
```

---

### D. `DELETE /api/v1/scans/:scanId` — Delete Individual Scan

- Validates `:scanId` as UUID (`400 VAL_001` if invalid).
- Deletes the scan matching `{ scanId, firebaseUid: req.account.uid, expiresAt: { $gt: now } }` and deletes all matching `DetailedEvidence` documents `{ scanId, firebaseUid: req.account.uid }`.
- **Success (`200 OK`):** Returned when the scan existed, belonged to the authenticated user, and was deleted:
  ```json
  {
    "success": true,
    "data": {
      "scanId": "c7a6e1e0-8b2f-4b7b-9d91-3e5f8f94d1a2",
      "deleted": true
    }
  }
  ```
- **Missing / Expired / Non-Owned (`404 SCAN_002`):** Returned when the scan is missing, expired, already deleted, or belongs to another user. Never distinguishes between nonexistent and non-owned resources, preventing IDOR enumeration while keeping repeated deletions safe.

---

### E. `DELETE /api/v1/scans` — Delete All Scan History

- Rate-limited to **2 requests / 5 minutes** per user (provisional development value subject to testing and production tuning).
- Deletes all `Scan` documents and all `DetailedEvidence` documents where `{ firebaseUid: req.account.uid }`.
- Runs `DetailedEvidence.deleteMany({ firebaseUid })` and `Scan.deleteMany({ firebaseUid })` (using a MongoDB session/transaction when supported by Atlas, or deleting evidence + scans together cleanly).
- Success Response (`200 OK`):

```json
{
  "success": true,
  "data": {
    "deletedScansCount": 14,
    "deletedEvidenceCount": 27
  }
}
```

---

### F. `POST /api/v1/scans/:scanId/explain` — Generate AI Threat Explanation

Generates a human-readable security explanation for an existing persisted scan using minimized, untrusted telemetry.

- **Middleware Order:**
  1. `authenticate` (Firebase ID token verification with `checkRevoked: true`)
  2. `requireVerifiedEmail`
  3. `requireActiveAccount`
  4. `createExplainRateLimiter` (fail-closed per-UID `MemoryStore` limiter: **5 requests / 60 seconds**, `RATE_001`)
  5. `validateParams(scanIdParamsSchema)` (strict UUID v4 validation, `VAL_001`)
  6. `controller.explainScanById`
- **Request:** No request body is required or used; `:scanId` (UUID v4) is the only client parameter.
- **Ownership & Expiry (`404 SCAN_002`):** Retrieves the scan via `getScanDetails(req.account.uid, scanId)`. Missing, expired (past 90-day scan retention), or non-owned scans return an identical `404 SCAN_002` without invoking any AI provider.
- **Provider Failover & Fallback:** Executes **Gemini primary → Groq secondary → deterministic template (`deterministic-template`)**. When both AI providers are disabled (`GEMINI_ENABLED=false`, `GROQ_ENABLED=false`), fail, time out, return invalid/blocked completions, or contradict the authoritative verdict, the endpoint returns `200 OK` using the deterministic fallback template.
- **Backend Verdict Authority:** `verdict` and `riskLevel` (`SAFE → LOW`, `SUSPICIOUS → MEDIUM`, `MALICIOUS → HIGH`, `INCONCLUSIVE → UNKNOWN`) are derived exclusively from the persisted backend scan result. AI output only supplies `explanation` (`summary`, `keyFindings`, `recommendedActions`, `limitations`) and cannot override `verdict` or `riskLevel`.
- **Evidence Expiry Disclosure:** When `evidenceRetentionExpired` is `true` (30-day evidence window elapsed), expired evidence details are absent (`evidenceSummary: []`, `evidenceCount: 0`) and both AI input and deterministic fallback explicitly disclose that only the retained scan summary is available.
- **Client Disconnect Cancellation:** Registers `res.once('close', ...)` before database retrieval and propagates `AbortSignal` into `getScanDetails` checks and `AIExplanationService.explainScan`. Client disconnection aborts in-flight AI work without invoking secondary providers or deterministic fallback, and suppresses writes on closed responses.
- **Success Response (`200 OK`):**

```json
{
  "success": true,
  "data": {
    "scanId": "c2f8f8a4-5e43-4d7c-99b6-1e8d64c24d90",
    "verdict": "MALICIOUS",
    "riskLevel": "HIGH",
    "generatedBy": "ai",
    "providerName": "gemini",
    "generatedAt": "2026-11-30T14:30:00.000Z",
    "explanation": {
      "summary": "Multiple security signals indicate this scanned target is malicious.",
      "keyFindings": [
        "Threat intelligence reported high-severity phishing indicators."
      ],
      "recommendedActions": [
        "Do not open this target or submit any credentials or personal information."
      ],
      "limitations": "Explanation summarizes retained provider telemetry only."
    }
  }
}
```

  When deterministic fallback is used, `generatedBy` is `"fallback"` and `providerName` is `"deterministic-template"`.

---

## 4. Error Code Table

| Code | HTTP Status | Trigger |
|---|---|---|
| `AUTH_001` | `401` | Missing or malformed `Authorization: Bearer` header |
| `AUTH_002` | `401` | Invalid, expired, or revoked Firebase ID token |
| `AUTH_004` | `403` | Firebase email not verified |
| `AUTH_005` | `403` | Account `suspended` or `deleted` in MongoDB |
| `USER_001` | `404` | Authenticated Firebase user has not provisioned a MongoDB profile |
| `VAL_001` | `400` | Zod request body, query, or `:scanId` UUID validation failure |
| `SCAN_001` | `400` | `UrlValidationError` (`EMPTY_URL`, `URL_TOO_LONG`, `MALFORMED_URL`, `UNSUPPORTED_SCHEME`, `EMBEDDED_CREDENTIALS`, `INVALID_HOSTNAME`, `SSRF_BLOCKED_DESTINATION`) — sanitized message only, never echoing raw URL |
| `SCAN_002` | `404` | Scan not found, expired, or not owned by `req.account.uid` |
| `RATE_001` | `429` | Global or scan-endpoint rate limit exceeded |
| `SRV_001` | `500` | Unhandled internal error (generic message only) |
