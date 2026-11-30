# CyberShield AI — Scan Lifecycle & Architectural Decisions (Milestone 1, Step 1.4.1)

> [!NOTE]
> This is a **design specification** documenting end-to-end URL scan orchestration, persistence, deletion, and retention behavior for Step 1.4.

## 1. End-to-End URL Scan Architecture

```mermaid
sequenceDiagram
    participant App as Flutter Client
    participant Auth as Auth + Account Middleware
    participant Val as Zod + UrlValidator
    participant Orch as UrlScanService (Step 1.3)
    participant Verdict as VerdictEngine (Step 1.1)
    participant DB as MongoDB Atlas (scans + detailed_evidences)

    App->>Auth: POST /api/v1/scans/url (Bearer ID Token)
    Auth->>Auth: Verify token (checkRevoked=true), verifiedEmail, active MongoDB user
    Auth->>Val: req.account.uid + { url }
    Val->>Orch: Validated sanitizedUrl + hostname
    Orch->>Orch: Bounded concurrent provider calls (per-provider 8s timeout)
    Orch->>Verdict: Sanitized ProviderResult[] + backend EvidenceTrustPolicy
    Verdict-->>Orch: Deterministic ScanResult (SAFE | MALICIOUS | SUSPICIOUS | INCONCLUSIVE)
    Orch->>DB: Persist Scan (90d TTL) + DetailedEvidence[] (30d TTL)
    DB-->>App: 201 Created (or 200 OK with persisted: false if DB write fails)
```

---

## 2. Data Retention & Deletion Lifecycle

```mermaid
flowchart LR
    Create["Scan Created (T = 0)"] --> Active["0-30 Days: Scan + Detailed Evidence Visible"]
    Active --> Mid["31-90 Days: Detailed Evidence Expired (TTL + expiresAt > now)"]
    Mid --> Expired["90+ Days: Scan Summary Expired (TTL + expiresAt > now)"]
    Active -->|DELETE /scans/:scanId or DELETE /scans| Purged["Immediate deleteOne/deleteMany on scans + detailed_evidences"]
    Mid -->|DELETE /scans/:scanId or DELETE /scans| Purged
```

---

## 3. Architectural Decisions & Recommendations

### 1. Should scan execution be synchronous or asynchronous for the current academic project?
**Recommendation:** **Synchronous HTTP request/response** for URL scans (`POST /api/v1/scans/url`).
- **Reasoning:** `UrlScanService` already executes providers concurrently with bounded concurrency (`maxConcurrency = 4`) and a strict per-provider timeout (`8000ms`), meaning a URL scan completes in well under ~9 seconds without needing Redis, BullMQ, polling endpoints, or WebSockets. Moving to async job queues adds operational complexity out of proportion for URL scanning in an academic project. (Future heavy file scanning in Milestone 2+ may revisit async jobs if needed.)

### 2. What happens when scanning succeeds but MongoDB persistence fails?
**Recommendation:** **Return `200 OK` with the computed `ScanResult` and `persisted: false`**, plus a sanitized `persistenceWarning` field (noting that history could not be saved and the result may not appear in scan history), rather than failing with `500 SRV_001`.
- **Reasoning:** If a user submits a phishing URL and the deterministic engine identifies it as `MALICIOUS`, discarding that verdict behind a `500` error solely because history storage failed creates a safety hazard. Returning `200 OK` (distinct from `201 Created` on persisted scans) delivers the protective verdict immediately, never claims the scan was saved, and rolls back any partial writes. (If scanning itself fails before producing a valid result, the appropriate error response is preserved.)

### 3. How should scan history pagination work?
**Recommendation:** **Page-based pagination (`page`, `limit`, default `20`, max `50`) backed by compound index `{ firebaseUid: 1, createdAt: -1, _id: -1 }`** for the initial release, with deterministic tie-breaking on `_id`.
- **Reasoning:** Mobile scan-history screens commonly display total count / page state and filter by `verdict` or `scanType`. Capping `limit <= 50` and requiring `expiresAt > now` bounds memory and query cost over a 90-day retention window. If history volume grows large in production, cursor-based pagination can be added cleanly without changing the underlying index.

### 4. How should individual and bulk deletion interact with detailed evidence?
**Recommendation:** **Immediate cascade deletion across both collections** scoped by `firebaseUid`:
- `DELETE /api/v1/scans/:scanId`: Deletes the `scans` document matching `{ scanId, firebaseUid, expiresAt: { $gt: now } }` and all `detailed_evidences` documents matching `{ scanId, firebaseUid }`. Returns `200 OK` (`{ scanId, deleted: true }`) when deleted, and **`404 SCAN_002`** when missing, expired, already deleted, or owned by another user—never distinguishing between nonexistent and non-owned resources.
- `DELETE /api/v1/scans`: Executes `deleteMany({ firebaseUid })` on both `detailed_evidences` and `scans` (using a MongoDB transaction where supported, or compensating cleanup), returning `deletedScansCount` and `deletedEvidenceCount`.

### 5. How should retention work if TTL deletion is delayed?
**Recommendation:** **Defense-in-depth: TTL indexes + mandatory query-time `expiresAt > now` filters + explicit delete.**
- **Reasoning:** MongoDB's TTL monitor runs roughly every 60 seconds and is best-effort under load. Filtering every `GET` and single-scan `DELETE` query with `expiresAt: { $gt: new Date() }` guarantees that expired 30-day evidence and 90-day scans are never returned or treated as active even while awaiting physical background deletion. The API also distinguishes expired evidence (`evidenceAvailable: false`, `evidenceRetentionExpired: true`, `evidenceSummary: []`) from an active scan with zero evidence (`evidenceAvailable: true`, `evidenceRetentionExpired: false`, `evidenceSummary: []`).

### 6. Should public scan IDs be UUIDs?
**Recommendation:** **Yes — UUID v4 (`crypto.randomUUID()`), never MongoDB `ObjectId`s.**
- **Reasoning:** `UrlScanService` already generates UUID v4 `scanId`s before persistence. Using UUID v4 decouples the domain layer from MongoDB, avoids exposing sequential/timestamp-embedded `ObjectId`s, and prevents ID enumeration.

### 7. How should duplicate requests be handled?
**Recommendation:** **Execute and persist each valid scan request independently (no silent result caching across users or time) for Milestone 1, protected by provisional per-user rate limiting (`5 req/min` on `POST /api/v1/scans/url`, `2 req / 5 min` on `DELETE /api/v1/scans`).**
- **Reasoning:** URL threat reputations change rapidly (a clean domain can be compromised minutes later), and cross-user caching risks leaking whether another user scanned a private/sensitive URL. Per-user rate limiting (`RATE_001`) prevents accidental double-tap flooding and abuse without serving stale verdicts. Note that **provider-specific global rate limits and quotas must be enforced separately**, as per-user API limits alone do not protect shared provider quotas.

### 8. How should scan ownership be enforced?
**Recommendation:** **Token-derived `firebaseUid` in every query predicate, never client-supplied IDs, returning `404 SCAN_002` on mismatch.**
- **Reasoning:** `req.account.uid` is populated exclusively from verified Firebase ID tokens (`checkRevoked: true`) + active MongoDB user verification (`createRequireActiveAccount`). Every read and delete query filters by `{ scanId, firebaseUid: req.account.uid }` (or `{ firebaseUid: req.account.uid }`). Returning `404` instead of `403` when a `scanId` belongs to another user prevents IDOR existence probing.
