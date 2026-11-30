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

---

## 4. AI Threat Explanation Engine (Milestone 1.6)

`POST /api/v1/scans/:scanId/explain` converts persisted deterministic scan results into user-friendly explanations while keeping verdict calculation, credentials, and raw URLs isolated from external AI providers.

### Architecture & Failover Chain
1. **Primary Provider (`gemini`):** `GeminiExplanationProvider` (`POST .../models/{model}:generateContent`, `x-goog-api-key` header, `responseMimeType: 'application/json'`, strict `responseSchema`, no tools or browsing).
2. **Secondary Provider (`groq`):** `GroqExplanationProvider` (`POST .../chat/completions`, `Authorization: Bearer` header, `response_format: { type: 'json_object' }`, no tools or browsing).
3. **Deterministic Fallback (`deterministic-template`):** Built locally inside `AIExplanationService` when both providers are disabled, fail, time out, fail completion/schema checks, or contradict the authoritative verdict.

### Environment Variables (Disabled by Default)
All AI provider keys are backend-only and never exposed to clients, URLs, logs, or HTTP error responses:
- `GEMINI_ENABLED=false` (when `true`, `GEMINI_API_KEY` is required)
- `GEMINI_MODEL=gemini-2.5-flash`
- `GROQ_ENABLED=false` (when `true`, `GROQ_API_KEY` is required)
- `GROQ_MODEL=llama-3.3-70b-versatile`
- `AI_EXPLANATION_TIMEOUT_MS=8000` (integer `500..30000`)

In `NODE_ENV=production`, `createApp` rejects injected `aiExplanationService`, injected `aiExplanationProviders`, and non-default AI explanation rate-limit overrides (`5 req / 60s`), constructing enabled providers exclusively from validated environment configuration. When both `GEMINI_ENABLED` and `GROQ_ENABLED` are `false`, the backend starts cleanly and serves deterministic fallback explanations.

### Input Minimization, Sanitization & Prompt-Injection Isolation
- **Excluded fields:** `sanitizedUrl`, `hostname`, `indicatorValue`, `firebaseUid`, `email`, credentials, raw messages, and uploaded files are never sent to AI providers.
- **Sanitization & size limits:** Input builder strips ASCII control characters (`[\u0000-\u001f\u007f]`), normalizes whitespace, and enforces bounded sizes (`64` chars per metadata field, `160` chars per rule description, `240` chars per evidence summary, max `5` evidence items, max `8` applied rules, max `10` provider statuses, and `3000` total serialized input chars). This is ASCII control-character sanitization and truncation—not complete Unicode normalization/sanitization.
- **Untrusted data boundary:** Minimized telemetry is sent as JSON in the user message (`contents` / `user` role) with system instructions prohibiting tool calls, browsing, instruction-following inside telemetry strings, and verdict overrides.

### Verdict Authority, Response Limits & Completion Validation
- **Authoritative verdict & risk level:** `verdict` and `riskLevel` (`SAFE → LOW`, `SUSPICIOUS → MEDIUM`, `MALICIOUS → HIGH`, `INCONCLUSIVE → UNKNOWN`) are owned exclusively by the backend.
- **Streaming & completion guards:** Both adapters enforce a **`32,768`-byte** streaming response limit (`readBoundedText`, cancelling the stream reader on limit exceedance or stream errors), make a single attempt per request (no internal retries on `429`, `5xx`, or network failures), reject `promptFeedback.blockReason` and non-`STOP` `finishReason` in Gemini, and require `finish_reason === 'stop'` in Groq.
- **Strict schema & contradiction checks:** Parsed JSON must pass `aiProviderStructuredOutputSchema` (`.strict()`, rejecting extra fields such as AI-generated `verdict` or `riskLevel`) and `contradictsAuthoritativeVerdict` before being returned.

### Timeout, Client Cancellation & Evidence Expiry
- **Timeout vs. normal failure vs. client cancellation:**
  - **Provider timeout (`AI_EXPLANATION_TIMEOUT_MS`):** Classified as `AIProviderTimeoutError` in the provider adapter (including mid-stream), triggering failover to the next provider or deterministic fallback.
  - **Normal provider failure:** HTTP errors, network/stream failures, blocked/truncated completions, and invalid JSON/schema trigger failover or deterministic fallback without leaking upstream payloads or API keys.
  - **Client disconnect cancellation:** `explainScanById` registers `res.once('close', ...)` before `getScanDetails`. External cancellation propagates `AbortError`, suppresses response writes, and stops immediately without invoking secondary providers or deterministic fallback.
- **Expired evidence retention:** When `evidenceRetentionExpired` is `true`, detailed evidence is absent (`evidenceSummary: []`, `evidenceCount: 0`) and `retentionNote` explicitly instructs the AI (and deterministic fallback) to state that detailed evidence has expired without inventing findings.

### Known Limitations
- **Process-local rate limiting:** `createExplainRateLimiter` uses `express-rate-limit`'s default `MemoryStore`; quotas (`5 req / 60s` per UID) are enforced per backend instance and are not shared globally across horizontally scaled instances.
- **Heuristic contradiction detection:** `contradictsAuthoritativeVerdict` uses regex patterns on `summary` and `keyFindings`, which is heuristic rather than full semantic verification (though backend `verdict` and `riskLevel` remain authoritative regardless).
- **Mocked provider verification:** All Gemini and Groq provider/API tests run against deterministic mocked `fetch` responses; no live-provider E2E verification has been executed.
