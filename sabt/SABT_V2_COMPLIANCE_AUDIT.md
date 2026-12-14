# SABT Platform — Version 2 Compliance Re-Audit and Regression Analysis

**Audit date:** 2026-12-14
**Auditor role:** independent senior software architect / application security auditor / QA engineer / technical compliance assessor
**Application under review:** sabt-publish **V2** (supplied as `sabt-publish_V2.zip`; extracted to an isolated analysis directory; the delivered tree was never modified)
**Baseline for comparison:** sabt-publish **V1** (`sabt-publish_V1.zip`), the previous audit report `SABT_COMPLIANCE_AUDIT.md` (2026-12-13), and the previous matrix `SABT_REQUIREMENTS_MATRIX.csv` (78 requirements).
**Primary requirements source:** `Sabt.pdf` (19 pages), as designated by the requester. Terminology, service scope, role matrix, workflow stages, field tables, phase plan (§9) and open items (§10) are preserved as in the source document.

**Evidence convention:** source references are `sabt-publish/…` paths with V2 line numbers. "Static" = code/document evidence only. "Runtime" = executed against an isolated, disposable database and storage copy (never the delivered `db/custom.db`, WAL/SHM, `db/keys.json` or `storage/` tree — those were only inventoried and, for the database, opened **read-only**). No secrets, passwords, TOTP values or key material are reproduced in this report; where bootstrap credentials were observed at runtime they are cited as "[REDACTED — observed once at startup]".

---

## 1. Executive Summary

**Overall assessment: V2 is a materially improved, internally consistent prototype that fixed the majority of the previous code-level security and workflow defects, but it is still not the regulated registry platform defined in Sabt.pdf, and one new critical deployment-posture defect partially cancels the headline security fix.**

What V2 demonstrably fixed (static + runtime verified):

- The defective-document re-upload deadlock (F-H04) is resolved through a `superseded` version model, active-version-only review logic, append-only decision history, and expert continuity after defect-return. Verified end-to-end at runtime.
- The stored-XSS map-upload path (F-C02) is closed: magic-byte type sniffing on upload, and serving that re-sniffs content and only ever renders images inline (everything else forced to `application/octet-stream` + `attachment` with `X-Content-Type-Options: nosniff`). Verified by hostile-file probes at runtime.
- Production first-run bootstrap (F-C01) now creates **one** admin with a random national code, random one-time password and random **encrypted** TOTP secret, printed once to the log, with forced password change enforced by a server-side gate. Verified by booting V2 with `NODE_ENV=production` on a disposable database.
- Consent-SMS failure handling (F-H10): OTP is now issued *before* the state transition and a failed send aborts the transition; a rate-limited resend endpoint with a 60-second cooldown exists. Verified at runtime (429 on immediate resend).
- Qualification flags (F-H07) are no longer auto-set from role: admin-created staff start with all flags 0 and gain mana/m4/m5 only through a documented attestation endpoint carrying certificate number and date, with audit trail. New admins are created with a mandatory TOTP secret. Verified at runtime.
- A real finance module (admin-managed tariffs, commission rules, append-only ledger accounts/entries, cancellation refunds per a stage-based policy, staff settlement) replaced the sample-tariff reference rows; payment amounts now have a positive-value CHECK; `map_code` is now unique by index; the audit-export HMAC key moved from hard-coded to `db/keys.json`.
- A live metrics endpoint + read-only monitoring dashboard (inspector/admin) and inspector access to per-case audit logs were added.

What is still missing (unchanged from V1, re-verified in V2 code):

- All external registry integrations: GSB/NIX adapters, Shahkar/Sana identity verification, MANA/Shamim connectivity, registry-issued consent OTP, registry-issued tracking code, real SMS delivery, and the direct payment gateway (payments remain local `provider='simulated'` records).
- The distinct service workflows for the five §2 service families — all three enum service types still funnel into one map-centric state machine.
- The specified .NET 8 / React / SQL Server 2022 / Windows-IIS architecture — the delivered stack is unchanged (Node.js 24, Express 5, SQLite via `node:sqlite`, vanilla-JS SPA).

New defects introduced or revealed in V2 (registered as F2-*):

- **F2-C01 (CRITICAL):** the *delivered instance* still ships the old demo database (8 shared-password accounts, plaintext demo admin TOTP, `must_change_password=0`) and, because `.env` is never actually loaded by the app and `DEMO_MODE` defaults to `1`, the documented quick-start (`node server.js`) exposes `/api/auth/demo-info` — which returns every account's full national code **and** the admin's TOTP secret whenever `NODE_ENV` is unset. This partially cancels the F-C01 code fix at deployment level.
- **F2-M01 (HIGH):** `.env` is decorative — no `dotenv` dependency, no `--env-file` in the start script; every documented hardening setting (NODE_ENV, DEMO_MODE, SMS settings) silently does not apply unless exported as real environment variables.
- **F2-M02/M03/M04 (MEDIUM):** ledger postings run outside the state-transition transaction (crash window leaves payments inconsistent with the ledger); monitoring metrics are in-memory/per-process with no CPU metric or uptime history; the V2 package *removed* the V1 `documentation/` folder (user guide + install guide PDFs).
- **F2-L01/L02/L03 (LOW):** `e2e.mjs` hardcodes the developer's machine paths and port; README still references the non-existent `scripts/e2e.mjs` and claims "77 tests" while the suite now has 123 checks; the expert queue state filter still has ungrouped OR conditions.

Runtime verification (isolated environments only): the server starts cleanly, `/api/health` responds, the complete e2e suite passes **123/123** after correcting two hardcoded paths (the corrections were made only in the disposable test copy), production bootstrap behaves as designed, and hostile-file probes confirm the F-C02 fix. No external integration could be verified (none exists in code).

**Suitable for real-world operational use: No.** V2 is fit for continued internal testing and demonstration of the internal workflow, not for production service delivery. A defensible compliance percentage is **not reported** (no approved weighting methodology exists; requirements mix software behavior, external integrations, legal evidence and service levels).

New requirement-status distribution (78 requirements): **IMPLEMENTED 9 · PARTIALLY IMPLEMENTED 42 · IMPLEMENTED BUT DEFECTIVE 1 · NOT IMPLEMENTED 18 · UNVERIFIED 7 · NOT APPLICABLE 1.** (V1 baseline: 2 / 42 / 5 / 18 / 10 / 1.)

Previous-findings resolution (21 findings): **FIXED 5 · PARTIALLY FIXED 8 · STILL PRESENT 8 · REGRESSED 0** (plus U-01 still present as an evidence gap and U-02 no longer applicable because this audit performed isolated runtime tests). New findings: **1 CRITICAL, 1 HIGH, 3 MEDIUM, 3 LOW.**

---

## 2. Audit Scope and Methodology

**Inputs examined:**

| Input | Use |
|---|---|
| `Sabt.pdf` (19 pp.) | Primary requirements source; text extracted page-by-page (32,660 chars). Phase distinctions of §9 and open items of §10 preserved. |
| `SABT_COMPLIANCE_AUDIT.md` (V1 audit, 392 lines) | Baseline findings F-C01…F-L02 + U-01/U-02; every finding re-verified in V2 code, not assumed. |
| `SABT_REQUIREMENTS_MATRIX.csv` (78 rows) | Previous statuses; each requirement independently reassessed against V2 source. |
| `sabt-publish_V2.zip` → `v2/sabt-publish` | Application under review (696 files; 21 app files outside `node_modules`). |
| `sabt-publish_V1.zip` → `v1/sabt-publish` | Comparison baseline (697 files). |

**Method:**

1. Full file inventory of both publishes excluding `node_modules`; unified diffs of every changed source file (cases.js 443 diff lines, db.js 224, admin.js 172, security.js 91, server.js 65, auth.js 58, helpers.js 49, state-machine.js 31, plus 4 frontend views and README/DEPLOY).
2. Complete reading of all V2 backend modules (`server.js`, `src/db.js`, `src/security.js`, `src/helpers.js`, `src/finance.js` (new), `src/sms.js`, `src/audit.js`, `src/state-machine.js`, `src/routes/auth.js`, `src/routes/cases.js`, `src/routes/admin.js`) and the frontend diff surface (`public/js/main.js`, views for cases/newcase/admin).
3. Read-only SQL inspection of the **delivered** `db/custom.db` (schema, counts, flags — never credentials, never write).
4. Runtime verification in two disposable environments (details in §11): demo-mode instance (port 3100) and production-posture instance (port 3200), each with a fresh database/storage/keys path; the full `e2e.mjs` suite; hostile upload probes for F-C02; bootstrap verification for F-C01.
5. Independent reassessment of all 78 requirements (deliverable 2) and re-verification of all previous findings (§6).

**Integrity rules obeyed:** no application source file was modified (test patches were applied only to a disposable copy); the delivered database was opened only in read-only URI mode; `db/keys.json` was never read; the delivered `storage/` tree was only inventoried; no destructive migrations or commands were run; no previous audit file was overwritten (all V2 deliverables are new files with distinct names).

**Limitations:** the requested `F:\Company\Saeed-Serkani\sabt\` path is not reachable from this environment; deliverables are saved to this session's download directory (see final reply). External integrations, hosting, licensing and organizational evidence remain unverifiable from the package. The previously noted RTL/font extraction limitations of some Persian PDFs do not affect Sabt.pdf (text layer present).

---

## 3. Application Architecture (as delivered in V2)

| Area | V2 implementation | Evidence |
|---|---|---|
| Frontend | RTL single-page app, plain JavaScript ES modules, hash routing; new `#/monitor` and `#/change-password` routes; no React, no build pipeline. | `public/index.html`; `public/js/main.js:41,51,145,195-227` |
| Backend | One Node.js process, Express 5, JSON APIs + static SPA on one port; same-origin. | `server.js:15-16, 96-113` |
| API surface | Auth (register/verify/resend/login/TOTP/change-password/logout/me/demo-info*), cases (create/list/detail, submit-pay, cancel, documents, review, defect, complete-review, resend-otp, verify-otp, claim/legal-opinion, assign-surveyor, start-survey, survey, map-approval, pay-extra, qc, final-send, audit, files, photos), admin (overview, users, qualify, toggle, audit, sms/*, finance/*, export-logs), health, metrics. | `src/routes/auth.js`; `src/routes/cases.js`; `src/routes/admin.js`; `server.js:47-99` |
| Database | SQLite via `node:sqlite`; WAL; `foreign_keys=ON`; schema created at startup with idempotent migration steps (users CHECK rebuild, new columns, payments rebuild, tariff/ledger tables). | `src/db.js:6-30, 368-460` |
| New in V2 | `src/finance.js` (389 lines): tariffs, commission rules, ledger accounts/entries (append-only by trigger), settlements, cancellation refund policy. | `src/finance.js:13-389` |
| State machine | Same 16 states as V1 + `CANCELLED` (terminal) and 9 cancellation transitions. | `src/state-machine.js:21, 27, 58-67` |
| AuthN/AuthZ | Session cookie HttpOnly/SameSite=Strict; scrypt; AES-256-GCM national code/mobile; TOTP mandatory for admins (enforced by issuance); RBAC + resource-scoped checks; **new** server-side `must_change_password` gate blocking all resources until password change. | `src/helpers.js:47-67`; `src/routes/auth.js:250-275` |
| Files | Multer memory upload; magic-byte sniffing for documents, survey photos **and now the map file**; images-only inline serving with re-sniff on download. | `src/routes/cases.js:564-571, 878-882, 906-922, 1118-1161` |
| Payments/SMS | Payments still local state (`provider='simulated'`, new `gateway_ref` column reserved); SMS module unchanged (placeholder/http/custom, currently simulated). | `src/db.js:198-209`; `src/sms.js:29-57` |

**Architecture compliance conclusion (vs. Sabt.pdf §§1.1, 7, 8):** unchanged mismatch — the specification's Modular Monolith on .NET 8 with React SPA in `wwwroot`, SQL Server 2022, Windows Server 2019/2022 + IIS + PowerShell deployment is **not** what V2 delivers. This remains finding F-H09 (STILL PRESENT). Functional compliance is assessed separately per requirement (§5); deployment compliance in §11.

---

## 4. New Version Technical Assessment

**Diff summary V1 → V2 (all changes):**

- **New module** `src/finance.js` — admin-managed tariff table (replacing sample `ref_data` tariff rows), commission rules (expert/surveyor/qc percentages), ledger accounts (treasury/applicant/staff), idempotent append-only ledger entries (DB triggers forbid UPDATE/DELETE), staff settlement, cancellation refund policy per stage (Article 11 note).
- **`src/db.js`** — `must_change_password` column; `cancelled_at/cancel_reason/cancelled_by` on service_requests; `documents.superseded` + `status` CHECK extended with `superseded`; payments rebuilt with `amount > 0` CHECK, `provider` default `'simulated'`, `gateway_ref`; new tables `tariffs`, `commission_rules`, `ledger_accounts`, `ledger_entries` (+ no-update/no-delete triggers), `commission_settlements`, `document_reviews`; unique indexes `idx_map_code_unique` (map_code) and `idx_doc_active_version` (request_id, doc_type, version); migration steps extended; **production bootstrap branch** in `seed()`.
- **`src/routes/cases.js`** — case cancellation endpoint; financial summary block; document decision history; supersede-on-upload; superseded-version review guard; expert continuity after defect-return; complete-review checks only active versions and sends OTP **before** transitioning (aborts on failure); resend-otp endpoint; map file magic-byte validation; images-only inline file serving with re-sniff; surveyor photo geo-distance validation (haversine ≤ 2000 m); commission accrual hooks; per-case audit access extended to inspector.
- **`src/routes/auth.js`** — change-password endpoint (with session scope bypassing the must-change gate); `mustChangePassword` flag in login/TOTP payloads; demo-info filters out admin rows when `NODE_ENV=production`.
- **`src/routes/admin.js`** — user creation now forces `must_change_password=1`, zero qualification flags, mandatory TOTP for admins (one-time display, encrypted at rest); qualification attestation endpoint; full finance administration API (overview/tariffs/commission-rules/staff/settle/journal/applicants); export-logs signature now uses `sec.signPayload` (key from `keys.json`).
- **`src/security.js`** — `sign_key` generated/persisted in `keys.json` (no hard-coded export key); `generateTotpSecret()`; `totpProvisioningUri()`; TOTP verification accepts AES-GCM-encrypted secrets; `signPayload()`.
- **`src/helpers.js`** — `must_change_password` gate in `requireAuth`; tariff lookup via finance service; `sendOtpForCase` returns the send result (callers check `.ok`).
- **`server.js`** — request metrics middleware; `GET /api/metrics` (inspector/admin); login rate limit 15→25/10min.
- **Frontend** — monitor dashboard; forced change-password page; finance admin tab (tariffs/commissions/settlement/journal/applicant accounts); qualification UI; cancellation UI with refund preview; superseded-version badges; document decision history panel; tariff re-render on service change (F-L01 fix).
- **Package** — `documentation/` folder (Persian user guide + installation guide PDFs) **removed**; storage tree re-seeded with a new demo dataset; `.env`/`.env.example` unchanged in content; `e2e.mjs` extended from 77 to 123 checks but still hardcodes `localhost:3000` and the developer's absolute DB path.

**Code quality observations:** the codebase remains consistently structured (prepared statements throughout, transaction-wrapped transitions, audit logging on mutations, role + ownership checks, Persian RTL UX). The V2 additions follow the same idiom. The finance module is a genuine double-entry-ish ledger with idempotency keys and append-only enforcement — a substantive improvement over V1's bare `payments` rows.

---

## 5. Requirements Compliance Assessment

All 78 requirements were reassessed independently against V2 source and runtime evidence; the full detail (previous assessment, new assessment, evidence, explanation, remaining gaps, code references) is in **Deliverable 2** (`SABT_V2_REQUIREMENTS_MATRIX.csv`). Status categories are exactly those of the V1 audit.

**Distribution comparison:**

| Status | V1 | V2 | Δ |
|---|---|---|---|
| IMPLEMENTED | 2 | 9 | +7 |
| PARTIALLY IMPLEMENTED | 42 | 42 | 0 |
| IMPLEMENTED BUT DEFECTIVE | 5 | 1 | −4 |
| NOT IMPLEMENTED | 18 | 18 | 0 |
| UNVERIFIED | 10 | 7 | −3 |
| NOT APPLICABLE | 1 | 1 | 0 |

**Requirements upgraded to IMPLEMENTED (7):** REQ-016 (availability + standard UI — now runtime-verified), REQ-035 (case identity/history — map_code uniqueness index added; residual atomicity gap noted), REQ-037 (defect-cycle — F-H04 deadlock fixed, e2e-verified), REQ-047 (document decision history — new append-only `document_reviews` table), REQ-048 (version retention — superseded versions retained, visible, non-blocking), REQ-067 (health endpoint — runtime-verified), REQ-073 (applicant dashboard defect loop — same fix as REQ-037).

**Requirements upgraded from UNVERIFIED to PARTIALLY (2):** REQ-028/REQ-029 — the e2e acceptance suite now exists in a runnable form and passed 123/123 in an isolated environment after correcting two hardcoded paths; packaging defects keep it below IMPLEMENTED.

**Still NOT IMPLEMENTED (18, unchanged set):** the distinct §2 service workflows (REQ-001–004, 009, 017, 018, 020), direct payment gateway (REQ-013), GSB/NIX exchange (REQ-022), Swagger/architecture docs (REQ-027), registry OTP (REQ-038), registry result/third-party activation (REQ-045), the specified stack (REQ-058, 060, 068), registry adapters (REQ-061), mockable interfaces (REQ-072).

**Downgraded/changed to worse:** none. REQ-027's evidence base actually shrank (documentation folder removed — F2-M04), but its status was already NOT IMPLEMENTED.

**Phase-scope caveat (as in V1, preserved):** Sabt.pdf §9 marks the applicant panel as the current phase (فاز ۱) and assigns expert/surveyor/QC workbenches to فاز ۲, registry connection to فاز ۳, and penetration testing/production to فاز ۴. V2, like V1, implements far beyond phase 1 (internal phases 2 workflows) while phase 3 items (all external integrations) remain absent. Whether the acceptance boundary for *this* delivery is phase 1 only or the full document cannot be decided from technical evidence; this is recorded as REQ-078 (UNVERIFIED) and must be clarified against the signed scope/contract/acceptance documents. No legal or contractual conclusion is drawn in this report.

**No compliance percentage is reported** — no approved weighting methodology was provided.

---

## 6. Previous Findings — Re-Verification Results

Each finding was re-examined in the V2 source and, where possible, at runtime. A code change alone was never accepted as "fixed"; the underlying behavior was re-verified.

| ID | V1 title (short) | V2 outcome | Basis |
|---|---|---|---|
| F-C01 | Demo accounts + source-controlled TOTP in first-run seed | **PARTIALLY FIXED** | Code path fixed and runtime-verified (production bootstrap: 1 random admin, encrypted TOTP, forced password change; `src/db.js:552-570`, `src/helpers.js:58-61`, `src/routes/auth.js:250-275`). **But** the seed only diverts when `NODE_ENV=production` is truly set; `.env` is not loaded by the app (F2-M01), and the **delivered database** still contains the V1 demo posture (8 accounts, shared password, plaintext demo TOTP, `must_change_password=0`). Deployment-level exposure persists — see F2-C01. |
| F-C02 | Unvalidated map upload → stored XSS | **FIXED** | `src/routes/cases.js:906-922` (magic-byte sniff; PDF/PNG/JPEG or MANA-DEMO JSON only) and `1118-1141` (re-sniff on download; only PNG/JPEG inline; otherwise `application/octet-stream` + `attachment` + `nosniff`). Runtime probes: HTML map file rejected (`INVALID_FILE`); SVG photos rejected; a PNG-header polyglot was accepted but served as `image/png` inline with `nosniff` (script bytes not executable as image). Residual: header-only sniffing (no full format parse). |
| F-H01 | Payments are local state, no gateway | **PARTIALLY FIXED** | New finance ledger, admin-managed tariffs, provider/gateway_ref columns, positive-amount CHECK, idempotent ledger entries (F2 improvements). Still no payment gateway, no bank confirmation, refunds remain local records (`provider='simulated'`). |
| F-H02 | Missing GSB/NIX/OTP/map-code integrations | **STILL PRESENT** | No adapter, no registry-issued OTP (still locally generated, `src/helpers.js:200-235`), map code still local random (`src/routes/cases.js:1074-1079`, now unique), final notification still a `simulated_sms` row. |
| F-H03 | Missing required business services/workflows | **STILL PRESENT** | Three enum service types only; `claim_registration`/`claim_certificate` still funnel into the same map-centric machine; no distinct claim/certificate process. |
| F-H04 | Document version re-upload defect | **FIXED** | `superseded` model (`src/db.js:141`, `cases.js:568-581, 613, 652, 926-927`), append-only `document_reviews` history, same-expert continuity (`cases.js:542-545`). E2e-verified (Section 27 of the suite). |
| F-H05 | Identity verification is format-checks + self-declaration | **STILL PRESENT** | `src/routes/auth.js:75-127` unchanged in substance; `nenaRegistered` remains a checkbox (`cases.js:96`); no Shahkar/Sana/age/liveness service. |
| F-H06 | Surveyor presence/location unverified | **PARTIALLY FIXED** | New: photo-coordinate vs property-location haversine check ≤ 2000 m (`cases.js:842-875`, `GEO_MISMATCH` runtime-verified). Still: presence = button press; coordinates client-supplied; `shimim` a checkbox; no EXIF parse; 2 km tolerance very loose. |
| F-H07 | Admin creation & TOTP deficiencies; auto qualification flags | **FIXED** | Admin-created users: TOTP mandatory & encrypted, `must_change_password=1`, all qualification flags 0 (`src/routes/admin.js:70-94`); attestation endpoint with certificate no./date (`admin.js:101-118`); runtime + e2e verified. (Legacy delivered accounts are the F2-C01 instance issue.) |
| F-H08 | Third-party access records without authorization | **STILL PRESENT** | `third_party_access` rows still only stored/displayed; no endpoint grants those persons map access. |
| F-H09 | Architecture/stack mismatch | **STILL PRESENT** | Node/Express/SQLite/vanilla JS vs specified .NET 8/React/SQL Server 2022/IIS. |
| F-H10 | SMS failure/retry/reissue gaps | **FIXED** | `complete-review` sends OTP before transition and aborts on failure (`cases.js:665-669`); resend endpoints with cooldowns (`cases.js:679-694`, `auth.js:161-183`); registration path returns 502 with recovery instructions. Runtime-verified (429 cooldown). Note: in simulated mode send cannot fail; the failure path becomes meaningful only with a real gateway. |
| F-M01 | UI workflow inconsistencies (wizard stages, map pin) | **STILL PRESENT** | 5-step wizard; documents uploaded after draft creation; typed lat/lon; no map pin (all unchanged). Only the stale-tariff-display element was fixed (that was F-L01). |
| F-M02 | Sample reference data | **PARTIALLY FIXED** | Tariffs moved from sample `ref_data` rows to an admin-managed `tariffs` table (seeded values still developer defaults, not the approved judiciary table; legacy `ref_data` tariff rows remain as dead data). Provinces/counties/protected zone still sample seeds. |
| F-M03 | Audit/monitoring gaps | **PARTIALLY FIXED** | Export signature now keyed from `keys.json` (`src/security.js:14-42`); inspector gains `/api/metrics`, monitor UI and per-case audit access. Still: sensitive reads not fully audited, 2000-row export cap, HMAC not the specified PEM signature, metrics in-memory only. |
| F-M04 | Database integrity gaps | **PARTIALLY FIXED** | Added: `amount > 0`, unique map_code, unique (request,doc_type,version), append-only ledger/document_reviews. Still missing: unique national-code/mobile on users (app-side decrypt-scan race persists), current_state CHECK, unique (request_id, seq) on photos, reviewed_by FK; file ops still straddle transactions. |
| F-M05 | Administrative configuration gaps | **PARTIALLY FIXED** | Tariff/commission/finance administration now exists with audit. Still no workflow/PEM/API-key configuration and no separate brokerage-manager role. |
| F-M06 | Sensitive fields unencrypted | **PARTIALLY FIXED** | TOTP secrets now encrypted (`src/security.js:195-199`; `admin.js:73-77`; bootstrap verified). `legal_entity_national_id` still plaintext; files still plaintext at rest. |
| F-M07 | File storage consistency | **STILL PRESENT** | Normal documents: file written **before** the DB transaction (`cases.js:571-577`); survey files written inside the transaction (rollback leaves orphans); superseded map files and replaced photos' bytes are not deleted. |
| F-L01 | Stale tariff display | **FIXED** | Service radio now re-renders with the finance-sourced tariff (`public/js/views/newcase.js` diff; tariffs from `finance.getTariff`, `cases.js:69-73`). |
| F-L02 | README/E2E packaging inconsistencies | **STILL PRESENT** | README still points to non-existent `scripts/e2e.mjs` and claims "77 tests" (`README.md:47`); `package.json` has only `start`; `e2e.mjs` now also hardcodes the developer's DB path (see F2-L01). |
| U-01 | External operational evidence absent | **STILL PRESENT** (evidence gap) | No penetration-test certificate, hosting proof, SLA report, license, or backup/restore evidence in the V2 package (documentation folder was removed, further reducing supplied material). |
| U-02 | Runtime could not be tested in V1 | **NO LONGER APPLICABLE** (for this audit) | This audit performed controlled runtime tests on disposable databases (§11); the V1 blocker does not apply to V2's assessment. |

**Outcome totals (21 coded findings): FIXED 5 · PARTIALLY FIXED 8 · STILL PRESENT 8 · REGRESSED 0 · NO LONGER APPLICABLE 0 · UNVERIFIED 0.**

---

## 7. Newly Discovered Findings (V2)

Confirmed defects are separated from potential risks. IDs use the F2- prefix.

### F2-C01 — CRITICAL (confirmed)
**Title:** Delivered instance + documented quick-start expose demo accounts and the admin TOTP secret.
**Description:** the shipped `db/custom.db` still contains the V1 demo posture: 8 accounts sharing one password, admin TOTP secret stored as the plaintext demo constant (verified by read-only inspection: secret length/prefix and `must_change_password=0` for all rows — values not reproduced here). Combined with two facts — (a) `.env` is not loaded by the app (F2-M01), so `DEMO_MODE` falls back to its code default `'1'`, and (b) the `demo-info` filter hides the admin row only when `NODE_ENV === 'production'` (`src/routes/auth.js:296-312`) — running the package exactly per the README quick-start (`node server.js`, no exported env) leaves `/api/auth/demo-info` active and returning every account's full national code plus TOTP secrets.
**Technical impact:** full account enumeration + credential disclosure on any host started this way; the F-C01 code fix is bypassed at the deployment level.
**Business impact:** immediate takeover of the admin account and all demo/seeded accounts; violates the licensing security posture before any external audit.
**Evidence:** read-only DB inspection (users=8 incl. `admin`, shared-password hash pattern, TOTP secret length 22 starting with the demo prefix, `must_change_password=0` for all 8; `ledger_entries=0`; `payments.provider='simulated'`); runtime demo-mode instance: `/api/auth/demo-info` returned the accounts list including TOTP secrets. `src/routes/auth.js:296-313`; `src/db.js:599, 618`.
**Remediation:** never ship a pre-seeded database in a release package; document `--env-file=.env` or a loader; ship the production bootstrap flow (empty DB) as the only supported first-run; rotate everything in the currently distributed archive.

### F2-M01 — HIGH (confirmed)
**Title:** `.env` is never loaded — all documented configuration is inert.
**Description:** `package.json` declares only `express` and `multer`; `server.js` never reads `.env`; the start script is plain `node server.js`. README/DEPLOY instruct `cp .env.example .env` and imply the values take effect. They do not, unless the operator exports real environment variables or uses Node's `--env-file` flag.
**Impact:** every hardening setting in `.env` (NODE_ENV=production, DEMO_MODE=0, SMS settings) silently does not apply; this is the enabling condition of F2-C01 and of demo seeding on production hosts.
**Evidence:** `package.json` (dependencies/scripts); `server.js` (no env-file usage); README "اجرای سریع".
**Remediation:** add `node --env-file=.env server.js` to the start script (Node ≥ 20.6) or a tiny config loader; fail startup when `NODE_ENV` is unset on a production host; document the chain.

### F2-M02 — MEDIUM (confirmed)
**Title:** Ledger postings are outside the state-transition transaction; pay-extra idempotency branch is dead code.
**Description:** `finance.postIncome/postRefund` run **after** `applyTransition` commits (`src/routes/cases.js:496, 792-794, 1011-1013, 1032`); a crash between commit and posting leaves payments without ledger rows and no retry/outbox mechanism exists. In `pay-extra`, `pending` is selected with `status='pending'`, so the following `if (pending.status === 'paid')` (`cases.js:1024`) is unreachable, and the payment is flipped to paid unconditionally without any provider handoff.
**Remediation:** move ledger posting inside the transition transaction (or adopt a transactional outbox with a re-driver); remove/repair the dead branch; add a reconciliation check (payments vs ledger).

### F2-M03 — MEDIUM (confirmed)
**Title:** Monitoring is in-memory, single-process, and incomplete.
**Description:** `/api/metrics` (`server.js:59-94`) reports request counts, avg/p95 latency, error rate, RSS memory and 24 h audit-failure alerts — but no CPU metric, no uptime/SLA history, values reset on every restart, single-process only (multi-worker or multi-instance deployments see partial data), latency ring buffer capped at 500.
**Impact:** REQ-015's five live read-only dashboards are only partially satisfied; SLA evidence (99%/month) still cannot be produced from the system.
**Remediation:** persist metrics samples, add CPU, aggregate across processes, retain ≥ 30 days for SLA reporting.

### F2-M04 — MEDIUM (confirmed)
**Title:** Documentation regression: user guide and installation guide removed.
**Description:** V1 shipped `documentation/راهنمای کاربری سامانه ثبت.pdf` and `راهنمای نصب و راهاندازی سامانه ثبت.pdf`; the V2 package contains no `documentation/` folder at all. (These were Persian PDFs; RTL extraction limits applied, but their presence was inventoriable in V1.)
**Impact:** operators lose the delivered user/install documentation; REQ-027's documentation gap widens.
**Remediation:** restore versioned documentation aligned to the actual V2 behavior (finance module, cancellation, monitoring).

### F2-L01 — LOW (confirmed)
**Title:** e2e suite hardcodes developer-machine paths and port.
**Description:** `e2e.mjs:10` hardcodes `http://localhost:3000` and `e2e.mjs:277` hardcodes `new DatabaseSync('/home/z/my-project/db/custom.db')` — an absolute path from the developer's machine. The suite is not runnable as shipped on any other host without patching (this audit patched a disposable copy). README still references the non-existent `scripts/e2e.mjs` and claims "77 آزمون" while the suite now contains 123 checks.
**Remediation:** parameterize BASE and DB path via env/argv; fix README command and count; add a `test` script to package.json.

### F2-L02 — LOW (confirmed)
**Title:** Survey-photo coordinate validation uses global bounds and a very loose tolerance.
**Description:** photo lat/lon are validated against ±90/±180 (`cases.js:868-869`) rather than the Iran bounds applied to property location (`H.IRAN_BOUNDS`), and the photo-to-property distance tolerance is 2000 m — far larger than typical parcels, so "location-tagged" photos can be taken up to 2 km away from the property.
**Remediation:** apply IRAN_BOUNDS; tighten tolerance (or derive from parcel dimensions); parse EXIF GPS when the requirement's standard is defined.

### F2-L03 — LOW (confirmed; pre-existing but unregistered in V1)
**Title:** Expert queue state filter still has ungrouped OR conditions.
**Description:** `src/routes/cases.js:245-252` builds `WHERE state IN (…) OR review_expert_id = ? OR surveyor_id = ?` and appends `AND current_state = ?`; SQL precedence makes the filter `A OR B OR (C AND D)`, so a selected state can be bypassed by the queue clauses. The V1 audit observed this in prose (§8) but never registered it; it is unchanged in V2.
**Remediation:** wrap the scope in parentheses before adding the state filter.

**Potential risks (not confirmed defects):** in-memory rate limiting is per-process (horizontal scaling would desync limits — unchanged from V1); `simulated_sms` insertion on final-send is not transactional with completion (minor, folds into F-H02); login rate limit was loosened 15→25/10 min (acceptable, noted).

---

## 8. Security Assessment

**Positive controls in V2 (static + runtime):**

- F-C02 closure verified by hostile probes (HTML map rejected; SVG photos rejected; polyglot PNG accepted but served as `image/png` inline with `nosniff` — script bytes inert in an image context). PDFs are now forced to `attachment`/octet-stream rather than inline.
- Production bootstrap: single random admin, encrypted TOTP, forced password change with a server-side gate (`MUST_CHANGE_PASSWORD`) that blocks **all** resources until complied; other sessions revoked on change. Verified by a runtime production-posture boot (1 admin row, `must_change=1`, secret in `iv.tag.data` encrypted form).
- Admin-created accounts: mandatory TOTP (one-time display), forced first-login password change, zero auto-granted qualification flags; attestation endpoint audited with certificate metadata.
- Audit-export HMAC now keyed from `db/keys.json` (`sign_key`), generated with 0600 permissions; `keys.json` never read by this audit.
- Retained V1 strengths: scrypt hashes, AES-256-GCM for national code/mobile, HttpOnly/SameSite=Strict cookies, custom-header CSRF check, CSP/nosniff/frame-deny headers, rate limits, prepared statements everywhere, generic 500s without stack traces, 404-based resource hiding for case reads.

**Security gaps remaining (with severity anchors):**

- F2-C01/F2-M01 deployment-posture exposure (CRITICAL/HIGH) — see §7.
- F-H09 stack mismatch: security architecture assumptions of the spec (IIS, SQL Server, PEM certificates, Windows hardening) are not delivered; `appsettings.Production.json`-style key protection and PEM digital signatures (REQ-063) are absent — the log-export signature is an HMAC, not the specified PEM signature.
- F-M06 remainder: `legal_entity_national_id` plaintext; uploaded files unencrypted at rest.
- `totp_secret` of **legacy** rows (the delivered DB) remains plaintext; no migration re-encrypts existing values (only new values are encrypted; verification tolerates both formats — `src/security.js:195-199`).
- Session IDs stored directly in DB; rate limiting in-memory; `trust proxy=1` with IP-based limits (spoofable behind misconfigured proxies).
- No penetration-test certificate or security approval evidence in the package (U-01).

**No credentials, secrets, tokens or personal data are reproduced in this report.**

---

## 9. Database and Data Integrity Assessment

**Schema additions (V2):** `tariffs`, `commission_rules`, `ledger_accounts`, `ledger_entries` (+ no-UPDATE/no-DELETE triggers), `commission_settlements`, `document_reviews`; columns `must_change_password`, `cancelled_at/cancel_reason/cancelled_by`, `documents.superseded`; payments rebuilt with `CHECK (amount > 0)`, `provider`, `gateway_ref`; unique indexes `idx_map_code_unique` (partial, `WHERE map_code IS NOT NULL`) and `idx_doc_active_version`; migration steps extended for older databases (users CHECK rebuild, column adds, payments rebuild guarded by `sql.includes('amount > 0')`).

**Positive:** append-only enforcement extended to financial entries and document decisions; idempotency keys on payments and ledger ref_ids; ledger double-sided postings (treasury ↔ applicant/staff); settlement records with covered entry ids.

**Remaining integrity gaps:** users still lack unique constraints for national code/mobile (uniqueness enforced by application-side decrypt-scan → race under concurrency); `current_state` has no CHECK against the state set; `survey_photos` lacks unique (request_id, seq) (mitigated by delete-then-insert, not guaranteed); `documents.reviewed_by` is not a FK; the seed routine is not one transaction (interrupted first run can leave partial seed, as in V1); schema versioning is still absent (migration presence-detection instead of version numbers); legacy `ref_data` tariff rows remain as dead data alongside the new `tariffs` table.

**File-system consistency (F-M07, unchanged):** documents write the file **before** `BEGIN` (`cases.js:571-577`); survey uploads write files inside the transaction (rollback orphans them); superseded map versions and replaced survey photos leave old bytes on disk.

**Delivered database (read-only inspection):** 8 users (all `must_change_password=0`, admin TOTP plaintext demo constant), 10 service_requests covering 10 distinct states, 17 documents (all `superseded=0`), payments `provider='simulated'` (10 prepaid paid, 2 refunds refunded), `ledger_entries=0` (seed data predates the ledger and was not back-filled), tariffs table seeded with the 3 defaults, commission rules 8/12/4%. The WAL/SHM files ship alongside, and `db/keys.json` differs from V1 (not read).

---

## 10. External Integrations Assessment

Unchanged from V1 — **no external integration exists in code**:

| Required integration | V2 status | Evidence |
|---|---|---|
| GSB/NIX registry exchange | Absent | no adapter/dependency/endpoint anywhere in `src/` |
| Registry-issued consent OTP | Absent — OTP locally generated (`src/helpers.js:200-235`) and validated locally | |
| Registry-issued map tracking code | Absent — local random `SABT-MAP-xxxxxx` (now unique) | `src/routes/cases.js:1074-1079` |
| Shahkar / Sana / legal-entity registry | Absent — simulated inquiry = audit-log row | `src/routes/cases.js:159-165` |
| MANA / Shamim | Absent — checkbox + `MANA-DEMO` JSON format token | `cases.js:886-887, 915-922` |
| Payment gateway | Absent — `provider='simulated'`, `gateway_ref` reserved but never set | `src/db.js:204-205`; all payment routes |
| SMS provider | Pluggable but currently simulated (placeholder); `.env` values inert (F2-M01) | `src/sms.js:29-101` |

All "submission to the registry", "registry consent", "registry code" and "notification" behaviors remain local simulations; the e2e suite passing does not constitute external-integration verification.

---

## 11. Runtime and Deployment Assessment

**What was executed (all on disposable copies — the delivered data files were never mounted writable):**

1. **Isolated demo-mode instance** (port 3100; fresh DB at a test path; `DEMO_MODE=1`): startup clean (default tariffs + commission rules seeded, server listening); `GET /api/health` → `{"ok":true,"status":"healthy","services":{...}}`.
2. **Full e2e suite** against that instance: **123 checks passed, 0 failed** — covering registration/OTP verify/resend cooldown, login/TOTP, full case lifecycle (create → documents → submit-pay → review → consent OTP → survey → map approval/settlement → QC → final send → map code), RBAC denials per role, append-only triggers (UPDATE on audit_logs aborts), inspector workbench, SMS admin, finance module (tariff update → new case payment at new tariff → journal), cancellation refunds (14.5M at SUBMITTED with review fee deducted; 50% at AWAITING_OTP), commission accrual/settlement, qualification attestation, second-admin flow (TOTP → `mustChangePassword` → blocked 403 `MUST_CHANGE_PASSWORD` → change-password → full access), metrics endpoint access control, and the F-H04 defect-cycle regression. *Modifications made to run: two path corrections in the disposable copy (BASE URL and the hardcoded developer DB path) — the delivered file was not touched; this is itself finding F2-L01.*
3. **Production-posture instance** (port 3200; `NODE_ENV=production`, `DEMO_MODE=0`, fresh DB): bootstrap printed the one-time admin credentials to the log (observed, redacted here); users table contains exactly 1 admin with `must_change_password=1` and an encrypted TOTP secret (`iv.tag.data`, 86 chars — not the demo constant); `/api/auth/demo-info` → 404; health OK.
4. **Hostile-upload probes** (demo instance): HTML-as-map rejected with `INVALID_FILE`; SVG-as-photo rejected; PNG-header polyglot (with trailing script bytes) accepted but served `Content-Type: image/png`, `Content-Disposition: inline`, `X-Content-Type-Options: nosniff`; photos re-sniffed before serving; survey geo-mismatch returns 400 `GEO_MISMATCH` (e2e).
5. **Read-only inspection of the delivered DB** (§9) — no writes, WAL untouched, keys never read.

**What was NOT verified:** any real external integration (none in code); production deployment on the specified Windows/IIS/SQL Server stack (package targets Node); multi-instance behavior; long-run stability/soak; real SMS delivery; backup/restore (no scripts/jobs in package beyond prose guidance in DEPLOY.md).

**Deployment assessment:** DEPLOY.md now documents the NODE_ENV-dependent first-run behavior honestly (random bootstrap in production, demo accounts otherwise) — but the guidance still tells operators to configure via `.env`, which the app never reads (F2-M01). The `documentation/` install/user guides were removed (F2-M04). Deployment compliance with §8 of the PDF (Windows Server, SQL Server 2022, IIS, PowerShell scripts) remains NOT IMPLEMENTED (REQ-068).

---

## 12. Business Workflow Assessment

The internal case lifecycle is complete and now defect-free at the code level for the happy path and the defect-cycle: create → documents → submit+prepaid → claim review → (defect return → re-upload supersedes → same expert resumes) → complete review (OTP sent first) → consent verify → representation verification (if any) → surveyor assignment → survey (geo-validated photos + map file) → applicant approval + settlement (extra payment or refund) → QC → final send (local map code) → completed; plus cancellation with stage-based refunds and commission accrual/settlement. All of this is runtime-verified by the 123-check suite.

The workflow gaps are the same external ones as V1: all "organization" steps are simulations; three service types share one map-centric pipeline (the claim/certificate services have no distinct process); third-party map access is never activated; protected-zone blocking uses one sample province|county row; consent OTP is system-issued, not registry-issued.

**Phase note (preserved from the requirements):** the implemented internal pipeline corresponds to PDF phases 1–2; phase 3 (registry connection) and phase 4 (pentest/production) are absent. The contractual acceptance boundary for this delivery remains an open question (REQ-078) — recommend clarifying against the signed scope before judging later-phase items as "non-compliant".

---

## 13. Technical Risks and Limitations

1. **The delivered archive is not a production artifact:** demo database + decorative `.env` + default-on demo-info (F2-C01/F2-M01). Highest-priority operational risk.
2. **No external integration whatsoever** — every registry/payment/identity dependency is simulated; operational readiness cannot be claimed.
3. **Concurrency/model limits:** SQLite single-writer design with in-memory rate limiting and per-process metrics; horizontal scaling would break assumptions (unchanged from V1).
4. **Ledger consistency window** (F2-M02): payment rows and ledger entries can diverge on crash.
5. **Key custody:** losing `db/keys.json` renders encrypted fields unreadable (DEPLOY.md notes this); no rotation/recovery procedure shipped; backup/restore remains untested prose.
6. **Open specification items** (PDF §10): MANA file format, PEM issuer, official tariff table, retention policy, SLA evidence — compliance cannot be finalized without them.
7. **Audit-integrity limitations of this audit:** external integrations and organizational evidence unverifiable; the `F:\…` output location unreachable from this environment (deliverables placed in the session download directory); RTL text extraction of the removed documentation PDFs limited (presence was still inventoriable in V1 for the regression note).

---

## 14. Recommendations and Remediation Priorities

**Priority 0 — deployment posture (before any other work):**
1. Stop distributing pre-seeded databases; ship an empty DB + the production bootstrap flow only; rotate everything in archives already distributed (F2-C01).
2. Make configuration real: `--env-file=.env` (or a loader); refuse to start with `NODE_ENV` unset on production hosts; verify `DEMO_MODE` default is safe (default to off) (F2-M01).

**Priority 1 — correctness and integrity:**
3. Move ledger postings inside transition transactions; add a payments↔ledger reconciliation job; fix the dead `pay-extra` branch (F2-M02).
4. Add the missing DB constraints: unique national code/mobile (hash column + unique index), `current_state` CHECK, unique (request_id, seq) photos, `reviewed_by` FK; wrap seed in one transaction; introduce schema versioning (F-M04 remainder).
5. Stage file writes; clean orphan/superseded files per a retention policy (F-M07).

**Priority 2 — the regulated platform:**
6. Implement the external adapter layer (GSB/NIX, Shahkar/Sana, MANA/Shamim, registry OTP, registry code, payment gateway) behind the mockable interfaces the PDF's phase-1 instructions call for (F-H02/F-H05, REQ-061/072).
7. Build the distinct workflows for the required services (claim registration, claim certificate) instead of funneling them into the map pipeline (F-H03).
8. Enforce third-party map access activation after completion (F-H08); replace simulated notifications with real SMS.

**Priority 3 — assurance and operations:**
9. Persist and complete monitoring (CPU, uptime/SLA history) for the five dashboards (F2-M03, REQ-015); extend audit coverage to sensitive reads; replace HMAC export with the specified PEM signature when the issuer is decided.
10. Restore documentation; fix README/e2e packaging (F2-M04/F2-L01); obtain the §10 open-item decisions (tariff table, PEM CA, retention, MANA format) from the client.
11. Resolve the architecture decision: either deliver the specified .NET/React/SQL Server/IIS stack or formally amend the approved architecture (F-H09) — this gates every deployment-compliance requirement.

**Priority 4 — lower-severity polish:** ungrouped OR filter (F2-L03); photo bounds/tolerance (F2-L02); wizard alignment to the four-stage spec with in-form document upload and map pin (F-M01); load official division/tariff reference data (F-M02 remainder).

---

## 15. Final Conclusion

1. **Did V2 improve over V1?** Yes, materially and honestly: 5 previous findings fixed, 8 partially fixed, 0 regressed; the two V1 critical code defects (F-C01 seed path, F-C02 stored XSS) are fixed at source and runtime-verified; the previously fatal defect-loop and SMS-recovery gaps are closed; a real finance/administration/monitoring layer arrived.
2. **Is V2 compliant with Sabt.pdf?** No. All external integrations, the distinct service workflows, the specified architecture and the assurance evidence remain absent; 18 requirements are still NOT IMPLEMENTED and 42 only PARTIALLY.
3. **Is V2 safe to operate as delivered?** No — the delivered instance itself (demo DB + inert `.env` + default-on demo-info) reproduces the V1 account-disclosure exposure unless the operator knows to export real environment variables and discard the shipped database (F2-C01).
4. **Is it suitable for real-world operational use?** No. It is a strong internal prototype / staging build of phases 1–2.
5. **Required before production:** Priority 0 items immediately; external integrations and distinct service workflows; the architecture decision; penetration test and the §10 open items; only then re-run acceptance.
6. **Audit limitations:** no external/organizational evidence could be verified; runtime tests were confined to isolated disposable environments; output directory substitution as noted in §2.

**Requirement status summary (78):** IMPLEMENTED 9 · PARTIALLY IMPLEMENTED 42 · IMPLEMENTED BUT DEFECTIVE 1 · NOT IMPLEMENTED 18 · UNVERIFIED 7 · NOT APPLICABLE 1. No compliance percentage is reported (no approved weighting methodology).

**Previous findings (21):** FIXED 5 · PARTIALLY FIXED 8 · STILL PRESENT 8 · REGRESSED 0 · NO LONGER APPLICABLE 0 · UNVERIFIED 0 (plus U-01 evidence-gap still open, U-02 no longer applicable to this audit).
**New findings (8):** CRITICAL 1 (F2-C01) · HIGH 1 (F2-M01) · MEDIUM 3 (F2-M02, F2-M03, F2-M04) · LOW 3 (F2-L01, F2-L02, F2-L03).
