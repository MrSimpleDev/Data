# SABT V1 → V2 Comparison Report

**Date:** 2026-12-14
**Purpose:** focused comparison of the previous publish (`sabt-publish_V1.zip`, audited 2026-12-13) against the new publish (`sabt-publish_V2.zip`), based on a fresh independent audit of V2 (see `SABT_V2_COMPLIANCE_AUDIT.md`) and the V1 baseline (`SABT_COMPLIANCE_AUDIT.md`, `SABT_REQUIREMENTS_MATRIX.csv`).
**Method:** full file inventory both packages; unified diffs of every changed source file; complete reading of all V2 backend modules and the changed frontend; runtime verification of V2 in isolated disposable environments (health, 123/123 e2e, production-bootstrap boot, hostile upload probes). Nothing was assumed fixed from code changes alone.

---

## 1. Headline Changes

| Dimension | V1 | V2 | Assessment |
|---|---|---|---|
| Stack | Node.js/Express 5, SQLite (node:sqlite), vanilla-JS SPA | Same — unchanged | Architecture mismatch with Sabt.pdf persists (F-H09 STILL PRESENT) |
| Requirements (78) | IMPL 2 · PART 42 · DEFECTIVE 5 · NOT-IMPL 18 · UNVERIF 10 · N/A 1 | IMPL 9 · PART 42 · DEFECTIVE 1 · NOT-IMPL 18 · UNVERIF 7 · N/A 1 | 7 upgrades to IMPLEMENTED, 4 defects resolved, 3 previously-unverified items resolved; none downgraded |
| Previous findings (21) | 2 CRITICAL, 10 HIGH, 7 MEDIUM, 2 LOW | FIXED 5 · PARTIALLY 8 · STILL PRESENT 8 · REGRESSED 0 | Net improvement, zero regressions |
| New findings | — | 1 CRITICAL, 1 HIGH, 3 MEDIUM, 3 LOW | New deployment-posture risk introduced (see §7) |
| E2e suite | 77 checks, never run (V1 audit could not start app) | 123 checks, run in this audit: 123/123 pass (after patching two hardcoded paths in a disposable copy) | Major quality-evidence improvement |
| Files | 697 files, `documentation/` folder present | 696 files, `documentation/` REMOVED, `src/finance.js` ADDED (389 lines) | New finance module; documentation regression |

---

## 2. What Was Fixed (verified, not just coded)

| V1 finding | What V2 actually did | Verification |
|---|---|---|
| **F-C02 (CRITICAL) — stored XSS via map upload** | Magic-byte sniffing at upload (PDF/PNG/JPEG or MANA-DEMO JSON only); download path re-sniffs content and only serves images inline (`application/octet-stream` + `attachment` otherwise), `nosniff`, `no-store` | Runtime probes: HTML map rejected (`INVALID_FILE`), SVG photos rejected, PNG-header polyglot served as inert `image/png` with `nosniff` |
| **F-H04 (HIGH) — defective-document re-upload deadlock** | `documents.superseded` model; active-version-only review; append-only `document_reviews` decision history; same-expert continuity after defect return | Full e2e regression section (upload v2 → v1 superseded → other expert 409 → same expert resumes → superseded review 409 → approve v2 → complete-review OK) |
| **F-H10 (HIGH) — SMS failure/consent recovery** | OTP issued BEFORE the state transition; failed send aborts transition (case stays put); rate-limited resend endpoints with 60 s cooldown for both registration and consent OTP | E2e: immediate resend → 429; failure path meaningful once a real gateway is attached |
| **F-H07 (HIGH) — admin creation & qualification flags** | New admins get mandatory TOTP (one-time display, encrypted at rest) and `must_change_password=1`; qualification flags start at 0 and only set via documented attestation endpoint (certificate no./date, audited); server-side gate blocks ALL resources until password change | E2e: second admin → TOTP → `mustChangePassword` → 403 `MUST_CHANGE_PASSWORD` → change-password → access |
| **F-L01 (LOW) — stale tariff display** | Service radio now re-renders; amounts sourced from the admin-managed tariffs table | Frontend diff (`newcase.js` onchange → `render()`) |

(F-C01 is fixed **at the code level** and runtime-verified, but is counted PARTIALLY FIXED because of the delivered-instance/env-loading problem — see §5.)

---

## 3. What Was Partially Fixed

| V1 finding | V2 progress | What is still missing |
|---|---|---|
| **F-C01 (CRITICAL)** | Production seed path: exactly one admin, random national code/password/TOTP (encrypted), credentials printed once to the log, forced password change. Verified by booting V2 with `NODE_ENV=production` on a disposable DB. | The **delivered database** still ships the V1 demo posture (8 shared-password accounts, plaintext demo admin TOTP, `must_change_password=0`); `.env` is never loaded so the documented configuration does not apply (→ F2-C01, F2-M01) |
| **F-H01 (HIGH)** — payments local | Real finance module: admin-managed tariffs, commission rules, append-only ledger (accounts/entries with DB triggers), settlements, cancellation refund policy; `amount>0` CHECK; `provider`/`gateway_ref` columns; idempotent ledger entries | No payment gateway, no bank confirmation/callback, refunds remain `provider='simulated'` records |
| **F-H06 (HIGH)** — surveyor presence/location | Photo↔property geo-distance check (haversine ≤ 2000 m, `GEO_MISMATCH`), photo magic-byte validation | Presence still a button press; coordinates client-supplied; no EXIF; 2 km tolerance very loose; Shamim still a checkbox |
| **F-M02 (MEDIUM)** — sample reference data | Tariffs moved to admin-managed table (defaults still developer values; old `ref_data` tariff rows remain as dead data) | Official division codes, approved judiciary tariff table, parcel-level protected-zone lookup |
| **F-M03 (MEDIUM)** — audit/monitoring | Export signature keyed from `keys.json`; inspector gains metrics endpoint, monitor UI and per-case audit access | Sensitive-read audit coverage, 2000-row export cap, HMAC (not PEM), in-memory metrics |
| **F-M04 (MEDIUM)** — DB integrity | `amount>0`, unique `map_code`, unique `(request,doc_type,version)`, append-only ledger + `document_reviews` | Unique national-code/mobile (app-side decrypt-scan race), `current_state` CHECK, unique photo slots, `reviewed_by` FK, transactional seed, schema versioning |
| **F-M05 (MEDIUM)** — admin capabilities | Tariff/commission/finance administration with audit trail | Workflow/PEM/API-key configuration; separate brokerage-manager role |
| **F-M06 (MEDIUM)** — sensitive-field encryption | TOTP secrets encrypted (new values); verify path tolerates legacy plaintext | `legal_entity_national_id` plaintext; files unencrypted at rest; delivered-DB legacy secrets not re-encrypted |

---

## 4. What Remains Unresolved (unchanged)

F-H02 (GSB/NIX/OTP/map-code integrations), F-H03 (distinct service workflows — all three service types still funnel into one map-centric pipeline), F-H05 (identity verification is format-checks + self-declaration), F-H08 (third-party access records with no authorization endpoint), F-H09 (architecture stack mismatch), F-M01 (wizard stages / separate document upload / typed coordinates), F-M07 (file-write vs transaction boundaries, orphan files), F-L02 (README `scripts/e2e.mjs` path; no `test` script), and U-01 (no external operational evidence). None of the 18 NOT IMPLEMENTED requirements changed status.

## 5. What Regressed

**No previous finding regressed.** One **new** critical deployment-posture defect partially cancels the F-C01 code fix (next section). One content regression not tied to a previous finding: the `documentation/` folder (Persian user guide + installation guide PDFs shipped in V1) was **removed** from V2 (F2-M04).

## 6. New Functionality Introduced in V2 (not present in V1)

1. **Finance module** (`src/finance.js` + admin API + UI): tariffs table, commission rules (expert 8% / surveyor 12% / qc 4% defaults), ledger accounts (treasury/applicant/staff), idempotent append-only ledger entries with no-UPDATE/no-DELETE triggers, staff commission settlement, applicant accounts, journal.
2. **Case cancellation workflow** (applicant-owner in early states; admin later): stage-based refund policy per Article 11 note (100% draft n/a, minus review fee after submission, 50% pre/consent states, none after field work), `CANCELLED` terminal state + 9 transitions, refund records + ledger postings, UI with refund preview.
3. **Monitoring**: request metrics middleware + `GET /api/metrics` (latency avg/p95, error rate, memory, 24 h failure alerts) restricted to inspector/admin + read-only monitor UI (`#/monitor`).
4. **Forced password change flow**: `must_change_password` column, server-side gate in `requireAuth`, `/api/auth/change-password` (revokes other sessions), `#/change-password` UI.
5. **Qualification attestation**: `/api/admin/users/:id/qualify` with certificate number/date + audit; qualifications no longer auto-granted.
6. **Document decision history**: append-only `document_reviews` table surfaced in case detail.
7. **Consent-OTP resend endpoint** with cooldown; failure-aware `complete-review`.
8. **TOTP tooling**: random secret generation, provisioning URI, encrypted-at-rest support.
9. **Case financial summary block** (owner/inspector/QC/admin) and per-case commission view for admin.
10. **Security hardening on file serving** (re-sniff, images-only inline, `attachment` otherwise, `no-store`), **map_code unique index**, **payments table rebuild** (positive amount, provider/gateway_ref).

## 7. New Defects Discovered in V2 (see audit §7)

| ID | Severity | Summary |
|---|---|---|
| F2-C01 | CRITICAL | Delivered DB still has demo accounts + plaintext admin TOTP; with `.env` inert and `DEMO_MODE` defaulting to `1`, the documented quick-start exposes `/api/auth/demo-info` (full national codes + TOTP secrets) — deployment-level partial cancellation of the F-C01 fix |
| F2-M01 | HIGH | `.env` never loaded (no dotenv, no `--env-file` in start script) — every documented hardening setting is inert unless exported |
| F2-M02 | MEDIUM | Ledger postings run outside the state-transition transaction (payments/ledger can diverge on crash); `pay-extra` idempotency branch is dead code |
| F2-M03 | MEDIUM | Metrics in-memory per-process; no CPU, no uptime history; resets on restart |
| F2-M04 | MEDIUM | `documentation/` folder (user + install guides) removed from the package |
| F2-L01 | LOW | `e2e.mjs` hardcodes `localhost:3000` and the developer's absolute DB path; README still cites non-existent `scripts/e2e.mjs` and "77 tests" (now 123) |
| F2-L02 | LOW | Photo coordinates validated against global bounds (not Iran) and 2 km distance tolerance |
| F2-L03 | LOW | Expert queue state filter still ungrouped OR (bypassable state filter) — pre-existing, now formally registered |

## 8. Overall Architectural and Operational Readiness Changes

- **Architecture:** unchanged stack — the .NET 8 / React / SQL Server 2022 / Windows-IIS requirements remain unmet; internal modularity improved (new finance service, richer route layer) but the specified bounded-contexts-on-.NET architecture is absent.
- **Operational readiness:** improved from "unverified, unbootable (V1 audit couldn't start it)" to "boots cleanly, health endpoint works, full internal lifecycle passes 123/123 e2e in isolation, production bootstrap behaves as designed". External/regulated operations (registry, payment, SMS, identity) remain simulated, so production readiness is unchanged in substance: **not ready**.
- **Security posture:** code-level substantially stronger (XSS path closed, admin MFA forced, bootstrap randomized, signature key externalized, qualification attestation). Deployment-posture weakened in one specific way by the shipped demo DB + inert env loading (F2-C01/F2-M01).
- **Suitability for real-world use:** still **No** — same fundamental blockers (no external integrations, no distinct service workflows, stack mismatch, no assurance evidence) plus the new deployment-posture risk that must be addressed before this package is placed on any reachable host.

## 9. Recommendation Order for the Vendor

1. Priority 0 (deployment posture): stop shipping pre-seeded DBs; make `.env` actually load (`--env-file`); rotate anything distributed in the current archive.
2. Priority 1: ledger-in-transaction + reconciliation; missing DB constraints; file staging/cleanup.
3. Priority 2: external adapter layer + distinct service workflows + payment gateway (the regulated platform).
4. Priority 3: monitoring persistence, PEM signature, documentation restoration, e2e packaging fixes.
5. Decision item: .NET/React/SQL Server vs. formal architecture amendment — gates all deployment compliance.
