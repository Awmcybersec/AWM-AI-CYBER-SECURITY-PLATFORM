# Security Summary

**Reviewed Files**: 44
**Issues Resolved**: 14

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Local / Private Network Request Filtering | `lib/security/scope.ts` | 49 | Non-standard IP notations (hex, octal, integer, IPv4-mapped IPv6) and DNS rebinding could bypass hostname checks. | High | Fixed | Added `normalizeIpLiteral()`, expanded `isPrivateOrLinkLocalIp()`, confined local fixture URLs strictly to loopback `/api/fixtures/*`, and added `validateResolvedAddressSafety()`. |
| Cross-Engine Approval Isolation | `lib/security/scope.ts` | 400 | Explicit `approvalId` lookup did not verify both `asset_id` and `engine_id` together, and templates needed per-request scope enforcement. | High | Fixed | Bound approval queries strictly to `id`, `asset_id`, and `engine_id`, and required `validateExecutionScope` on every resolved template URL. |
| AI Provider Endpoint Validation | `lib/ai/intelligence.ts`, `app/api/ai/providers/route.ts` | 76 | Custom OpenAI-compatible/Anthropic provider endpoint URLs were accepted without outbound destination safety validation or redirect blocking. | High | Fixed | Enforced `validateUrlSafety()`, `validateResolvedAddressSafety({ allowLocalFixture: false })`, and `redirect: 'manual'` on custom provider setup and health checks. |
| Archive Traversal & Decompression Limits | `lib/engines/mobile.ts`, `app/api/engines/mobile/route.ts` | 83 | APK/ZIP parsing needed streaming decompression caps across all entries regardless of file extension, plus JSZip stream handling fixes. | High | Fixed | Added 25 MB archive limit, 4,000-entry cap, path traversal rejection (`..`, leading slashes, null bytes), and 50 MB cumulative inflated byte stream enforcement across every archive entry. |
| Unbounded HTTP Response Buffering | `lib/engines/http-client.ts` | 40 | Target fetches buffered entire responses with `arrayBuffer()`, allowing oversized targets to inflate process memory. | Medium | Fixed | Replaced with streaming `readBoundedResponse()` cancelling upstream reads past 2 MB. |
| Regular Expression Backtracking Protection | `lib/security/regex.ts`, `lib/engines/web-studio.ts`, `lib/engines/templates.ts`, `lib/engines/secrets.ts` | 1 | User-supplied regexes in Intruder, Templates, and Secrets Scanner could trigger catastrophic backtracking on crafted inputs. | Medium | Fixed | Added `compileSafeRegex()` and `safeRegexTest()` rejecting nested quantifiers, patterns over 256 characters, and inputs beyond 64 KB. |
| Login & Setup Rate Limiting | `app/api/auth/login/route.ts`, `app/api/auth/setup/route.ts` | 17 | Authentication and initial bootstrap endpoints lacked sliding-window brute-force throttling. | Medium | Fixed | Added per-IP and per-account sliding-window rate limits returning HTTP `429` with `Retry-After`. |
| Session Lifecycle & Storage Hygiene | `lib/auth.ts` | 58 | Login created new sessions without sweeping expired tokens or bounding active sessions per account, and trusted unvalidated IP headers. | Medium | Fixed | Validated `getClientIp()` with `net.isIP()`, purged expired tokens, capped active sessions at 10 per user, and added `revokeAllSessionsForUser()`. |
| Concurrent Scan & Timeout Controls | `lib/platform/jobs.ts` | 12 | Unlimited concurrent active scans and missing per-scan timeout watchdogs could exhaust sockets and memory. | Medium | Fixed | Enforced `MAX_CONCURRENT_SCANS = 8`, 90-second abort watchdogs, abort propagation across active engines, and timer cleanup in `finally`. |
| TCP Probe Timer & Host Header Cleanup | `lib/engines/network.ts` | 77 | TCP banner timer leaked if a socket closed early, and raw host strings needed CRLF sanitization before header construction. | Low | Fixed | Cleared `bannerTimer` inside `finish()`, scrubbed CR/LF/spaces in HTTP banner host headers, and capped TCP workers to 4. |
| Tamper-Evident Audit Logging | `lib/platform/jobs.ts`, `lib/db/migrations.ts` | 309 | Audit log rows lacked cryptographic chaining to detect post-hoc row alteration or deletion. | Medium | Fixed | Added `prev_hash` and `entry_hash` SHA-256 chaining in SQLite plus `verifyAuditLogChain()`. |
| SQLite Crash Recovery & Encrypted Backups | `lib/db/index.ts`, `app/api/admin/backup/route.ts`, `lib/db/secure-backup.ts` | 228 | Leftover `running`/`queued` jobs remained stuck after process restarts and database downloads lacked encryption and isolated recovery verification. | High | Partial | Added `busy_timeout = 5000`, `recoverOrphanedScans()`, authenticated versioned AES-256-GCM backup artifacts, and an isolated restore-verification endpoint. Production database replacement restore, independent two-person approval, persistent backup retention, and secure erasure guarantees remain unimplemented. |
| Public Error & Header Hardening | `lib/security/errors.ts`, `next.config.ts`, `app/api/health/route.ts` | 1 | Raw engine catch blocks could expose file paths or internal database details, and API responses lacked hardening headers. | Medium | Fixed | Added `toSafePublicError()` across engine routes, unauthenticated minimal `/api/health`, `nosniff`, and `Cache-Control: no-store` on `/api/*`. |
| Web Proxy HTTP/CONNECT Scope & TLS Policy | `lib/engines/proxy-server.ts`, `app/api/engines/web/proxy/route.ts` | 220 | Live proxy listener required strict SSRF confinement, non-HTTP loopback port blocking, and RBAC-protected CA management. | High | Fixed | Confined loopback HTTP/HTTPS proxy requests to `/api/fixtures/*`, blocked non-HTTP service ports on `CONNECT`, and restricted CA regeneration to `admin`. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| Passwords & Session Storage | `lib/auth.ts`, `components/awm-api.ts` | Passwords use random 16-byte salts with `crypto.scryptSync` and timing-safe comparison; session tokens are SHA-256 hashed in SQLite and kept in JS memory on the client. |
| SQLite Database Queries | `lib/db/index.ts`, `lib/platform/jobs.ts` | All queries use bound prepared statements with `node:sqlite` WAL mode and `foreign_keys = ON`. |
| Role-Based Access Control | `lib/auth.ts`, `app/api/admin/*`, `app/api/engines/web/proxy/route.ts` | Every protected endpoint enforces `requireAuth()` with explicit minimum role (`viewer`, `analyst`, `lead_analyst`, `admin`). |
| Secret Masking & Redaction | `lib/engines/secrets.ts`, `lib/logger.ts` | Detected credentials are always masked (`AKIA•••••••`) before persistence or API response; structured logs redact secret keys recursively. |
| AI Isolation | `lib/ai/intelligence.ts` | System A scanning and findings persistence operate independently when `GEMINI_API_KEY` is absent or System B providers are disabled. |
| Dependency Audit (`bun audit`) | `package.json`, `bun.lock` | Checked lockfile via `bun audit`: 9 transitive advisories reported inside build/CLI tooling (`postcss`, `minimatch`, `glob`, `uuid`, `@opentelemetry/core`), none in System A native engine packages; `Status: Needs Follow-Up` for upstream CLI/CSS toolchain upgrades. |

---

## PoC Verification

### Obfuscated Loopback / Cloud Metadata Target Filtering
#### Summary
| Field | Value |
|---|---|
| Issue Type | Outbound Request Scope & Address Filtering |
| Impact | High |
| Affected File | `lib/security/scope.ts:49` |
| Test Scenario | Submitted `http://0x7f000001:3005/api/admin/users`, `http://2130706433:3005/api/admin/users`, `http://[::ffff:169.254.169.254]/`, `http://127.0.0.1:6379/`, and `https://evil.com/api/fixtures/site` to `/api/engines/web` (`repeater`) and the live proxy listener. |

#### How It Was Fixed
`normalizeIpLiteral()` decodes hex, octal, decimal integer, and IPv4-mapped IPv6 forms into canonical dotted-quad addresses, `isLocalFixtureUrl()` requires both loopback host/active port AND the `/api/fixtures` path prefix, and `validateResolvedAddressSafety()` inspects resolved DNS A/AAAA records before outbound connections open.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Test payload arrives at `POST /api/engines/web` (`app/api/engines/web/route.ts:71`) | Enters `runRepeaterRequest()` |
| 2 | `validateExecutionScope()` calls `validateUrlSafety()` and `isLocalFixtureUrl()` (`lib/security/scope.ts:130,322`) | Canonicalizes hex/integer/IPv6 notation; rejects metadata and non-fixture paths |
| 3 | Final HTTP status returned to caller (`tests/verify-phase2.mjs`) | **Handled Safely (HTTP 400 / Proxy 403)** |

#### Conclusion
**Fix Verified** - Obfuscated loopback, private-range, and cloud metadata addresses cannot bypass asset scope or proxy SSRF restrictions.

### Cross-Engine Human Approval Boundary
#### Summary
| Field | Value |
|---|---|
| Issue Type | Engine-Scoped Authorization Isolation |
| Impact | High |
| Affected File | `lib/security/scope.ts:400` |
| Test Scenario | Approved only `web_studio` on `asset-local-fixture`, then triggered active `POST /api/engines/sqli` on the same asset, and submitted a custom template in `/api/engines/templates` targeting `http://169.254.169.254/latest/meta-data/`. |

#### How It Was Fixed
Approval queries filter simultaneously on `asset_id = ? AND engine_id = ? AND status = 'approved'`, and `runTemplateScanner()` re-runs `validateExecutionScope()` on each resolved per-template URL prior to HTTP execution.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Request reaches `runSafeSqliAssessment()` (`lib/engines/sqli.ts`) with only `web_studio` approved | Calls `validateExecutionScope({ engineId: 'sqli', requiresActiveApproval: true })` |
| 2 | Approval lookup checks `asset_id` AND `engine_id = 'sqli'` (`lib/security/scope.ts:403`) | No matching active approval for `sqli` |
| 3 | Request rejected (`tests/verify-phase2.mjs`) | **Handled Safely (HTTP 400)** |

#### Conclusion
**Fix Verified** - Active scan approvals are strictly isolated per asset and per engine, and custom templates cannot pivot out of scope.

### Archive Path Traversal & ZIP Bomb Decompression Cap
#### Summary
| Field | Value |
|---|---|
| Issue Type | Archive Extraction & Resource Decompression Limits |
| Impact | High |
| Affected File | `lib/engines/mobile.ts:88` |
| Test Scenario | Uploaded a synthetic ZIP containing `../../etc/passwd`, and a compressed 6-file archive (`assets/pad_0..5.bin`) expanding to 54 MB, to `POST /api/engines/mobile`. |

#### How It Was Fixed
All ZIP entry names are checked against traversal sequences (`..`, leading `/` or `\`, null bytes) before reading, declared uncompressed totals are summed across all entries, and `readBoundedZipEntry()` stream-counts every non-directory entry (regardless of file extension) using Node stream events, aborting as soon as cumulative inflated bytes cross 50 MB.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Multipart or Base64 APK payload enters `POST /api/engines/mobile` (`app/api/engines/mobile/route.ts`) | Size pre-checked at 25 MB |
| 2 | `runMobileApkAnalysis()` validates filenames, declared entry sums, and stream-inflated bytes (`lib/engines/mobile.ts:102`) | Rejects traversal names and >50 MB uncompressed totals |
| 3 | Scan aborted and public error returned (`tests/verify-phase2.mjs`) | **Handled Safely (HTTP 400)** |

#### Conclusion
**Fix Verified** - Malformed archive filenames and high-ratio compressed payloads are rejected cleanly without exhausting memory or disk.

### Authentication Rate Limiting & Regular Expression Safety
#### Summary
| Field | Value |
|---|---|
| Issue Type | Brute-Force Throttling & Pattern Backtracking Guard |
| Impact | Medium |
| Affected File | `app/api/auth/login/route.ts:20`, `lib/security/regex.ts:1` |
| Test Scenario | Issued 16 rapid failed login attempts to `POST /api/auth/login`, and submitted nested quantifier `(a+)+$` to `/api/engines/secrets` and `/api/engines/templates`. |

#### How It Was Fixed
Login and setup endpoints apply bounded sliding-window rate limiting per IP and account returning HTTP `429` + `Retry-After`, and `compileSafeRegex()` rejects nested quantifiers and excessive pattern/input lengths before compilation.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Burst requests hit `POST /api/auth/login`; regex hits `compileSafeRegex()` | Rate limiter tracks attempts; regex validator inspects quantifiers |
| 2 | Threshold exceeded / nested quantifier detected | Requests short-circuit before scrypt hashing or backtracking |
| 3 | Verified responses (`tests/verify-phase2.mjs`) | **Handled Safely (HTTP 429 + Retry-After / HTTP 400)** |

#### Conclusion
**Fix Verified** - Authentication brute-force bursts are throttled and unsafe regular expressions are blocked prior to execution.
