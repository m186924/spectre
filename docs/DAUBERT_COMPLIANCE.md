# SPECTRE Daubert Compliance Technical Specification

## Legal Framework

This document establishes the technical basis for admissibility of digital
evidence collected by SPECTRE under:

- **Daubert v. Merrell Dow Pharmaceuticals, Inc.**, 509 U.S. 579 (1993)
- **Federal Rules of Evidence 901(b)(9)** — Authentication of process/system
- **Federal Rules of Evidence 702** — Expert testimony reliability
- **Lorraine v. Markel American Insurance Co.**, 241 F.R.D. 534 (D. Md. 2007)

---

## 1. Methodology: Testable and Tested

### Capture Methodology

SPECTRE employs a deterministic, reproducible capture pipeline:

1. **Trigger**: Page navigation event (passive) or manual operator action
2. **HTTP Interception**: Full request/response headers captured via WebExtension API
3. **Content Capture**: Page body (HTML), DOM snapshot, MHTML archive
4. **Visual Capture**: Full-page screenshot (PNG, lossless)
5. **Archival**: WARC format (ISO 28500:2017) — industry standard for web archiving
6. **Hashing**: Immediate dual SHA-256 + SHA-512 computation on raw content
7. **Logging**: Hash-chained audit log entry with operator, timestamp, environment
8. **Storage**: SQLite relational database with referential integrity
9. **Export**: Cryptographically verified package transfer to isolated storage VM

### Testability

- The capture pipeline is deterministic: given the same input URL and page content,
  the same WARC, DOM snapshot, and content hashes will be produced.
- The hash chain is independently verifiable using standard Unix tools
  (`sha256sum`, `sha512sum`) — no proprietary software required.
- Each evidence export includes a self-contained `verify.sh` script that
  opposing counsel can execute on any Linux system.

### Known Error Rate

- **Hash collision probability (SHA-256)**: ~1 in 2^128 (effectively zero)
- **False capture rate**: 0% — SPECTRE only captures pages actually visited;
  it does not synthesize or modify content.
- **Clock accuracy**: Dependent on VM system clock; UTC timestamps used
  throughout to eliminate timezone ambiguity.

---

## 2. Integrity Verification: Dual-Hash Architecture

### At Point of Capture

Every evidence artifact receives two independent cryptographic hashes:

| Algorithm | Standard | Digest Size | Purpose |
|-----------|----------|-------------|---------|
| SHA-256   | FIPS 180-4, NIST | 256 bits | Primary integrity verification |
| SHA-512   | FIPS 180-4, NIST | 512 bits | Secondary/cross-validation |

Both algorithms are NIST-approved and widely accepted in federal courts.
Dual hashing provides defense-in-depth: even a theoretical weakness in one
algorithm would not compromise evidence verified by both.

### Hash Chain (Audit Log)

The audit log implements a hash chain analogous to blockchain technology:

```
Entry[0]:
  previous_hash: "GENESIS"
  entry_hash: SHA-256(Entry[0] fields + "GENESIS")

Entry[1]:
  previous_hash: Entry[0].entry_hash
  entry_hash: SHA-256(Entry[1] fields + Entry[0].entry_hash)

Entry[N]:
  previous_hash: Entry[N-1].entry_hash
  entry_hash: SHA-256(Entry[N] fields + Entry[N-1].entry_hash)
```

**Tamper-evidence property**: Modifying any entry (even a single character)
invalidates its hash, which breaks the chain for ALL subsequent entries.
Inserting or deleting entries is similarly detectable.

### Transfer Integrity

Evidence packages are hashed:
- Before transfer (sending VM)
- After receipt (sys-evi receiving VM)

Both hashes are logged independently in separate audit trails. Cross-referencing
confirms no modification during qrexec transport.

---

## 3. Chain of Custody

### Audit Log Fields (per entry)

| Field | Description | Example |
|-------|-------------|---------|
| `entry_num` | Sequential counter (gap = deletion) | 47 |
| `timestamp` | UTC ISO 8601 with milliseconds | 2026-03-24T14:32:07.419Z |
| `event_type` | Standardized event classification | EVIDENCE_CAPTURED |
| `operator` | Name of human operator | Ethan Whitaker |
| `operator_id` | Badge/credential identifier | EW-001 |
| `vm_name` | QubesOS VM where event occurred | work-osint |
| `evidence_id` | UUID linking to evidence record | a1b2c3d4-... |
| `details` | Event-specific structured data | {url, sha256, method, ...} |
| `previous_hash` | SHA-256 of the prior entry | 7f3a9b... |
| `entry_hash` | SHA-256 of this complete entry | 2e8c4d... |

### Event Types (complete taxonomy)

| Event | When Logged |
|-------|-------------|
| `SYSTEM_INITIALIZED` | First run / fresh install |
| `DAEMON_START` | Daemon process starts (includes config hash) |
| `DAEMON_STOP` | Graceful shutdown |
| `CASE_CREATED` | New investigation case opened |
| `CASE_ACTIVATED` | Operator switches active case |
| `EVIDENCE_CAPTURED` | Web page / content captured |
| `SCREENSHOT_CAPTURED` | Standalone screenshot taken |
| `EVIDENCE_EXPORT` | Package prepared for transport |
| `EXPORT_CONFIRMED` | Package delivered to sys-evi |
| `EXPORT_FAILED` | Transport failure (evidence retained) |

### Cross-VM Chain Continuity

The chain of custody spans VM boundaries:

1. **Investigation VM** logs `EVIDENCE_CAPTURED` → `EVIDENCE_EXPORT`
2. **qrexec transport** (Qubes kernel-mediated, policy-controlled)
3. **sys-evi** logs receipt in `receipt-log.jsonl` with source VM, package hash

Both logs are independently verifiable and cross-referenceable by export_id.

---

## 4. Evidence Packaging

### WARC Format (ISO 28500:2017)

Web ARChive format preserves the complete HTTP transaction:

- Full HTTP request headers (method, URL, user-agent, cookies)
- Full HTTP response headers (status, content-type, server, cache directives)
- Complete response body (HTML, images, scripts — exactly as received)
- WARC metadata (capture tool, timestamp, record ID)

WARC is the format used by the Library of Congress, Internet Archive, and
national libraries worldwide. It is an ISO standard and can be read by
numerous open-source tools (warcio, WARC-to-anything converters, replay tools).

### Forensic Export Package

Each export to sys-evi contains:

```
spectre-export-{id}.tar.gz
├── manifest.json           # Complete evidence inventory with hashes
├── verify.sh               # Self-contained verification script
├── {evidence-id}.warc.gz   # Web archive
├── {evidence-id}.png       # Screenshot
├── {evidence-id}.dom.html  # DOM snapshot
└── {evidence-id}.mhtml     # MHTML archive (if available)
```

The `verify.sh` script is a standalone bash script that:
- Requires only `sha256sum` and `sha512sum` (standard Unix utilities)
- Checks every file against the manifest hashes
- Reports PASS/FAIL per file with color-coded output
- Requires NO installation of SPECTRE or any proprietary tool

This satisfies FRE 901(b)(9) — the process can be shown to produce
accurate results through independent verification.

---

## 5. Environmental Documentation

### Per-Capture Metadata

Each evidence record documents the capture environment:

| Field | Purpose |
|-------|---------|
| `vm_name` | Identifies which compartmentalized VM performed the capture |
| `browser` | Firefox, Tor Browser, Chromium |
| `network_path` | "tor" or "clearnet" — distinguishes anonymized vs direct access |
| `user_agent` | Browser identification string |
| `referrer` | How the operator arrived at the page |
| `content_type` | MIME type of captured content |
| `response_code` | HTTP status code |
| `capture_method` | "browser_extension_passive" or "browser_extension_manual" |

### Tool Provenance

Every `DAEMON_START` audit entry records:
- SPECTRE version number
- SHA-256 hash of the active configuration file
- Operator identity

This enables reconstructing the exact tool state for any capture.

---

## 6. Expert Testimony Support

When presenting SPECTRE-captured evidence, the following can be demonstrated:

1. **The tool's methodology is established**: Web archiving via WARC (ISO 28500),
   cryptographic hashing via SHA-256/SHA-512 (FIPS 180-4), chain-of-custody
   via hash-chained audit logs — all well-established computer science principles.

2. **The tool has been tested**: Hash verification scripts are embedded in every
   export package. The audit chain can be verified with standard Unix commands.

3. **The error rate is known and acceptable**: SHA-256 collision probability is
   astronomically low (~10^-38). The tool captures exactly what the browser
   receives — no interpretation, modification, or synthesis.

4. **The tool is subject to standards**: WARC (ISO 28500), SHA-2 (FIPS 180-4),
   UTC timestamps (ISO 8601).

5. **The methodology has been accepted**: WARC archiving is used by the Library
   of Congress, national libraries, and Internet Archive. Cryptographic hashing
   is universally accepted for digital evidence integrity.

---

## 7. Comparison to Established Tools

| Feature | Hunchly | Paliscope | SPECTRE |
|---------|---------|-----------|---------|
| Passive web capture | ✓ | Partial | ✓ |
| Hash at capture | ✓ | ✓ | ✓ (dual SHA-256 + SHA-512) |
| Chain of custody log | ✓ | ✓ | ✓ (hash-chained, tamper-evident) |
| WARC archival | ✗ | ✗ | ✓ (ISO 28500) |
| Screenshot capture | ✓ | ✓ | ✓ |
| HTTP header preservation | Partial | ✗ | ✓ (full req + resp) |
| DOM snapshot | ✗ | ✗ | ✓ |
| Tor Browser support | Limited | ✗ | ✓ (native) |
| QubesOS compartmentalization | ✗ | ✗ | ✓ (purpose-built) |
| Air-gapped evidence storage | ✗ | ✗ | ✓ (sys-evi, no network) |
| Independent verification tool | ✗ | ✗ | ✓ (verify.sh in every package) |
| Open-source verification | ✗ | ✗ | ✓ (standard Unix tools only) |
