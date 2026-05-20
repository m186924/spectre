#!/bin/bash
# ============================================================================
# SPECTRE Evidence Package — Independent Validator
# ============================================================================
#
# This script validates the integrity of a SPECTRE forensic evidence package
# WITHOUT requiring installation of SPECTRE or any proprietary software.
#
# Requirements: bash, sha256sum, sha512sum, tar, python3 (standard on any Linux)
#
# Usage:
#   ./validate_package.sh <package.tar.gz>
#   ./validate_package.sh spectre-export-a1b2c3d4.tar.gz
#
# This script can be provided to opposing counsel, judges, or expert witnesses
# for independent evidence verification per FRE 901(b)(9).
# ============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'
BOLD='\033[1m'

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0

pass() { echo -e "${GREEN}[PASS]${NC} $1"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { echo -e "${RED}[FAIL]${NC} $1"; FAIL_COUNT=$((FAIL_COUNT + 1)); }
warn() { echo -e "${YELLOW}[WARN]${NC} $1"; WARN_COUNT=$((WARN_COUNT + 1)); }
info() { echo -e "${CYAN}[INFO]${NC} $1"; }

# ---------------------------------------------------------------------------
# Argument check
# ---------------------------------------------------------------------------

if [ $# -lt 1 ]; then
    echo "Usage: $0 <evidence-package.tar.gz>"
    echo ""
    echo "Validates the integrity of a SPECTRE forensic evidence package."
    echo "No SPECTRE installation required."
    exit 1
fi

PACKAGE="$1"

if [ ! -f "${PACKAGE}" ]; then
    fail "Package not found: ${PACKAGE}"
    exit 1
fi

echo ""
echo -e "${BOLD}============================================================${NC}"
echo -e "${BOLD}  SPECTRE Evidence Package — Independent Validation${NC}"
echo -e "${BOLD}============================================================${NC}"
echo ""
echo "  Package:    ${PACKAGE}"
echo "  Validator:  $(basename "$0") v1.0"
echo "  Date:       $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
echo "  System:     $(uname -a)"
echo ""

# ---------------------------------------------------------------------------
# Step 1: Verify package integrity
# ---------------------------------------------------------------------------

echo -e "${BOLD}── Step 1: Package Integrity ─────────────────────────────${NC}"

PKG_SHA256=$(sha256sum "${PACKAGE}" | awk '{print $1}')
PKG_SHA512=$(sha512sum "${PACKAGE}" | awk '{print $1}')
PKG_SIZE=$(stat -c%s "${PACKAGE}" 2>/dev/null || stat -f%z "${PACKAGE}" 2>/dev/null)

info "Package SHA-256: ${PKG_SHA256}"
info "Package SHA-512: ${PKG_SHA512}"
info "Package size:    ${PKG_SIZE} bytes"
pass "Package file accessible and hashable"
echo ""

# ---------------------------------------------------------------------------
# Step 2: Extract package
# ---------------------------------------------------------------------------

echo -e "${BOLD}── Step 2: Package Extraction ────────────────────────────${NC}"

WORK_DIR=$(mktemp -d)
trap "rm -rf ${WORK_DIR}" EXIT

if tar -xzf "${PACKAGE}" -C "${WORK_DIR}" 2>/dev/null; then
    pass "Package extracted successfully"
else
    fail "Package extraction failed — may be corrupted"
    exit 1
fi

# Find the export directory
EXPORT_DIR=$(find "${WORK_DIR}" -mindepth 1 -maxdepth 1 -type d | head -1)
if [ -z "${EXPORT_DIR}" ]; then
    EXPORT_DIR="${WORK_DIR}"
fi

FILE_COUNT=$(find "${EXPORT_DIR}" -type f | wc -l)
info "Files in package: ${FILE_COUNT}"
echo ""

# ---------------------------------------------------------------------------
# Step 3: Locate and parse manifest
# ---------------------------------------------------------------------------

echo -e "${BOLD}── Step 3: Manifest Validation ───────────────────────────${NC}"

MANIFEST=$(find "${EXPORT_DIR}" -name "manifest.json" -type f | head -1)

if [ -z "${MANIFEST}" ]; then
    fail "No manifest.json found in package"
    echo "  A valid SPECTRE package must contain a manifest.json"
    exit 1
fi

pass "Manifest found: $(basename ${MANIFEST})"

# Parse manifest
EXPORT_ID=$(python3 -c "
import json
with open('${MANIFEST}') as f:
    m = json.load(f)
print(m.get('export_id', 'MISSING'))
")

EXPORT_TIME=$(python3 -c "
import json
with open('${MANIFEST}') as f:
    m = json.load(f)
print(m.get('export_time', 'MISSING'))
")

EVIDENCE_COUNT=$(python3 -c "
import json
with open('${MANIFEST}') as f:
    m = json.load(f)
print(m.get('evidence_count', 0))
")

TOOL_VERSION=$(python3 -c "
import json
with open('${MANIFEST}') as f:
    m = json.load(f)
print(m.get('tool_version', 'UNKNOWN'))
")

SOURCE_VM=$(python3 -c "
import json
with open('${MANIFEST}') as f:
    m = json.load(f)
print(m.get('source_vm', 'UNKNOWN'))
")

info "Export ID:       ${EXPORT_ID}"
info "Export Time:     ${EXPORT_TIME}"
info "Evidence Count:  ${EVIDENCE_COUNT}"
info "Tool Version:    ${TOOL_VERSION}"
info "Source VM:       ${SOURCE_VM}"

if [ "${EXPORT_ID}" = "MISSING" ]; then
    fail "Manifest missing export_id"
else
    pass "Manifest contains valid export_id"
fi

if [ "${EXPORT_TIME}" = "MISSING" ]; then
    fail "Manifest missing export_time"
else
    pass "Manifest contains valid export_time"
fi
echo ""

# ---------------------------------------------------------------------------
# Step 4: Verify evidence file hashes
# ---------------------------------------------------------------------------

echo -e "${BOLD}── Step 4: Evidence File Hash Verification ───────────────${NC}"

python3 << 'PYEOF' - "${MANIFEST}" "${EXPORT_DIR}"
import json
import hashlib
import sys
import os

manifest_path = sys.argv[1]
export_dir = sys.argv[2]

with open(manifest_path) as f:
    manifest = json.load(f)

total = 0
passed = 0
failed = 0
missing = 0

for item in manifest.get("items", []):
    eid = item.get("evidence_id", "unknown")[:12]

    for finfo in item.get("files", []):
        filename = finfo.get("filename", "")
        expected_sha256 = finfo.get("sha256", "")
        expected_sha512 = finfo.get("sha512", "")
        total += 1

        # Find the file
        filepath = None
        for root, dirs, files in os.walk(export_dir):
            if filename in files:
                filepath = os.path.join(root, filename)
                break

        if not filepath or not os.path.exists(filepath):
            print(f"\033[0;31m[FAIL]\033[0m {filename} — FILE MISSING")
            missing += 1
            continue

        # Compute hashes
        sha256 = hashlib.sha256()
        sha512 = hashlib.sha512()
        with open(filepath, 'rb') as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                sha256.update(chunk)
                sha512.update(chunk)

        actual_sha256 = sha256.hexdigest()
        actual_sha512 = sha512.hexdigest()

        sha256_ok = actual_sha256 == expected_sha256
        sha512_ok = actual_sha512 == expected_sha512

        if sha256_ok and sha512_ok:
            print(f"\033[0;32m[PASS]\033[0m {filename}")
            print(f"       SHA-256: {actual_sha256[:32]}...")
            passed += 1
        else:
            print(f"\033[0;31m[FAIL]\033[0m {filename}")
            if not sha256_ok:
                print(f"       SHA-256 EXPECTED: {expected_sha256[:32]}...")
                print(f"       SHA-256 ACTUAL:   {actual_sha256[:32]}...")
            if not sha512_ok:
                print(f"       SHA-512 EXPECTED: {expected_sha512[:32]}...")
                print(f"       SHA-512 ACTUAL:   {actual_sha512[:32]}...")
            failed += 1

print()
print(f"Files checked: {total}")
print(f"Passed: {passed}")
print(f"Failed: {failed}")
print(f"Missing: {missing}")

# Exit code for the bash script to read
sys.exit(0 if (failed == 0 and missing == 0) else 1)
PYEOF

HASH_RESULT=$?

if [ ${HASH_RESULT} -eq 0 ]; then
    pass "All evidence file hashes verified"
else
    fail "One or more evidence files failed hash verification"
fi
echo ""

# ---------------------------------------------------------------------------
# Step 5: Check for embedded verification script
# ---------------------------------------------------------------------------

echo -e "${BOLD}── Step 5: Embedded Verification Script ──────────────────${NC}"

VERIFY_SCRIPT=$(find "${EXPORT_DIR}" -name "verify.sh" -type f | head -1)

if [ -n "${VERIFY_SCRIPT}" ]; then
    pass "Embedded verify.sh found"
    if [ -x "${VERIFY_SCRIPT}" ]; then
        pass "verify.sh is executable"
    else
        warn "verify.sh is not executable (chmod +x needed)"
    fi
else
    warn "No embedded verify.sh — package may be from an older version"
fi
echo ""

# ---------------------------------------------------------------------------
# Step 6: Evidence content summary
# ---------------------------------------------------------------------------

echo -e "${BOLD}── Step 6: Evidence Content Summary ──────────────────────${NC}"

WARC_COUNT=$(find "${EXPORT_DIR}" -name "*.warc*" -type f | wc -l)
PNG_COUNT=$(find "${EXPORT_DIR}" -name "*.png" -type f | wc -l)
DOM_COUNT=$(find "${EXPORT_DIR}" -name "*.dom.html" -type f | wc -l)
MHTML_COUNT=$(find "${EXPORT_DIR}" -name "*.mhtml" -type f | wc -l)

info "WARC archives:   ${WARC_COUNT}"
info "Screenshots:     ${PNG_COUNT}"
info "DOM snapshots:   ${DOM_COUNT}"
info "MHTML archives:  ${MHTML_COUNT}"
echo ""

# ---------------------------------------------------------------------------
# Final Summary
# ---------------------------------------------------------------------------

echo -e "${BOLD}============================================================${NC}"
echo -e "${BOLD}  Validation Summary${NC}"
echo -e "${BOLD}============================================================${NC}"
echo ""
echo -e "  Passed:   ${GREEN}${PASS_COUNT}${NC}"
echo -e "  Failed:   ${RED}${FAIL_COUNT}${NC}"
echo -e "  Warnings: ${YELLOW}${WARN_COUNT}${NC}"
echo ""

if [ ${FAIL_COUNT} -eq 0 ]; then
    echo -e "  ${GREEN}${BOLD}OVERALL: EVIDENCE PACKAGE INTEGRITY VERIFIED${NC}"
    echo ""
    echo "  All evidence files match their recorded cryptographic hashes."
    echo "  The package structure is consistent with SPECTRE forensic output."
    echo ""
    echo "  This validation was performed using standard system tools"
    echo "  (sha256sum, sha512sum, python3) without SPECTRE software."
    exit 0
else
    echo -e "  ${RED}${BOLD}OVERALL: EVIDENCE INTEGRITY CHECK FAILED${NC}"
    echo ""
    echo "  One or more evidence files did not match expected hashes."
    echo "  This may indicate tampering, corruption, or incomplete transfer."
    exit 1
fi
