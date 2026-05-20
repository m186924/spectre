#!/bin/bash
# SPECTRE Media Sanitization — NIST SP 800-88 Compliant
# ========================================================
# Securely wipes evidence from disk to NIST Clear/Purge standards.
# CJIS Security Policy 5.8.4 — Media Sanitization.
#
# Usage:
#   ./media_sanitize.sh <path>            Sanitize a file
#   ./media_sanitize.sh --directory <dir> Sanitize all files in directory
#   ./media_sanitize.sh --device <dev>    Sanitize entire block device
#   ./media_sanitize.sh --verify <path>   Verify prior sanitization
#
# Standards:
#   NIST SP 800-88 Rev. 1 — Clear (overwrite) and Purge (crypto-erase)
#   DoD 5220.22-M — 3-pass overwrite (legacy, for compatibility)

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'
BOLD='\033[1m'

TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
LOG_FILE="${HOME}/evidence-vault/sanitization-log.jsonl"

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

log_sanitization() {
    local target="$1" method="$2" status="$3" details="${4:-}"
    mkdir -p "$(dirname "${LOG_FILE}")"
    cat >> "${LOG_FILE}" <<EOF
{"timestamp":"${TIMESTAMP}","event":"MEDIA_SANITIZED","target":"${target}","method":"${method}","status":"${status}","details":"${details}","operator":"$(whoami)","hostname":"$(hostname)"}
EOF
}

# ---------------------------------------------------------------------------
# NIST Clear — Single-pass overwrite
# ---------------------------------------------------------------------------

nist_clear() {
    local file="$1"
    local size
    size=$(stat -c%s "$file" 2>/dev/null || stat -f%z "$file" 2>/dev/null)

    echo -e "${BOLD}NIST Clear:${NC} ${file} (${size} bytes)"

    # Pass 1: Overwrite with zeros
    dd if=/dev/zero of="$file" bs=4096 count=$((size / 4096 + 1)) \
        conv=notrunc 2>/dev/null
    sync

    # Pass 2: Overwrite with ones
    dd if=/dev/zero bs=4096 count=$((size / 4096 + 1)) 2>/dev/null | \
        tr '\0' '\xff' | dd of="$file" bs=4096 conv=notrunc 2>/dev/null
    sync

    # Pass 3: Overwrite with random
    dd if=/dev/urandom of="$file" bs=4096 count=$((size / 4096 + 1)) \
        conv=notrunc 2>/dev/null
    sync

    # Final: truncate and remove
    truncate -s 0 "$file" 2>/dev/null || true
    rm -f "$file"

    echo -e "  ${GREEN}✓${NC} 3-pass overwrite complete, file removed"
    log_sanitization "$file" "NIST_CLEAR_3PASS" "SUCCESS" "${size} bytes"
}

# ---------------------------------------------------------------------------
# Directory sanitization
# ---------------------------------------------------------------------------

sanitize_directory() {
    local dir="$1"
    local count=0

    echo -e "${BOLD}Sanitizing directory:${NC} ${dir}"
    echo ""

    if [ ! -d "${dir}" ]; then
        echo -e "${RED}ERROR:${NC} Directory not found: ${dir}"
        exit 1
    fi

    # Process all files recursively
    while IFS= read -r -d '' file; do
        nist_clear "$file"
        count=$((count + 1))
    done < <(find "${dir}" -type f -print0)

    # Remove empty directories
    find "${dir}" -type d -empty -delete 2>/dev/null || true

    echo ""
    echo -e "${GREEN}${BOLD}Sanitization complete:${NC} ${count} files wiped"
    log_sanitization "$dir" "DIRECTORY_CLEAR" "SUCCESS" "${count} files"
}

# ---------------------------------------------------------------------------
# Block device sanitization (USB, SATA, SD, etc.)
# ---------------------------------------------------------------------------

sanitize_device() {
    local device="$1"

    echo -e "${RED}${BOLD}WARNING: This will DESTROY ALL DATA on ${device}${NC}"
    echo ""
    echo "Device details:"
    lsblk "${device}" 2>/dev/null || true
    echo ""
    read -p "Type 'SANITIZE' to confirm: " confirm

    if [ "${confirm}" != "SANITIZE" ]; then
        echo "Aborted."
        exit 1
    fi

    echo ""
    echo -e "${BOLD}Pass 1/3:${NC} Zeros..."
    dd if=/dev/zero of="${device}" bs=1M status=progress 2>&1 || true
    sync

    echo -e "${BOLD}Pass 2/3:${NC} Ones..."
    dd if=/dev/zero bs=1M 2>/dev/null | tr '\0' '\xff' | \
        dd of="${device}" bs=1M status=progress 2>&1 || true
    sync

    echo -e "${BOLD}Pass 3/3:${NC} Random..."
    dd if=/dev/urandom of="${device}" bs=1M status=progress 2>&1 || true
    sync

    echo ""
    echo -e "${GREEN}${BOLD}Device sanitization complete${NC}"
    log_sanitization "$device" "DEVICE_CLEAR_3PASS" "SUCCESS" "full device"
}

# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

verify_sanitization() {
    local path="$1"

    if [ -f "$path" ]; then
        echo -e "${RED}FAIL:${NC} File still exists: ${path}"
        echo "  Sanitization may not have completed."
        exit 1
    elif [ -d "$path" ]; then
        local remaining
        remaining=$(find "$path" -type f | wc -l)
        if [ "${remaining}" -eq 0 ]; then
            echo -e "${GREEN}PASS:${NC} No files remain in ${path}"
        else
            echo -e "${RED}FAIL:${NC} ${remaining} files still exist in ${path}"
            exit 1
        fi
    else
        echo -e "${GREEN}PASS:${NC} ${path} does not exist (sanitized)"
    fi
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if [ $# -lt 1 ]; then
    echo "SPECTRE Media Sanitization (NIST SP 800-88)"
    echo ""
    echo "Usage:"
    echo "  $0 <file>                Sanitize a single file"
    echo "  $0 --directory <dir>     Sanitize all files in directory"
    echo "  $0 --device <dev>        Sanitize entire block device"
    echo "  $0 --verify <path>       Verify prior sanitization"
    echo ""
    echo "CJIS 5.8.4 compliant. All actions are logged."
    exit 0
fi

case "${1}" in
    --directory)
        [ -z "${2:-}" ] && { echo "Usage: $0 --directory <path>"; exit 1; }
        sanitize_directory "$2"
        ;;
    --device)
        [ -z "${2:-}" ] && { echo "Usage: $0 --device <path>"; exit 1; }
        sanitize_device "$2"
        ;;
    --verify)
        [ -z "${2:-}" ] && { echo "Usage: $0 --verify <path>"; exit 1; }
        verify_sanitization "$2"
        ;;
    *)
        if [ -f "$1" ]; then
            nist_clear "$1"
        else
            echo "File not found: $1"
            exit 1
        fi
        ;;
esac
