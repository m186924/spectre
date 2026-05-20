#!/bin/bash
# SPECTRE Evidence Backup — External Media Sync
# ================================================
#
# Syncs the evidence vault to any removable storage device:
# USB drives, SATA/eSATA, SD cards, NVMe enclosures, etc.
#
# Usage:
#   ./evidence_backup.sh                      # Use default mount point
#   ./evidence_backup.sh /mnt/evidence-media  # Specify mount point
#   ./evidence_backup.sh --verify             # Verify last backup integrity
#
# In QubesOS, attach the block device from sys-usb to the vault VM:
#   qvm-block attach <vault-vm> sys-usb:sda1
#
# Prerequisites:
#   - Device formatted as ext4, LUKS+ext4, or exFAT
#   - Mount point created: sudo mkdir -p /mnt/evidence-media
#   - rsync installed in vault VM template

set -euo pipefail

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

EVIDENCE_VAULT="${HOME}/evidence-vault"
BACKUP_LOG="${EVIDENCE_VAULT}/backup-log.jsonl"
DEFAULT_MOUNT="/mnt/evidence-media"
BACKUP_DEST_DIR="spectre-evidence"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
DATE_STAMP=$(date -u +"%Y%m%d-%H%M%S")

# ---------------------------------------------------------------------------
# Functions
# ---------------------------------------------------------------------------

log_backup() {
    local status="$1"
    local details="$2"
    local mount="$3"
    local file_count="$4"
    local size="$5"

    cat >> "${BACKUP_LOG}" <<EOF
{"timestamp":"${TIMESTAMP}","status":"${status}","mount_point":"${mount}","details":"${details}","file_count":${file_count},"total_size":"${size}","backup_id":"backup-${DATE_STAMP}"}
EOF
}

verify_backup() {
    local mount="$1"
    local dest="${mount}/${BACKUP_DEST_DIR}"

    echo "Verifying backup integrity at ${dest}..."

    if [ ! -d "${dest}" ]; then
        echo "ERROR: Backup directory not found at ${dest}"
        exit 1
    fi

    # Compare file counts
    local src_count=$(find "${EVIDENCE_VAULT}" -type f | wc -l)
    local dst_count=$(find "${dest}" -type f | wc -l)

    echo "Source files: ${src_count}"
    echo "Backup files: ${dst_count}"

    # Spot-check hashes on recent files
    local checked=0
    local passed=0
    local failed=0

    echo "Spot-checking recent file hashes..."
    while IFS= read -r src_file; do
        local rel_path="${src_file#${EVIDENCE_VAULT}/}"
        local dst_file="${dest}/${rel_path}"

        if [ -f "${dst_file}" ]; then
            local src_hash=$(sha256sum "${src_file}" | awk '{print $1}')
            local dst_hash=$(sha256sum "${dst_file}" | awk '{print $1}')

            if [ "${src_hash}" = "${dst_hash}" ]; then
                passed=$((passed + 1))
            else
                echo "  MISMATCH: ${rel_path}"
                echo "    Source:  ${src_hash:0:16}..."
                echo "    Backup:  ${dst_hash:0:16}..."
                failed=$((failed + 1))
            fi
        else
            echo "  MISSING: ${rel_path}"
            failed=$((failed + 1))
        fi

        checked=$((checked + 1))
        [ ${checked} -ge 50 ] && break
    done < <(find "${EVIDENCE_VAULT}" -type f -newer "${EVIDENCE_VAULT}" -mtime -7 2>/dev/null | head -50)

    echo ""
    echo "Verification complete: ${passed} passed, ${failed} failed (${checked} checked)"

    if [ ${failed} -gt 0 ]; then
        echo "WARNING: Some files did not verify — re-run backup"
        return 1
    else
        echo "All checked files verified"
        return 0
    fi
}

# ---------------------------------------------------------------------------
# Argument Parsing
# ---------------------------------------------------------------------------

MOUNT_POINT="${1:-${DEFAULT_MOUNT}}"
VERIFY_ONLY=false

if [ "${MOUNT_POINT}" = "--verify" ]; then
    VERIFY_ONLY=true
    MOUNT_POINT="${2:-${DEFAULT_MOUNT}}"
fi

# ---------------------------------------------------------------------------
# Verify-only mode
# ---------------------------------------------------------------------------

if [ "${VERIFY_ONLY}" = true ]; then
    verify_backup "${MOUNT_POINT}"
    exit $?
fi

# ---------------------------------------------------------------------------
# Pre-flight Checks
# ---------------------------------------------------------------------------

echo "============================================="
echo "SPECTRE Evidence Backup to External Media"
echo "============================================="
echo "Timestamp:    ${TIMESTAMP}"
echo "Source:       ${EVIDENCE_VAULT}"
echo "Destination:  ${MOUNT_POINT}/${BACKUP_DEST_DIR}"
echo ""

# Check source exists
if [ ! -d "${EVIDENCE_VAULT}" ]; then
    echo "ERROR: Evidence vault not found at ${EVIDENCE_VAULT}"
    exit 1
fi

# Check mount point
if [ ! -d "${MOUNT_POINT}" ]; then
    echo "ERROR: Mount point ${MOUNT_POINT} does not exist"
    echo ""
    echo "To mount the device in vault VM:"
    echo "  1. In dom0: qvm-block attach <vault-vm> sys-usb:sdX"
    echo "  2. In vault VM: sudo mount /dev/xvdi1 ${MOUNT_POINT}"
    exit 1
fi

# Check if actually mounted (not just an empty directory)
if ! mountpoint -q "${MOUNT_POINT}" 2>/dev/null; then
    # Check if there's content (might be a non-mountpoint dir in testing)
    if [ ! -w "${MOUNT_POINT}" ]; then
        echo "WARNING: ${MOUNT_POINT} doesn't appear to be a mounted device"
        echo "Proceeding anyway (may be a test directory)..."
    fi
fi

# Check available space
VAULT_SIZE=$(du -sb "${EVIDENCE_VAULT}" | awk '{print $1}')
VAULT_SIZE_MB=$((VAULT_SIZE / 1024 / 1024))

if command -v df &>/dev/null; then
    AVAIL_KB=$(df "${MOUNT_POINT}" --output=avail | tail -1 | tr -d ' ')
    AVAIL_MB=$((AVAIL_KB / 1024))
    echo "Vault size:   ${VAULT_SIZE_MB} MB"
    echo "Device available: ${AVAIL_MB} MB"

    if [ ${VAULT_SIZE_MB} -gt ${AVAIL_MB} ]; then
        echo "ERROR: Insufficient space on device"
        exit 1
    fi
fi

echo ""

# ---------------------------------------------------------------------------
# Backup via rsync
# ---------------------------------------------------------------------------

DEST="${MOUNT_POINT}/${BACKUP_DEST_DIR}"
mkdir -p "${DEST}"

echo "Starting rsync..."

rsync -av \
    --checksum \
    --delete \
    --progress \
    --stats \
    "${EVIDENCE_VAULT}/" \
    "${DEST}/" \
    2>&1 | tee "/tmp/spectre-backup-${DATE_STAMP}.log"

RSYNC_EXIT=$?

# ---------------------------------------------------------------------------
# Post-Backup
# ---------------------------------------------------------------------------

FILE_COUNT=$(find "${DEST}" -type f | wc -l)
BACKUP_SIZE=$(du -sh "${DEST}" | awk '{print $1}')

if [ ${RSYNC_EXIT} -eq 0 ]; then
    echo ""
    echo "============================================="
    echo "Backup COMPLETE"
    echo "  Files:  ${FILE_COUNT}"
    echo "  Size:   ${BACKUP_SIZE}"
    echo "  Dest:   ${DEST}"
    echo "============================================="

    log_backup "SUCCESS" "rsync completed" "${MOUNT_POINT}" "${FILE_COUNT}" "${BACKUP_SIZE}"

    # Run verification
    echo ""
    verify_backup "${MOUNT_POINT}"
else
    echo ""
    echo "============================================="
    echo "Backup FAILED (rsync exit code: ${RSYNC_EXIT})"
    echo "============================================="

    log_backup "FAILED" "rsync exit ${RSYNC_EXIT}" "${MOUNT_POINT}" "0" "0"
    exit 1
fi

# Write a backup marker file
cat > "${DEST}/.last-backup" <<EOF
{
    "timestamp": "${TIMESTAMP}",
    "source_vm": "vault",
    "file_count": ${FILE_COUNT},
    "size": "${BACKUP_SIZE}",
    "vault_path": "${EVIDENCE_VAULT}",
    "rsync_exit": ${RSYNC_EXIT}
}
EOF

echo ""
echo "Safe to detach device when ready."
echo "  In vault VM: sudo umount ${MOUNT_POINT}"
echo "  In dom0:    qvm-block detach <vault-vm>"
