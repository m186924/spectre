#!/bin/bash
# SPECTRE DispVM Auto-Initializer
# ==================================
# One-command setup for disposable VMs. Designed to run at DispVM boot
# via autostart or called manually. Initializes the evidence store,
# prompts for or inherits a case ID, starts the daemon in immediate
# export mode, and launches the tray.
#
# Usage:
#   spectre-dispvm-init                        # Interactive: prompts for case ID
#   spectre-dispvm-init --case CASE-001        # Non-interactive: use this case
#   spectre-dispvm-init --case CASE-001 --join # Join existing case (no create)
#   SPECTRE_CASE=CASE-001 spectre-dispvm-init  # Via environment variable
#
# Install as autostart in DispVM template:
#   cp spectre-dispvm-init.desktop ~/.config/autostart/

set -euo pipefail

SPECTRE_DIR="${HOME}/spectre"
CONFIG="${SPECTRE_DIR}/daemon/config-dispvm.yaml"
SOCKET_PATH="/tmp/spectre-native.sock"

# ---------------------------------------------------------------------------
# Parse Arguments
# ---------------------------------------------------------------------------

CASE_ID="${SPECTRE_CASE:-}"
JOIN_ONLY=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --case)
            CASE_ID="$2"
            shift 2
            ;;
        --join)
            JOIN_ONLY=true
            shift
            ;;
        --help|-h)
            echo "SPECTRE DispVM Auto-Init"
            echo ""
            echo "Usage:"
            echo "  $0                        Interactive (prompts for case)"
            echo "  $0 --case CASE-001        Use specified case"
            echo "  $0 --case CASE-001 --join Join existing case, don't create"
            echo "  SPECTRE_CASE=X $0         Case via environment"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

# ---------------------------------------------------------------------------
# Pre-flight
# ---------------------------------------------------------------------------

if [ ! -d "${SPECTRE_DIR}" ]; then
    echo "[SPECTRE] Error: SPECTRE not installed at ${SPECTRE_DIR}"
    echo "  Run install.sh first, or copy spectre/ into this DispVM template."
    exit 1
fi

if [ ! -f "${CONFIG}" ]; then
    echo "[SPECTRE] Error: DispVM config not found at ${CONFIG}"
    echo "  Expected: daemon/config-dispvm.yaml"
    exit 1
fi

echo "============================================="
echo "SPECTRE — DispVM Auto-Init"
echo "============================================="
echo "  VM:     $(hostname)"
echo "  Config: ${CONFIG} (immediate export mode)"
echo "  Time:   $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
echo ""

# ---------------------------------------------------------------------------
# Step 1: Initialize evidence store
# ---------------------------------------------------------------------------

echo "[1/4] Initializing evidence store..."
mkdir -p "${SPECTRE_DIR}/evidence"/{warc,screenshots,exports}
python3 "${SPECTRE_DIR}/daemon/spectred.py" --init --config "${CONFIG}" 2>/dev/null
echo "  Done."

# ---------------------------------------------------------------------------
# Step 2: Start daemon
# ---------------------------------------------------------------------------

echo "[2/4] Starting daemon..."
python3 "${SPECTRE_DIR}/daemon/spectred.py" --config "${CONFIG}" &
DAEMON_PID=$!
disown $DAEMON_PID

# Wait for socket
for i in $(seq 1 10); do
    [ -S "${SOCKET_PATH}" ] && break
    sleep 0.5
done

if [ ! -S "${SOCKET_PATH}" ]; then
    echo "  Error: Daemon failed to start (no socket after 5s)"
    exit 1
fi
echo "  Daemon PID: ${DAEMON_PID}"

# ---------------------------------------------------------------------------
# Step 3: Set case
# ---------------------------------------------------------------------------

# Prompt if no case provided
if [ -z "${CASE_ID}" ]; then
    echo ""
    echo "  No case ID provided."
    echo "  Enter the case ID for this investigation session."
    echo "  (All evidence captured in this DispVM will be tagged with this ID.)"
    echo ""
    read -p "  Case ID: " CASE_ID

    if [ -z "${CASE_ID}" ]; then
        CASE_ID="DISPVM-$(hostname)-$(date -u +%Y%m%d%H%M)"
        echo "  Auto-generated: ${CASE_ID}"
    fi
fi

echo "[3/4] Setting case: ${CASE_ID}"

if [ "${JOIN_ONLY}" = true ]; then
    MSG_TYPE="set_case"
else
    MSG_TYPE="create_case"
fi

python3 -c "
import socket, struct, json
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect('${SOCKET_PATH}')
m = json.dumps({
    'type': '${MSG_TYPE}',
    'case_id': '${CASE_ID}',
    'case_name': '${CASE_ID} — DispVM $(hostname)',
}).encode()
s.sendall(struct.pack('<I', len(m)))
s.sendall(m)
r = s.recv(4)
l = struct.unpack('<I', r)[0]
resp = json.loads(s.recv(l))
print(f'  {resp}')
s.close()
"

# ---------------------------------------------------------------------------
# Step 4: Start tray (if display available)
# ---------------------------------------------------------------------------

echo "[4/4] Starting tray applet..."
if [ -n "${DISPLAY:-}" ]; then
    python3 "${SPECTRE_DIR}/tray/spectre_tray.py" &
    disown
    echo "  Tray started."
else
    echo "  No display — tray skipped (daemon running headless)."
fi

echo ""
echo "============================================="
echo "SPECTRE DispVM Ready"
echo "============================================="
echo "  Case:     ${CASE_ID}"
echo "  Mode:     IMMEDIATE export (every capture → vault)"
echo "  Daemon:   PID ${DAEMON_PID}"
echo "  Vault:    $(grep target_vm ${CONFIG} | awk '{print $2}' | tr -d '\"')"
echo ""
echo "  Evidence will auto-export before this VM is destroyed."
echo "  To force export now:  spectre-export"
echo "============================================="
