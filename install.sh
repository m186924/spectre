#!/bin/bash
# SPECTRE Installer — Investigation VM Setup
# =============================================
#
# Detects all installed browsers and registers SPECTRE for each.
# Supports: Firefox, Firefox ESR, Tor Browser, Chromium, Brave
#
# QubesOS templates: Fedora, Debian, Whonix, Kali, BlackArch
#
# Prerequisites (install in template VM first):
#   sudo apt install python3-pyqt5 python3-cryptography scrot sqlite3
#   pip3 install warcio pyyaml  (optional but recommended)

set -euo pipefail

SPECTRE_DIR="${HOME}/spectre"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
FOUND_BROWSERS=0

echo "============================================="
echo "SPECTRE Installer"
echo "============================================="
echo ""

# ---------------------------------------------------------------------------
# 1. Copy SPECTRE to home directory
# ---------------------------------------------------------------------------

echo "[1/7] Installing SPECTRE to ${SPECTRE_DIR}..."
mkdir -p "${SPECTRE_DIR}"
cp -r "${SCRIPT_DIR}/daemon" "${SPECTRE_DIR}/"
cp -r "${SCRIPT_DIR}/tray" "${SPECTRE_DIR}/"
cp -r "${SCRIPT_DIR}/extension" "${SPECTRE_DIR}/"

# ---------------------------------------------------------------------------
# 2. Initialize evidence directories
# ---------------------------------------------------------------------------

echo "[2/7] Initializing evidence store..."
mkdir -p "${SPECTRE_DIR}/evidence"/{warc,screenshots,exports}
python3 "${SPECTRE_DIR}/daemon/spectred.py" --init --config "${SPECTRE_DIR}/daemon/config.yaml"

# ---------------------------------------------------------------------------
# 3. Create native host launcher
# ---------------------------------------------------------------------------

echo "[3/7] Creating native messaging host launcher..."

HOST_PATH=""

# Try /usr/local/bin first, fall back to ~/.local/bin
if [ -w /usr/local/bin ] 2>/dev/null; then
    HOST_PATH="/usr/local/bin/spectre-native-host"
else
    mkdir -p "${HOME}/.local/bin"
    HOST_PATH="${HOME}/.local/bin/spectre-native-host"
fi

cat > "${HOST_PATH}" << 'HOSTEOF'
#!/bin/bash
exec python3 "${HOME}/spectre/daemon/spectred.py" --native-host
HOSTEOF
chmod +x "${HOST_PATH}"

echo "  Launcher: ${HOST_PATH}"

# ---------------------------------------------------------------------------
# 4. Detect browsers and register native messaging hosts
# ---------------------------------------------------------------------------

echo "[4/7] Detecting browsers..."

# ---- Helper: Register for a Firefox-family browser ----
register_firefox() {
    local name="$1"
    local nm_dir="$2"

    mkdir -p "${nm_dir}"
    cat > "${nm_dir}/spectre_native_host.json" << EOF
{
  "name": "spectre_native_host",
  "description": "SPECTRE Evidence Capture daemon bridge",
  "path": "${HOST_PATH}",
  "type": "stdio",
  "allowed_extensions": [
    "spectre-capture@investigator.local"
  ]
}
EOF
    echo "  ✓ ${name}"
    echo "    Manifest: manifest.json (Manifest V2)"
    echo "    NM host:  ${nm_dir}/spectre_native_host.json"
    FOUND_BROWSERS=$((FOUND_BROWSERS + 1))
}

# ---- Helper: Register for a Chromium-family browser ----
register_chromium() {
    local name="$1"
    local nm_dir="$2"

    mkdir -p "${nm_dir}"
    # Chromium uses allowed_origins with the extension ID.
    # For unpacked extensions, the ID is computed from the path.
    # We use a wildcard-friendly approach: the user updates this after loading.
    cat > "${nm_dir}/spectre_native_host.json" << EOF
{
  "name": "spectre_native_host",
  "description": "SPECTRE Evidence Capture daemon bridge",
  "path": "${HOST_PATH}",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://*/*"
  ]
}
EOF
    echo "  ✓ ${name}"
    echo "    Manifest: manifest-chromium.json (Manifest V3)"
    echo "    NM host:  ${nm_dir}/spectre_native_host.json"
    FOUND_BROWSERS=$((FOUND_BROWSERS + 1))
}

echo ""

# ---- Firefox (Fedora, Debian, Kali) ----
if command -v firefox &>/dev/null || command -v firefox-esr &>/dev/null; then
    register_firefox "Firefox / Firefox ESR" \
        "${HOME}/.mozilla/native-messaging-hosts"
fi

# ---- Tor Browser (Whonix, manual installs) ----
for TB_DIR in \
    "${HOME}/tor-browser" \
    "${HOME}/.tb/tor-browser" \
    "${HOME}/.local/share/torbrowser/tbb" \
    "/opt/tor-browser" \
    "/usr/share/tor-browser" \
    "${HOME}/.tor-browser"; do

    if [ -d "${TB_DIR}" ]; then
        # Standard Tor Browser path structure
        TB_NM="${TB_DIR}/Browser/TorBrowser/Data/Browser/.mozilla/native-messaging-hosts"
        # Some installs flatten the path
        TB_NM_ALT="${TB_DIR}/Browser/.mozilla/native-messaging-hosts"

        if [ -d "$(dirname "${TB_NM}")" ] 2>/dev/null; then
            register_firefox "Tor Browser (${TB_DIR})" "${TB_NM}"
        elif [ -d "$(dirname "${TB_NM_ALT}")" ] 2>/dev/null; then
            register_firefox "Tor Browser (${TB_DIR})" "${TB_NM_ALT}"
        else
            # Create the deepest path that exists
            register_firefox "Tor Browser (${TB_DIR})" "${TB_NM}"
        fi
        break  # Only register once even if multiple paths exist
    fi
done

# Whonix-specific: Tor Browser Launcher path
if [ -f "/usr/share/applications/janondisttorbrowser.desktop" ]; then
    WHONIX_TB="${HOME}/.tb/tor-browser/Browser/TorBrowser/Data/Browser/.mozilla/native-messaging-hosts"
    if [ ! -f "${WHONIX_TB}/spectre_native_host.json" ]; then
        register_firefox "Tor Browser (Whonix)" "${WHONIX_TB}"
    fi
fi

# ---- Chromium (BlackArch, Debian, manual installs) ----
if command -v chromium &>/dev/null || command -v chromium-browser &>/dev/null; then
    register_chromium "Chromium" \
        "${HOME}/.config/chromium/NativeMessagingHosts"
fi

# ---- Google Chrome (if present) ----
if command -v google-chrome &>/dev/null || command -v google-chrome-stable &>/dev/null; then
    register_chromium "Google Chrome" \
        "${HOME}/.config/google-chrome/NativeMessagingHosts"
fi

# ---- Brave (manual installs, some BlackArch setups) ----
if command -v brave &>/dev/null || command -v brave-browser &>/dev/null; then
    register_chromium "Brave" \
        "${HOME}/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"
fi

echo ""

if [ "${FOUND_BROWSERS}" -eq 0 ]; then
    echo "  ⚠ No supported browsers detected."
    echo "    Install Firefox, Chromium, or Brave and re-run this script."
    echo "    Or manually register the native messaging host."
fi

echo "  Browsers registered: ${FOUND_BROWSERS}"

# ---------------------------------------------------------------------------
# 5. Setup autostart
# ---------------------------------------------------------------------------

echo ""
echo "[5/7] Setting up autostart..."

AUTOSTART_DIR="${HOME}/.config/autostart"
mkdir -p "${AUTOSTART_DIR}"

cat > "${AUTOSTART_DIR}/spectre-daemon.desktop" << EOF
[Desktop Entry]
Type=Application
Name=SPECTRE Daemon
Exec=python3 ${SPECTRE_DIR}/daemon/spectred.py --config ${SPECTRE_DIR}/daemon/config.yaml
Hidden=false
NoDisplay=true
X-GNOME-Autostart-enabled=true
Comment=SPECTRE Evidence Capture Daemon
EOF

cat > "${AUTOSTART_DIR}/spectre-tray.desktop" << EOF
[Desktop Entry]
Type=Application
Name=SPECTRE Tray
Exec=bash -c "sleep 3 && python3 ${SPECTRE_DIR}/tray/spectre_tray.py"
Hidden=false
NoDisplay=false
X-GNOME-Autostart-enabled=true
Comment=SPECTRE Evidence Capture System Tray
EOF

# ---------------------------------------------------------------------------
# 6. Create convenience scripts
# ---------------------------------------------------------------------------

echo "[6/7] Creating convenience scripts..."

mkdir -p "${HOME}/.local/bin"

cat > "${HOME}/.local/bin/spectre-start" << EOF
#!/bin/bash
echo "Starting SPECTRE daemon..."
python3 ${SPECTRE_DIR}/daemon/spectred.py --config ${SPECTRE_DIR}/daemon/config.yaml &
sleep 2
echo "Starting SPECTRE tray..."
python3 ${SPECTRE_DIR}/tray/spectre_tray.py &
echo "SPECTRE running."
EOF
chmod +x "${HOME}/.local/bin/spectre-start"

cat > "${HOME}/.local/bin/spectre-stop" << EOF
#!/bin/bash
echo "Stopping SPECTRE..."
pkill -f "spectred.py" 2>/dev/null || true
pkill -f "spectre_tray.py" 2>/dev/null || true
echo "SPECTRE stopped."
EOF
chmod +x "${HOME}/.local/bin/spectre-stop"

cat > "${HOME}/.local/bin/spectre-status" << EOF
#!/bin/bash
python3 ${SPECTRE_DIR}/daemon/spectred.py --config ${SPECTRE_DIR}/daemon/config.yaml --stats
EOF
chmod +x "${HOME}/.local/bin/spectre-status"

cat > "${HOME}/.local/bin/spectre-export" << EOF
#!/bin/bash
python3 ${SPECTRE_DIR}/daemon/spectred.py --config ${SPECTRE_DIR}/daemon/config.yaml --export
EOF
chmod +x "${HOME}/.local/bin/spectre-export"

cat > "${HOME}/.local/bin/spectre-verify" << EOF
#!/bin/bash
python3 ${SPECTRE_DIR}/daemon/spectred.py --config ${SPECTRE_DIR}/daemon/config.yaml --verify
EOF
chmod +x "${HOME}/.local/bin/spectre-verify"

cat > "${HOME}/.local/bin/spectre-setup" << EOF
#!/bin/bash
python3 ${SPECTRE_DIR}/../qubes-evidence-capture/setup/spectre_setup.py "\$@"
EOF
chmod +x "${HOME}/.local/bin/spectre-setup"

cat > "${HOME}/.local/bin/spectre-cjis-assess" << EOF
#!/bin/bash
cd ${SPECTRE_DIR}/..
python3 -c "
import sys, yaml
sys.path.insert(0, 'qubes-evidence-capture')
from compliance.cjis import CJISComplianceManager
with open('qubes-evidence-capture/daemon/config.yaml') as f:
    config = yaml.safe_load(f)
cjis = CJISComplianceManager(config, 'qubes-evidence-capture')
fmt = 'json' if '--json' in sys.argv else 'text'
print(cjis.generate_report(fmt))
" "\$@"
EOF
chmod +x "${HOME}/.local/bin/spectre-cjis-assess"

cat > "${HOME}/.local/bin/spectre-dispvm-init" << EOF
#!/bin/bash
bash ${SPECTRE_DIR}/daemon/spectre-dispvm-init.sh "\$@"
EOF
chmod +x "${HOME}/.local/bin/spectre-dispvm-init"

# ---------------------------------------------------------------------------
# 7. Print instructions
# ---------------------------------------------------------------------------

echo "[7/7] Installation complete!"
echo ""
echo "============================================="
echo "SPECTRE Installed Successfully"
echo "============================================="
echo ""
echo "Quick start:"
echo "  spectre-start        Start daemon + tray"
echo "  spectre-stop         Stop all SPECTRE processes"
echo "  spectre-status       Show capture statistics"
echo "  spectre-export       Force export to vault"
echo "  spectre-verify       Verify audit chain integrity"
echo "  spectre-setup        Re-run configuration wizard"
echo "  spectre-cjis-assess  Run CJIS compliance self-assessment"
echo "  spectre-dispvm-init  Auto-init for disposable VMs"
echo ""
echo "─── Browser Extension ───────────────────────"
echo ""

# Print browser-specific load instructions
if command -v firefox &>/dev/null || command -v firefox-esr &>/dev/null; then
    echo "  Firefox / Firefox ESR:"
    echo "    1. Open about:debugging#/runtime/this-firefox"
    echo "    2. Click 'Load Temporary Add-on'"
    echo "    3. Select: ${SPECTRE_DIR}/extension/manifest.json"
    echo ""
    echo "    For permanent install:"
    echo "      cd ${SPECTRE_DIR}/extension"
    echo "      zip -r spectre-firefox.xpi manifest.json background.js \\"
    echo "        content.js popup.html popup.js icons/"
    echo "      # Install via about:addons"
    echo ""
fi

# Check for Tor Browser
for TB_DIR in "${HOME}/tor-browser" "${HOME}/.tb/tor-browser" "/opt/tor-browser"; do
    if [ -d "${TB_DIR}" ]; then
        echo "  Tor Browser:"
        echo "    1. Open about:debugging#/runtime/this-firefox"
        echo "    2. Load: ${SPECTRE_DIR}/extension/manifest.json"
        echo "    NOTE: Uses same Manifest V2 as Firefox."
        echo ""
        break
    fi
done

if command -v chromium &>/dev/null || command -v chromium-browser &>/dev/null; then
    echo "  Chromium:"
    echo "    1. Open chrome://extensions"
    echo "    2. Enable 'Developer mode'"
    echo "    3. Click 'Load unpacked'"
    echo "    4. Select: ${SPECTRE_DIR}/extension/"
    echo "       (uses manifest-chromium.json — rename to manifest.json first,"
    echo "        or copy it over the existing manifest.json)"
    echo ""
    echo "    To switch manifest for Chromium:"
    echo "      cd ${SPECTRE_DIR}/extension"
    echo "      cp manifest.json manifest-firefox.json"
    echo "      cp manifest-chromium.json manifest.json"
    echo ""
fi

if command -v brave &>/dev/null || command -v brave-browser &>/dev/null; then
    echo "  Brave:"
    echo "    1. Open brave://extensions"
    echo "    2. Enable 'Developer mode'"
    echo "    3. Load unpacked: ${SPECTRE_DIR}/extension/"
    echo "       (same Chromium manifest — see instructions above)"
    echo ""
fi

echo "─── dom0 Setup ────────────────────────────"
echo ""
echo "  sudo cp qrexec/50-spectre-evidence.policy /etc/qubes/policy.d/"
echo ""
echo "  Or use the helper script in dom0:"
echo "    bash setup/dom0-install-policy.sh <policy-file>"
echo ""
echo "─── Vault VM Setup ─────────────────────────"
echo ""
echo "  Copy qrexec/qubes.EvidenceExport to vault template:"
echo "    /etc/qubes-rpc/qubes.EvidenceExport"
echo "    chmod +x /etc/qubes-rpc/qubes.EvidenceExport"
echo ""
echo "============================================="
