# SPECTRE v1.1.0 — Install, Setup & Validation Guide

**QubesOS Forensic Evidence Capture Platform**
**Daubert + CJIS Compliant**

---

## Part 1 — QubesOS Environment Preparation

### 1.1 VM Topology

You need at minimum two VMs. Names are yours to choose (configured in the setup wizard).

```
dom0                         (policy only — never runs SPECTRE)
├── investigation VM(s)      (any template: Fedora, Debian, Whonix, Kali, BlackArch)
│   ├── spectred daemon
│   ├── browser extension    (Firefox, Tor Browser, Chromium, or Brave)
│   └── tray applet
└── vault VM                 (no network, receives evidence via qrexec)
    ├── qrexec receiver
    ├── evidence backup script
    └── media sanitization
```

### 1.2 Create the Vault VM

In **dom0**:
```bash
qvm-create vault-evi --class AppVM --template debian-12-minimal --label purple
qvm-prefs vault-evi netvm ''
```

Verify isolation:
```bash
qvm-prefs vault-evi netvm        # → (none)
qvm-prefs vault-evi provides_network  # → False
```

### 1.3 Template Prerequisites

**Investigation VM template** (Fedora, Debian, Kali, or BlackArch):
```bash
sudo apt install python3-pyqt5 python3-cryptography python3-warcio \
                 scrot sqlite3 rsync uuid-runtime python3-yaml
# or on Fedora:
sudo dnf install python3-qt5 python3-cryptography python3-warcio \
                 scrot sqlite rsync python3-pyyaml
```

**Vault VM template** (minimal — no GUI needed):
```bash
sudo apt install python3 sqlite3 rsync uuid-runtime coreutils
```

---

## Part 2 — Setup Wizard

### 2.1 Launch the Wizard

```bash
cd ~/spectre/qubes-evidence-capture
python3 setup/spectre_setup.py        # GUI mode (PyQt5)
python3 setup/spectre_setup.py --cli  # Terminal mode (no PyQt5)
```

### 2.2 Wizard Pages (GUI)

| Page | What You Configure |
|------|--------------------|
| 1. Welcome | Shows QubesOS detection, VM name |
| 2. Operator | Full name, badge/operator ID, organization, classification |
| 3. Topology | Investigation VMs (add/remove), vault VM name, DispVM toggle, policy mode (allow/ask), tag mode |
| 4. Storage | Install directory, evidence root, removable media mount point |
| 5. Capture | Passive mode, WARC, screenshot, MHTML, DOM toggles; export mode (batch/immediate), batch interval |
| 6. CJIS | Enable/disable CJIS mode, authentication, encryption at rest, session timeout |
| 7. Review | Full summary → click "Generate Files" |

### 2.3 Verify Generated Files

After the wizard completes:
```bash
# All five files should exist
ls -la daemon/config.yaml daemon/config-dispvm.yaml \
       qrexec/50-spectre-evidence.policy \
       setup/dom0-install-policy.sh setup/deployment.conf
```

**Spot-check config.yaml:**
```bash
grep "target_vm:" daemon/config.yaml
# → target_vm: "vault-evi"  (or whatever you named it)

grep "name:" daemon/config.yaml | head -1
# → name: "Your Name"

grep "enabled:" daemon/config.yaml | tail -1
# → enabled: true/false  (CJIS setting)
```

**Spot-check qrexec policy:**
```bash
cat qrexec/50-spectre-evidence.policy
# Should list your investigation VMs → your vault VM
```

### 2.4 CLI Mode Test

```bash
python3 setup/spectre_setup.py --cli
# Walk through all prompts
# Verify same files are generated
```

---

## Part 3 — Installation

### 3.1 Run the Installer

In each **investigation VM**:
```bash
cd ~/spectre/qubes-evidence-capture
bash install.sh
```

**Expected output includes:**
```
[1/7] Installing SPECTRE to /home/user/spectre...
[2/7] Initializing evidence store...
[3/7] Creating native messaging host launcher...
[4/7] Detecting browsers...
  ✓ Firefox / Firefox ESR
  ✓ Tor Browser (/home/user/.tb/tor-browser)
  Browsers registered: 2
[5/7] Setting up autostart...
[6/7] Creating convenience scripts...
[7/7] Installation complete!
```

### 3.2 Verify Installation Artifacts

```bash
# Evidence directory structure
ls ~/spectre/evidence/
# → spectre.db  audit.jsonl  warc/  screenshots/  exports/

# Convenience commands
which spectre-start spectre-stop spectre-status spectre-export \
      spectre-verify spectre-setup spectre-cjis-assess

# Native messaging host
cat ~/.mozilla/native-messaging-hosts/spectre_native_host.json

# Autostart entries
ls ~/.config/autostart/spectre-*.desktop
```

### 3.3 Browser-Specific Verification

**Firefox / Firefox ESR** (Fedora, Debian, Kali):
```bash
ls ~/.mozilla/native-messaging-hosts/spectre_native_host.json
# Should exist with path to spectre-native-host
```

**Tor Browser** (Whonix):
```bash
find ~/.tb -name "spectre_native_host.json" 2>/dev/null
# Should find the NM host manifest
```

**Chromium** (BlackArch):
```bash
ls ~/.config/chromium/NativeMessagingHosts/spectre_native_host.json
# Should exist with chrome-extension:// allowed_origins
```

**Brave** (if installed):
```bash
ls ~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/spectre_native_host.json
```

### 3.4 Install in dom0

```bash
# Copy policy from an investigation VM:
qvm-run --pass-io <inv-vm> \
  'cat ~/spectre/qubes-evidence-capture/qrexec/50-spectre-evidence.policy' \
  | sudo tee /etc/qubes/policy.d/50-spectre-evidence.policy
```

### 3.5 Install in Vault VM

```bash
# Copy the receiver script to the vault VM's template or the VM itself:
sudo cp qubes.EvidenceExport /etc/qubes-rpc/qubes.EvidenceExport
sudo chmod +x /etc/qubes-rpc/qubes.EvidenceExport
```

---

## Part 4 — Daemon Tests

### 4.1 Init & Startup

```bash
cd ~/spectre
python3 daemon/spectred.py --init --operator "Your Name" --config daemon/config.yaml
# → "SPECTRE v1.1.0 initialized at ..."

python3 daemon/spectred.py --config daemon/config.yaml &
DAEMON_PID=$!
sleep 2

ls -la /tmp/spectre-native.sock    # Socket exists, user-only perms
tail -1 ~/spectre/evidence/audit.jsonl | python3 -m json.tool
# → event_type: DAEMON_START, version: 1.1.0, cjis_enabled: true/false
```

### 4.2 Status via Socket

```bash
python3 -c "
import socket, struct, json
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect('/tmp/spectre-native.sock')
m = json.dumps({'type':'get_status'}).encode()
s.sendall(struct.pack('<I',len(m))); s.sendall(m)
r = s.recv(4); l = struct.unpack('<I',r)[0]; print(json.loads(s.recv(l)))
s.close()
"
```

**Expected fields:** `daemon`, `version`, `case_id`, `case_name`, `passive_mode`, `target_vm`, `cjis_enabled`, `cjis_authenticated`, `total_captures`, `unexported`, `cases`

### 4.3 Create Case

```bash
python3 -c "
import socket, struct, json
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect('/tmp/spectre-native.sock')
m = json.dumps({'type':'create_case','case_id':'TEST-001','case_name':'Validation Test'}).encode()
s.sendall(struct.pack('<I',len(m))); s.sendall(m)
r = s.recv(4); l = struct.unpack('<I',r)[0]; print(json.loads(s.recv(l)))
s.close()
"
# → {"status":"case_created","case_id":"TEST-001"}

sqlite3 ~/spectre/evidence/spectre.db "SELECT * FROM cases;"
```

### 4.4 Simulated Page Capture

```bash
python3 -c "
import socket, struct, json, base64
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect('/tmp/spectre-native.sock')
m = json.dumps({
    'type':'capture_page',
    'url':'https://example.com/test',
    'title':'Test Page',
    'body':'<html><body>Evidence</body></html>',
    'headers':{'Content-Type':'text/html','status_line':'200 OK'},
    'screenshot':base64.b64encode(b'\\x89PNG' + b'\\x00'*50).decode(),
    'dom':'<html><body>DOM</body></html>',
    'is_tor':False,
    'browser':'Firefox',
    'user_agent':'SPECTRE-Test',
    'passive':True
}).encode()
s.sendall(struct.pack('<I',len(m))); s.sendall(m)
r = s.recv(4); l = struct.unpack('<I',r)[0]; print(json.loads(s.recv(l)))
s.close()
"
# → {"status":"captured","evidence_id":"<uuid>","sha256":"<hex>"}
```

**Verify artifacts:**
```bash
ls ~/spectre/evidence/warc/          # .warc file
ls ~/spectre/evidence/screenshots/   # .png file
ls ~/spectre/evidence/*.dom.html     # DOM snapshot
sqlite3 ~/spectre/evidence/spectre.db "SELECT evidence_id, source_url, vm_name, browser, sha256 FROM evidence;"
sqlite3 ~/spectre/evidence/spectre.db "SELECT * FROM http_headers LIMIT 5;"
```

### 4.5 CLI Tools

```bash
spectre-status   # → JSON with total_captures, unexported, cases
spectre-verify   # → Chain verification: PASS, entries checked: N
spectre-export   # → Export triggered (or "No unexported evidence")
```

### 4.6 Graceful Shutdown

```bash
kill $DAEMON_PID; sleep 2
tail -1 ~/spectre/evidence/audit.jsonl | python3 -m json.tool
# → event_type: DAEMON_STOP
ls /tmp/spectre-native.sock 2>&1   # → No such file
```

---

## Part 5 — Browser Extension Tests

### 5.1 Load in Firefox / Firefox ESR

1. `about:debugging#/runtime/this-firefox` → Load Temporary Add-on → `~/spectre/extension/manifest.json`
2. SPECTRE icon appears in toolbar
3. Console (`Ctrl+Shift+J`): `[SPECTRE] Loaded (Firefox/Tor mode)`

### 5.2 Load in Tor Browser

Same as 5.1 but in Tor Browser. Console should show `Firefox/Tor mode`.

### 5.3 Load in Chromium / Brave

1. First swap manifests:
   ```bash
   cd ~/spectre/extension
   cp manifest.json manifest-firefox.json
   cp manifest-chromium.json manifest.json
   ```
2. `chrome://extensions` → Developer Mode → Load Unpacked → select `~/spectre/extension/`
3. Console: `[SPECTRE] Loaded (Chromium mode)`

### 5.4 Passive Capture

1. Ensure daemon running, case active, capture enabled
2. Navigate to `https://example.com`
3. Badge flashes blue → count increments
4. Console: `[SPECTRE] Captured: <uuid> (sha256...)`

### 5.5 Manual Capture

Click SPECTRE icon → "Capture Page". Verify DB shows `capture_method = browser_extension_manual`.

### 5.6 Manual Screenshot

Click icon → "Screenshot Only". Verify `capture_method = manual_screenshot`.

### 5.7 Exclusion Patterns

Navigate to `about:blank`, `about:config`, `chrome://extensions`. Badge must NOT increment.

### 5.8 Tor Detection

In Tor Browser, navigate to any `.onion` site:
```bash
sqlite3 ~/spectre/evidence/spectre.db \
  "SELECT source_url, is_tor, browser, network_path FROM evidence WHERE is_tor=1;"
```

### 5.9 State Persistence (Chromium MV3)

1. In Chromium, enable capture and set a case
2. Wait 5 minutes (service worker may go idle)
3. Click icon — state should be restored from `storage.local`

### 5.10 Daemon Disconnect/Reconnect

1. `spectre-stop` → badge shows "ERR" (red)
2. `spectre-start` → badge recovers within 10 seconds

---

## Part 6 — Tray Applet Tests

### 6.1 Start

```bash
python3 tray/spectre_tray.py &
```
Green "S" icon appears in system tray.

### 6.2 Icon States

| State | Icon |
|-------|------|
| Daemon running + case active | Green "S" |
| Daemon running + no case | Amber "?" |
| Daemon not responding | Red "!" |
| Capture disabled | Gray "S" |

### 6.3 Context Menu

Right-click icon. Verify all items:
- Case header (dynamic)
- ⚡ Enable/Disable Capture
- 📸 Capture Current Window
- 📁 New Case...
- 📤 Export to `<vault-vm-name>` (dynamic, not hardcoded)
- 🔗 Verify Chain Integrity
- 📊 Statistics
- ✖ Quit

### 6.4 Dynamic Vault Name

The export menu item should display YOUR vault VM name (from config), not "sys-evi" or any hardcoded name.

### 6.5 New Case Dialog

Right-click → New Case → enter ID and name → Create. Verify notification and DB entry.

### 6.6 Desktop Screenshot

Right-click → Capture Current Window → notification "Screenshot captured" → file in `~/spectre/evidence/screenshots/`.

---

## Part 7 — Evidence Integrity

### 7.1 Dual Hashing

```bash
sqlite3 ~/spectre/evidence/spectre.db \
  "SELECT sha256, sha512 FROM evidence LIMIT 1;"
# Both must be non-empty, different lengths (64 vs 128 hex chars)
```

### 7.2 Audit Chain Verification

```bash
spectre-verify
# → Chain verification: PASS

# Tamper test
cp ~/spectre/evidence/audit.jsonl ~/spectre/evidence/audit.jsonl.bak
python3 -c "
import json
lines = open('$HOME/spectre/evidence/audit.jsonl').readlines()
if len(lines)>=2:
    e=json.loads(lines[1]); e['details']['TAMPERED']=True
    lines[1]=json.dumps(e)+'\n'
    open('$HOME/spectre/evidence/audit.jsonl','w').writelines(lines)
"
spectre-verify
# → Chain verification: FAIL

mv ~/spectre/evidence/audit.jsonl.bak ~/spectre/evidence/audit.jsonl
```

### 7.3 Audit Chain Export

```bash
python3 sys-evi/export_audit_chain.py ~/spectre/evidence/audit.jsonl
# → Full text report with [✓] on every entry

python3 sys-evi/export_audit_chain.py ~/spectre/evidence/audit.jsonl \
  --format json --output /tmp/chain.json
python3 -m json.tool /tmp/chain.json | head -10
# → "chain_intact": true
```

---

## Part 8 — Multi-VM Source Tracking

### 8.1 Export Manifest Contains Full Source Metadata

After running `spectre-export`, inspect the package:
```bash
PKG=$(ls -t ~/spectre/evidence/exports/spectre-export-*.tar.gz | head -1)
mkdir -p /tmp/exp-test && tar -xzf "$PKG" -C /tmp/exp-test
cat /tmp/exp-test/*/manifest.json | python3 -m json.tool
```

**Verify top-level fields:** `export_id`, `export_time`, `tool`, `tool_version`, `source_vm`, `target_vm`, `case_id`, `case_name`, `operator`, `operator_id`, `classification`, `evidence_count`

**Verify per-item fields:** `evidence_id`, `case_id`, `source_url`, `page_title`, `capture_time`, `capture_method`, `vm_name`, `browser`, `network_path`, `is_tor`, `sha256`, `sha512`, `file_size`, `tags`, `notes`, `files[]`

### 8.2 Vault Organizes by Case → Source VM

After qrexec transfer, check vault storage:
```bash
# In vault VM
find ~/evidence-vault/cases -type d -maxdepth 4
```

**Expected structure:**
```
evidence-vault/cases/
  CASE-SUSPECT-A/
    whonix-tor/           ← Tor captures
      2026/03/29/
        <export-uuid>/
    work-osint/           ← Firefox OSINT captures
      2026/03/29/
        <export-uuid>/
    blackarch-recon/      ← Chromium recon captures
      2026/03/29/
        <export-uuid>/
```

### 8.3 Receipt Log Includes Case + Source

```bash
tail -1 ~/evidence-vault/receipt-log.jsonl | python3 -m json.tool
# Must include: case_id, source_vm, operator, export_id
```

---

## Part 9 — CJIS Compliance Tests

> **Skip this section if** `cjis.enabled: false` in your config. These tests apply only to law enforcement / CJI deployments.

### 9.1 Enable CJIS Mode

Verify config:
```bash
grep -A 8 "^cjis:" ~/spectre/daemon/config.yaml
# enabled: true, authentication: true, encrypt_at_rest: true
```

### 9.2 Operator Registration

```bash
python3 -c "
import sys; sys.path.insert(0, '.')
from compliance.cjis import OperatorDB
db = OperatorDB('$HOME/spectre/evidence/cjis_operators.db')
db.register_operator('EW-001', 'E. Whitaker', 'MyS3cure!Pass', role='investigator')
print('Registered')
db.close()
"
```

**Passphrase complexity rejection:**
```bash
python3 -c "
import sys; sys.path.insert(0, '.')
from compliance.cjis import OperatorDB
db = OperatorDB('$HOME/spectre/evidence/cjis_operators.db')
try:
    db.register_operator('BAD-001', 'Bad User', 'weak')
except ValueError as e:
    print(f'REJECTED: {e}')
db.close()
"
# → REJECTED: Passphrase must be at least 8 characters (CJIS 5.6.2.1)
```

### 9.3 Authentication

```bash
python3 -c "
import sys; sys.path.insert(0, '.')
from compliance.cjis import OperatorDB
db = OperatorDB('$HOME/spectre/evidence/cjis_operators.db')
ok, msg = db.authenticate('EW-001', 'MyS3cure!Pass')
print(f'{ok}: {msg}')
ok2, msg2 = db.authenticate('EW-001', 'wrongpass')
print(f'{ok2}: {msg2}')
db.close()
"
# → True: Authenticated
# → False: Authentication failed (1/5)
```

### 9.4 Account Lockout (CJIS 5.6.2.1.1)

```bash
python3 -c "
import sys; sys.path.insert(0, '.')
from compliance.cjis import OperatorDB
db = OperatorDB('$HOME/spectre/evidence/cjis_operators.db')
for i in range(6):
    ok, msg = db.authenticate('EW-001', 'wrongpass')
    print(f'Attempt {i+1}: {ok} — {msg}')
db.close()
"
# Attempts 1-4: "Authentication failed (N/5)"
# Attempt 5: "Account locked after 5 failures"
# Attempt 6: "Account locked for Ns (CJIS 5.6.2.1.1)"
```

### 9.5 Session Timeout (CJIS 5.5.5)

```bash
python3 -c "
import sys, time; sys.path.insert(0, '.')
from compliance.cjis import OperatorDB, SessionManager
db = OperatorDB('$HOME/spectre/evidence/cjis_operators.db')
# Re-register to clear lockout for testing
db.register_operator('EW-001', 'E. Whitaker', 'MyS3cure!Pass')
sm = SessionManager(db, timeout=5)  # 5 second timeout for testing
sid = sm.create_session('EW-001', 'test-vm')
print(f'Session active: {sm.is_active()}')   # True
time.sleep(6)
print(f'After 6s: {sm.is_active()}')         # False (expired)
db.close()
"
```

### 9.6 CJIS Auth Gate on Daemon Messages

With CJIS authentication enabled, send a capture command WITHOUT authenticating:
```bash
python3 -c "
import socket, struct, json
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect('/tmp/spectre-native.sock')
m = json.dumps({'type':'capture_page','url':'http://test.com','body':'x'}).encode()
s.sendall(struct.pack('<I',len(m))); s.sendall(m)
r = s.recv(4); l = struct.unpack('<I',r)[0]; print(json.loads(s.recv(l)))
s.close()
"
# → {"error":"CJIS: Authentication required. Send 'authenticate' message first."}
```

Then authenticate:
```bash
python3 -c "
import socket, struct, json
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect('/tmp/spectre-native.sock')
m = json.dumps({'type':'authenticate','operator_id':'EW-001','passphrase':'MyS3cure!Pass'}).encode()
s.sendall(struct.pack('<I',len(m))); s.sendall(m)
r = s.recv(4); l = struct.unpack('<I',r)[0]; print(json.loads(s.recv(l)))
s.close()
"
# → {"status":"authenticated","message":"Authenticated","operator_id":"EW-001"}
```

### 9.7 Evidence Encryption at Rest

```bash
python3 -c "
import sys; sys.path.insert(0, '.')
from compliance.cjis import EvidenceEncryption

# Create test file
with open('/tmp/test-evidence.txt', 'w') as f:
    f.write('Sensitive evidence content')

enc = EvidenceEncryption()
enc_path = enc.encrypt_file('/tmp/test-evidence.txt', 'MyP@ss1!')
print(f'Encrypted: {enc_path}')

# Original securely deleted
import os
print(f'Original exists: {os.path.exists(\"/tmp/test-evidence.txt\")}')  # False

# Verify encrypted file has SPCE magic
with open(enc_path, 'rb') as f:
    print(f'Magic bytes: {f.read(4)}')  # b'SPCE'

# Decrypt
dec_path = enc.decrypt_file(enc_path, 'MyP@ss1!')
with open(dec_path) as f:
    print(f'Decrypted: {f.read()}')  # Original content

# Wrong passphrase
try:
    enc.decrypt_file(enc_path, 'wrong')
except ValueError as e:
    print(f'Wrong pass: {e}')
"
```

### 9.8 Configuration Baseline (CJIS 5.7)

```bash
python3 -c "
import sys; sys.path.insert(0, '.')
from compliance.cjis import OperatorDB, ConfigBaseline

db = OperatorDB('$HOME/spectre/evidence/cjis_operators.db')
cb = ConfigBaseline(db)

# Record baseline
cb.record_baseline(['$HOME/spectre/daemon/spectred.py', '$HOME/spectre/daemon/config.yaml'])
print('Baseline recorded')

# Verify clean
violations = cb.verify_baseline()
print(f'Violations: {len(violations)}')  # 0

db.close()
"
```

### 9.9 CJIS Self-Assessment

```bash
spectre-cjis-assess
# → Full text report with all 13 policy areas scored:
#   [✓] Compliant  [◐] Partial  [✗] Gap
#   COMPLIANCE SCORE: XX.X%

spectre-cjis-assess --json > /tmp/cjis-report.json
python3 -m json.tool /tmp/cjis-report.json | head -20
```

### 9.10 Security Event Logging

```bash
sqlite3 ~/spectre/evidence/cjis_operators.db \
  "SELECT timestamp, event_type, operator_id, severity FROM security_events ORDER BY timestamp DESC LIMIT 10;"
# Should show: AUTH_SUCCESS, AUTH_FAILED, SESSION_START, SESSION_EXPIRED, etc.
```

### 9.11 CJIS Tray Menu Visibility

1. Start daemon with `cjis.enabled: true`
2. Start tray: `python3 tray/spectre_tray.py &`
3. Right-click tray icon
4. Verify "🔒 CJIS Compliance" submenu appears
5. Submenu contains: Authenticate, Register Operator, Run Self-Assessment, Status line

### 9.12 CJIS Tray Login Dialog

1. Right-click tray → 🔒 CJIS Compliance → Authenticate...
2. Dialog appears with Operator ID and Passphrase fields
3. Enter valid credentials → notification "Authenticated as EW-001"
4. CJIS submenu status updates to "Status: Authenticated ✓"
5. Enter wrong password → error message in dialog, passphrase clears
6. After 5 wrong attempts → lockout message displayed

### 9.13 CJIS Tray Registration Dialog

1. Right-click tray → 🔒 CJIS Compliance → Register Operator...
2. Dialog with ID, Name, Organization, Passphrase, Confirm fields
3. Enter weak password (e.g., "abc") → error "Minimum 8 characters"
4. Enter password without special char → error about complexity
5. Enter mismatched passwords → error "do not match"
6. Enter valid registration → notification "Operator XX registered"
7. Verify in DB:
```bash
sqlite3 ~/spectre/evidence/cjis_operators.db "SELECT operator_id, name, role FROM operators;"
```

### 9.14 CJIS Tray Self-Assessment

1. Right-click tray → 🔒 CJIS Compliance → Run Self-Assessment
2. Notification appears with compliance score: "CJIS Assessment: XX.X%, Compliant: N/13, Gaps: N"

### 9.15 CJIS Menu Hidden When Disabled

1. Start daemon with `cjis.enabled: false`
2. Start tray
3. Right-click → verify 🔒 CJIS Compliance submenu is NOT visible

---

## Part 10 — Export & qrexec Transport

### 10.1 Force Export

```bash
spectre-export
# → "Exported N evidence items to <vault-vm>"
spectre-status
# → unexported: 0
```

### 10.2 Package Structure

```bash
PKG=$(ls -t ~/spectre/evidence/exports/spectre-export-*.tar.gz | head -1)
mkdir -p /tmp/pkg-test && tar -xzf "$PKG" -C /tmp/pkg-test
find /tmp/pkg-test -type f
# → manifest.json, verify.sh, *.warc, *.png, *.dom.html
```

### 10.3 Embedded verify.sh

```bash
cd /tmp/pkg-test/*/
bash verify.sh
# → ALL EVIDENCE VERIFIED
```

### 10.4 Independent Validator

```bash
bash ~/spectre/qubes-evidence-capture/sys-evi/validate_package.sh "$PKG"
# → OVERALL: EVIDENCE PACKAGE INTEGRITY VERIFIED
```

### 10.5 qrexec Transfer (Live Qubes)

```bash
cat "$PKG" | /usr/bin/qrexec-client-vm <vault-vm> qubes.EvidenceExport
```

Verify in vault:
```bash
qvm-run --pass-io <vault-vm> 'tail -1 ~/evidence-vault/receipt-log.jsonl' | python3 -m json.tool
# → status: RECEIVED, verification: PASS, case_id: TEST-001, source_vm: <your-vm>
```

---

## Part 11 — Vault Receiver Tests

### 11.1 Synthetic Package

In vault VM:
```bash
mkdir -p /tmp/test-export
cat > /tmp/test-export/manifest.json << 'EOF'
{"export_id":"synth-001","export_time":"2026-03-29T12:00:00Z","tool":"SPECTRE",
 "tool_version":"1.1.0","source_vm":"test","target_vm":"vault-evi",
 "case_id":"TEST-SYNTH","operator":"Tester","evidence_count":0,"items":[]}
EOF
echo '#!/bin/bash' > /tmp/test-export/verify.sh
echo 'exit 0' >> /tmp/test-export/verify.sh
chmod +x /tmp/test-export/verify.sh
tar -czf /tmp/synth.tar.gz -C /tmp test-export

QREXEC_REMOTE_DOMAIN="test-vm" bash /etc/qubes-rpc/qubes.EvidenceExport < /tmp/synth.tar.gz
```

Verify stored under `cases/TEST-SYNTH/test-vm/...`:
```bash
find ~/evidence-vault/cases -type d | head -10
```

### 11.2 Corrupt Package Rejection

```bash
echo "garbage" | QREXEC_REMOTE_DOMAIN="bad" bash /etc/qubes-rpc/qubes.EvidenceExport
# → ERROR: Failed to extract package
grep "FAILED" ~/evidence-vault/receipt-log.jsonl | tail -1
```

---

## Part 12 — Removable Storage Backup

### 12.1 Usage

```bash
./evidence_backup.sh                        # Default mount: /mnt/evidence-media
./evidence_backup.sh /mnt/my-drive          # Custom mount point
./evidence_backup.sh --verify               # Verify last backup
./evidence_backup.sh --verify /mnt/my-drive # Verify specific mount
```

### 12.2 Simulated Backup

```bash
mkdir -p /tmp/fake-drive
bash ~/evidence_backup.sh /tmp/fake-drive
# → rsync output, file count, backup COMPLETE
ls /tmp/fake-drive/spectre-evidence/
cat /tmp/fake-drive/spectre-evidence/.last-backup | python3 -m json.tool
tail -1 ~/evidence-vault/backup-log.jsonl | python3 -m json.tool
```

### 12.3 Real Device (QubesOS)

In dom0:
```bash
qvm-block ls sys-usb          # Identify device
qvm-block attach <vault-vm> sys-usb:sda1
```

In vault VM:
```bash
sudo mkdir -p /mnt/evidence-media
sudo mount /dev/xvdi1 /mnt/evidence-media    # Or LUKS: cryptsetup then mount
bash ~/evidence_backup.sh /mnt/evidence-media
bash ~/evidence_backup.sh --verify /mnt/evidence-media
sudo umount /mnt/evidence-media
```

In dom0:
```bash
qvm-block detach <vault-vm>
```

---

## Part 13 — Media Sanitization

### 13.1 Single File

```bash
echo "sensitive" > /tmp/wipe-test.txt
bash ~/media_sanitize.sh /tmp/wipe-test.txt
ls /tmp/wipe-test.txt 2>&1   # → No such file
```

### 13.2 Directory

```bash
mkdir -p /tmp/wipe-dir && echo "a" > /tmp/wipe-dir/a.txt && echo "b" > /tmp/wipe-dir/b.txt
bash ~/media_sanitize.sh --directory /tmp/wipe-dir
ls /tmp/wipe-dir/ 2>&1   # → empty or gone
```

### 13.3 Verification

```bash
bash ~/media_sanitize.sh --verify /tmp/wipe-test.txt
# → PASS: does not exist (sanitized)
```

### 13.4 Sanitization Log

```bash
tail -3 ~/evidence-vault/sanitization-log.jsonl | python3 -m json.tool
# → event: MEDIA_SANITIZED, method: NIST_CLEAR_3PASS, status: SUCCESS
```

---

## Part 14 — Evidence Dashboard

```bash
python3 sys-evi/evidence_dashboard.py \
  --db ~/spectre/evidence/spectre.db \
  --output /tmp/dashboard.html

firefox /tmp/dashboard.html   # or xdg-open
```

Dashboard shows: total captures, cases, exports, Tor vs clearnet breakdown, domain distribution, capture timeline, evidence table.

---

## Part 15 — DispVM Immediate Mode

### 15.1 Config Difference

```bash
diff daemon/config.yaml daemon/config-dispvm.yaml | grep export_mode
# config.yaml:       export_mode: "batch"
# config-dispvm.yaml: export_mode: "immediate"
```

### 15.2 DispVM Auto-Init (Non-Interactive)

```bash
spectre-dispvm-init --case CASE-TEST-DISP
```

**Expected output:**
```
=============================================
SPECTRE — DispVM Auto-Init
=============================================
[1/4] Initializing evidence store...
[2/4] Starting daemon...
  Daemon PID: <N>
[3/4] Setting case: CASE-TEST-DISP
  {'status': 'case_created', 'case_id': 'CASE-TEST-DISP'}
[4/4] Starting tray applet...
=============================================
SPECTRE DispVM Ready
  Case:     CASE-TEST-DISP
  Mode:     IMMEDIATE export
=============================================
```

**Verify:**
```bash
ls /tmp/spectre-native.sock   # Socket exists
spectre-status                # Shows case CASE-TEST-DISP
```

### 15.3 DispVM Auto-Init (Interactive Prompt)

```bash
spectre-dispvm-init
# → Prompts: "Case ID: "
# Type: MY-CASE-001
# → Case set, daemon running
```

### 15.4 DispVM Auto-Init (Environment Variable)

```bash
SPECTRE_CASE=ENV-CASE-001 spectre-dispvm-init
# → Uses ENV-CASE-001 without prompting
```

### 15.5 DispVM Auto-Init (Join Existing Case)

```bash
spectre-dispvm-init --case CASE-TEST-DISP --join
# → Sets case without creating (set_case vs create_case)
```

### 15.6 DispVM Auto-Generated Case ID

```bash
spectre-dispvm-init
# → Press Enter at prompt (blank)
# → Auto-generates: DISPVM-<hostname>-<timestamp>
```

### 15.7 DispVM Immediate Export Verification

After auto-init, capture a page (via extension or socket). Check that export happens within seconds, not waiting for batch timer:
```bash
ls -lt ~/spectre/evidence/exports/
# Package should appear within 2-3 seconds of capture
```

---

## Part 15B — Tor Circuit Logging

### 15B.1 Tor Circuit Metadata in Evidence (Whonix/Tor Browser)

In a Tor Browser DispVM or Whonix qube:

1. Start SPECTRE with `spectre-dispvm-init --case TOR-TEST`
2. Load extension in Tor Browser
3. Navigate to `https://check.torproject.org`
4. Check the evidence record metadata:

```bash
sqlite3 ~/spectre/evidence/spectre.db \
  "SELECT metadata_json FROM evidence WHERE is_tor = 1 ORDER BY capture_time DESC LIMIT 1;" \
  | python3 -m json.tool
```

**Expected `metadata.tor_circuit` fields:**
```json
{
  "tor_available": true,
  "tor_version": "0.4.x.x",
  "socks_port": 9150,
  "circuit_count": 3,
  "guard_node": "RelayName $AABBCCDD...",
  "exit_node": "ExitName $EEFF0011...",
  "exit_country": "us",
  "circuits": [
    {
      "id": "123",
      "status": "BUILT",
      "hops": 3,
      "purpose": "GENERAL",
      "relays": ["Guard $AABB...", "Middle $CCDD...", "Exit $EEFF..."]
    }
  ]
}
```

### 15B.2 IP Redaction

With `redact_circuit_ips: true` in config (default), relay IPs should show `[REDACTED]`:
```bash
sqlite3 ~/spectre/evidence/spectre.db \
  "SELECT metadata_json FROM evidence WHERE is_tor = 1 LIMIT 1;" \
  | grep -o "REDACTED" | head -1
# Should find [REDACTED] if relay IPs were present
```

### 15B.3 Tor Not Available (Graceful Degradation)

In a non-Tor VM (e.g., Fedora with Firefox), if `is_tor` is False, the Tor circuit resolver should NOT be called. If it IS called and Tor is unavailable:
```bash
python3 -c "
import sys; sys.path.insert(0, '.')
from daemon.tor_circuit import capture_tor_metadata
info = capture_tor_metadata()
print(info)
"
# → tor_available: false, error: "Cannot reach Tor control port"
```

### 15B.4 Tor Resolver Auto-Detection

```bash
python3 -c "
import sys; sys.path.insert(0, '.')
from daemon.tor_circuit import TorCircuitResolver
r = TorCircuitResolver()
print(f'Tor running: {r.is_tor_running()}')
"
# In Whonix: True
# In Fedora: False
```

---

## Part 16 — Multi-Case Vault Architecture

### 16.1 Clone Vaults Per Case

In dom0:
```bash
qvm-clone vault-evi vault-evi-case-a
qvm-clone vault-evi vault-evi-case-b
# Each clone has zero network, independent evidence store
```

### 16.2 Per-Case Policy

```
qubes.EvidenceExport + work-osint       vault-evi-case-a allow
qubes.EvidenceExport + research         vault-evi-case-b allow
qubes.EvidenceExport + @dispvm          vault-evi-case-a allow
```

Or use `ask` mode for dom0 prompts:
```
qubes.EvidenceExport + work-osint       @anyvm           ask
```

### 16.3 Same Case ID Across VMs

When using multiple investigation VMs for the same case, create the SAME case ID in each VM. The vault groups by `case_id/source_vm/`:

```
vault-evi:~/evidence-vault/cases/
  CASE-SUSPECT-A/
    whonix-tor/         ← Tor dark web research
    work-osint/         ← Firefox SOCMINT
    blackarch-recon/    ← Chromium network recon
```

---

## Part 17 — End-to-End Validation

Run this complete sequence:

```bash
# 1. Setup wizard → generates all configs
python3 setup/spectre_setup.py

# 2. Install
bash install.sh

# 3. dom0 policy install (in dom0)
#    sudo cp 50-spectre-evidence.policy /etc/qubes/policy.d/

# 4. Start
spectre-start

# 5. Create case (via tray or socket)

# 6. Load extension in browser, capture 3+ pages

# 7. Verify chain
spectre-verify   # → PASS

# 8. Export
spectre-export   # → Exported N items

# 9. Verify in vault
#    receipt-log.jsonl shows RECEIVED, PASS

# 10. Validate package independently
#     validate_package.sh <pkg> → INTEGRITY VERIFIED

# 11. Backup to removable media
#     evidence_backup.sh /mnt/evidence-media

# 12. CJIS self-assessment
spectre-cjis-assess   # → Compliance score

# 13. Generate reports
#     export_audit_chain.py → chain of custody report
#     evidence_dashboard.py → HTML dashboard
```

---

## Part 18 — Validation Checklist

### Setup & Install

| # | Test | Pass |
|---|------|------|
| 2.1 | Setup wizard (GUI) completes all 7 pages | ☐ |
| 2.3 | All 5 config files generated | ☐ |
| 2.4 | CLI mode generates same files | ☐ |
| 3.1 | install.sh completes all 7 steps | ☐ |
| 3.2 | Evidence dirs, commands, NM hosts exist | ☐ |
| 3.3 | Correct browser(s) detected | ☐ |

### Daemon

| # | Test | Pass |
|---|------|------|
| 4.1 | Init creates DB + audit log | ☐ |
| 4.2 | Status returns all expected fields | ☐ |
| 4.3 | Create case writes to DB + audit | ☐ |
| 4.4 | Capture creates WARC + PNG + DOM + DB record | ☐ |
| 4.5 | CLI tools (status, verify, export) work | ☐ |
| 4.6 | Graceful shutdown logs DAEMON_STOP | ☐ |

### Browser Extension

| # | Test | Pass |
|---|------|------|
| 5.1 | Firefox loads without errors | ☐ |
| 5.2 | Tor Browser loads without errors | ☐ |
| 5.3 | Chromium loads without errors | ☐ |
| 5.4 | Passive capture fires on navigation | ☐ |
| 5.5 | Manual capture works | ☐ |
| 5.6 | Screenshot-only capture works | ☐ |
| 5.7 | Exclusion patterns block internal URLs | ☐ |
| 5.8 | Tor detection sets is_tor=1 | ☐ |
| 5.10 | Disconnect/reconnect recovery | ☐ |

### Tray

| # | Test | Pass |
|---|------|------|
| 6.1 | Icon appears | ☐ |
| 6.2 | Color states (green/amber/red/gray) | ☐ |
| 6.3 | All menu items present | ☐ |
| 6.4 | Export menu shows dynamic vault name | ☐ |
| 6.5 | Create case via dialog | ☐ |
| 6.6 | Desktop screenshot capture | ☐ |

### Integrity

| # | Test | Pass |
|---|------|------|
| 7.1 | Dual SHA-256 + SHA-512 on every capture | ☐ |
| 7.2 | Chain verify PASS (clean), FAIL (tampered) | ☐ |
| 7.3 | Audit chain export (text + JSON) | ☐ |

### Multi-VM

| # | Test | Pass |
|---|------|------|
| 8.1 | Manifest has case_id, source_vm, operator, browser | ☐ |
| 8.2 | Vault organizes by case/source_vm/date | ☐ |
| 8.3 | Receipt log includes case_id + source_vm | ☐ |

### CJIS

| # | Test | Pass |
|---|------|------|
| 9.2 | Operator registration + complexity rejection | ☐ |
| 9.3 | Authentication success + failure | ☐ |
| 9.4 | Account lockout after 5 failures | ☐ |
| 9.5 | Session timeout expiration | ☐ |
| 9.6 | Auth gate blocks unauthenticated commands | ☐ |
| 9.7 | File encryption + decryption + wrong-pass rejection | ☐ |
| 9.8 | Config baseline record + verify | ☐ |
| 9.9 | Self-assessment report (text + JSON) | ☐ |
| 9.10 | Security events logged to DB | ☐ |
| 9.11 | CJIS tray submenu visible when enabled | ☐ |
| 9.12 | Tray login dialog — success, failure, lockout | ☐ |
| 9.13 | Tray registration dialog — complexity enforcement | ☐ |
| 9.14 | Tray self-assessment trigger + score notification | ☐ |
| 9.15 | CJIS menu hidden when disabled | ☐ |

### Export & Transport

| # | Test | Pass |
|---|------|------|
| 10.1 | Force export marks records exported | ☐ |
| 10.2 | Package structure valid | ☐ |
| 10.3 | Embedded verify.sh passes | ☐ |
| 10.4 | Independent validator passes | ☐ |
| 10.5 | qrexec transfer + vault receipt | ☐ |

### Vault

| # | Test | Pass |
|---|------|------|
| 11.1 | Synthetic package received + stored | ☐ |
| 11.2 | Corrupt package rejected | ☐ |

### Storage & Sanitization

| # | Test | Pass |
|---|------|------|
| 12.2 | Backup to test directory | ☐ |
| 12.3 | Backup to real device | ☐ |
| 13.1 | File sanitization (3-pass wipe) | ☐ |
| 13.2 | Directory sanitization | ☐ |
| 13.4 | Sanitization log entries | ☐ |

### DispVM Auto-Init

| # | Test | Pass |
|---|------|------|
| 15.2 | Non-interactive init with --case | ☐ |
| 15.3 | Interactive prompt for case ID | ☐ |
| 15.4 | Environment variable case ID | ☐ |
| 15.5 | --join flag (set vs create) | ☐ |
| 15.6 | Auto-generated case ID on blank input | ☐ |
| 15.7 | Immediate export after capture | ☐ |

### Tor Circuit Logging

| # | Test | Pass |
|---|------|------|
| 15B.1 | Tor circuit metadata in evidence record | ☐ |
| 15B.2 | IP redaction (relay IPs replaced) | ☐ |
| 15B.3 | Graceful degradation when Tor unavailable | ☐ |
| 15B.4 | Auto-detection of control port | ☐ |

### End-to-End

| # | Test | Pass |
|---|------|------|
| 17.x | Full pipeline: setup → capture → export → receive → backup | ☐ |
| 17.x | CJIS self-assessment completes | ☐ |
| 17.x | Chain of custody report generated | ☐ |
| 17.x | Dashboard generated | ☐ |
| 17.x | DispVM auto-init → capture → immediate export | ☐ |
| 17.x | Tor circuit metadata present in Whonix capture | ☐ |

---

**Validated by:** ___________________________
**Date:** ___________________________
**SPECTRE Version:** 1.1.0
**CJIS Mode:** Enabled / Disabled
**Notes:** ___________________________
