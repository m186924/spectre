# SPECTRE Deployment Guide — QubesOS

## Architecture Mapping to Your Qubes Topology

```
┌────────────────────────────────────────────────────────────────────┐
│ dom0 (policy only — NO SPECTRE code runs here)                     │
│  └─ /etc/qubes/policy.d/50-spectre-evidence.policy                 │
└────────────────────────────────────────────────────────────────────┘

┌──────────────────┐  ┌──────────────────┐  ┌──────────────────────┐
│ work-osint       │  │ disp-tor (DispVM) │  │ research             │
│ (Persistent)     │  │ (Disposable)      │  │ (Persistent)         │
│                  │  │                   │  │                      │
│ ✓ spectred       │  │ ✓ spectred        │  │ ✓ spectred           │
│ ✓ Browser ext    │  │ ✓ Browser ext     │  │ ✓ Browser ext        │
│ ✓ Tray applet    │  │ ✓ Tray applet     │  │ ✓ Tray applet        │
│ ✓ Auto-export    │  │ ✓ Auto-export     │  │ ✓ Auto-export        │
└────────┬─────────┘  └────────┬──────────┘  └──────────┬───────────┘
         │ qrexec               │ qrexec                │ qrexec
         └──────────────────────┼────────────────────────┘
                                ▼
                    ┌──────────────────────┐
                    │ sys-evi              │
                    │ (Evidence Storage)   │
                    │                      │
                    │ ✓ Evidence Receiver  │
                    │ ✓ Receipt Log        │
                    │ ✓ Backup Script   │
                    │ ✓ Case Organization  │
                    └──────────┬───────────┘
                               │ block device
                               ▼
                    ┌──────────────────────┐
                    │ External Storage    │
                    │ (via sys-usb)        │
                    │                      │
                    │ /mnt/evidence-media     │
                    │ rsync + checksum     │
                    └──────────────────────┘
```

---

## Phase 1: Template Preparation

SPECTRE dependencies go in your template VM so all derived AppVMs inherit them.

### For Debian-based templates (debian-12, whonix-workstation-17):

```bash
# In template VM
sudo apt update
sudo apt install -y \
    python3-pyqt5 \
    python3-cryptography \
    scrot \
    sqlite3 \
    rsync \
    uuid-runtime

# Optional but recommended
pip3 install --break-system-packages warcio pyyaml
```

### For Whonix Workstation template (Tor investigation VMs):

```bash
# Same as above — Whonix is Debian-based
sudo apt update
sudo apt install -y python3-pyqt5 python3-cryptography scrot sqlite3
pip3 install --break-system-packages warcio pyyaml
```

### Shutdown templates after installing:

```bash
# In dom0
qvm-shutdown debian-12
qvm-shutdown whonix-workstation-17
```

---

## Phase 2: dom0 Policy Configuration

This is the ONLY thing that touches dom0. Copy the policy file.

```bash
# In dom0 terminal
# First, copy the policy from an AppVM (e.g., work-osint)
qvm-run --pass-io work-osint 'cat ~/spectre/qubes-evidence-capture/qrexec/50-spectre-evidence.policy' \
    | sudo tee /etc/qubes/policy.d/50-spectre-evidence.policy

# Edit to match your VM names
sudo nano /etc/qubes/policy.d/50-spectre-evidence.policy
```

Adjust the VM names in the policy to match your topology:

```
# Your investigation VMs → sys-evi
qubes.EvidenceExport    +   work-osint      sys-evi     allow
qubes.EvidenceExport    +   research        sys-evi     allow
qubes.EvidenceExport    +   @dispvm         sys-evi     allow

# Everything else: deny
qubes.EvidenceExport    +   @anyvm          @anyvm      deny
```

---

## Phase 3: sys-evi Setup

### Create the VM (if not already existing):

```bash
# In dom0
qvm-create sys-evi --class AppVM --template debian-12 --label purple
qvm-prefs sys-evi netvm ''  # NO network — air-gapped storage
qvm-volume resize sys-evi:private 100G  # Size for your evidence volume
```

### Install the evidence receiver:

```bash
# In sys-evi
mkdir -p ~/evidence-vault/{intake,cases}

# Copy the qrexec service handler to the template
# (In template VM for sys-evi)
sudo cp qubes.EvidenceExport /etc/qubes-rpc/qubes.EvidenceExport
sudo chmod +x /etc/qubes-rpc/qubes.EvidenceExport

# Copy backup script
cp evidence_backup.sh ~/
chmod +x ~/evidence_backup.sh
```

### External storage attachment workflow:

```bash
# 1. Connect storage device to USB/SATA
# 2. In dom0, find the device:
qvm-block list

# 3. Attach to sys-evi:
qvm-block attach sys-evi sys-usb:sda

# 4. In sys-evi, mount:
sudo mkdir -p /mnt/evidence-media
sudo mount /dev/xvdi1 /mnt/evidence-media

# 5. Run backup:
~/evidence_backup.sh /mnt/evidence-media

# 6. After backup, unmount and detach:
sudo umount /mnt/evidence-media
# In dom0:
qvm-block detach sys-evi
```

---

## Phase 4: Investigation VM Installation

Run for EACH investigation VM (work-osint, research, etc.):

```bash
# Copy SPECTRE files into the VM first, then:
cd ~/qubes-evidence-capture
chmod +x install.sh
./install.sh
```

### Browser Extension Installation:

**Firefox (persistent VMs):**
1. Open Firefox → `about:debugging#/runtime/this-firefox`
2. Click "Load Temporary Add-on"
3. Select `~/spectre/extension/manifest.json`

For permanent install, create an .xpi:
```bash
cd ~/spectre/extension
zip -r ~/spectre-capture.xpi *
# Then in Firefox: about:addons → gear icon → Install from file
```

**Tor Browser (Whonix DispVMs):**
1. In Tor Browser: `about:config` → set `xpinstall.signatures.required` to `false`
2. Navigate to `about:debugging` → Load Temporary Add-on
3. Select the extension manifest

**Note:** For disposable VMs, you'll want the extension pre-installed in the
template's Tor Browser profile so every DispVM starts with it loaded.

### Disposable VM Strategy:

For DispVMs, install SPECTRE in the DispVM template:

```bash
# In dom0
qvm-run --auto dispvm-template 'cd ~/qubes-evidence-capture && ./install.sh'
```

Evidence captured in DispVMs exports to sys-evi via qrexec before the VM
is destroyed. Configure `export_mode: "immediate"` in config.yaml for DispVMs
so every capture is exported instantly (no batch delay).

---

## Phase 5: Operational Workflow

### Starting an Investigation:

```bash
# 1. Start SPECTRE
spectre-start

# 2. Create a case (via tray or extension popup)
#    Right-click tray → New Case
#    Or in extension popup → + New Case

# 3. Begin browsing — passive capture is automatic
#    Every page navigation is captured, hashed, logged

# 4. Manual capture — click the extension button or use Ctrl+Shift+E
```

### During Investigation:

- **Green tray icon**: Active, capturing, case loaded
- **Yellow tray icon**: Active but no case selected
- **Gray tray icon**: Paused (capture disabled)
- **Red tray icon**: Daemon not responding

- Badge number in browser shows total captures
- Every 5 minutes (configurable), unexported evidence batches to sys-evi

### Ending a Session:

```bash
# Force final export
spectre-export

# Verify chain integrity
spectre-verify

# Check stats
spectre-status
```

### Backing Up to External Media:

```bash
# In vault VM (after attaching device)
~/evidence_backup.sh /mnt/evidence-media

# Verify backup
~/evidence_backup.sh --verify /mnt/evidence-media
```

---

## Daubert Compliance Checklist

For each evidence package produced by SPECTRE, verify:

| Requirement | SPECTRE Implementation | Verification |
|---|---|---|
| **Integrity** | Dual SHA-256/SHA-512 at capture | `spectre-verify` / `verify.sh` in package |
| **Chain of custody** | Hash-chained audit log (JSONL) | Each entry links to previous via hash |
| **Timestamp** | UTC ISO 8601 at capture time | Embedded in WARC, DB, and audit log |
| **Methodology** | Tool version, config hash logged | DAEMON_START event in audit log |
| **Reproducibility** | WARC format enables replay | Standard format, readable by any WARC tool |
| **Operator ID** | Name + badge ID in every log entry | Configured in config.yaml |
| **Environment** | VM name, browser, network path | Captured per-evidence record |
| **Transfer integrity** | Package hashed before/after qrexec | Export + receipt logs cross-reference |
| **Independent verification** | verify.sh in every export | Opposing counsel can run without SPECTRE |
| **Tamper evidence** | Hash chain breaks if modified | Any edit to audit.jsonl invalidates chain |

---

## Troubleshooting

**Daemon not starting:**
```bash
python3 ~/spectre/daemon/spectred.py --config ~/spectre/daemon/config.yaml
# Check error output
```

**Extension not connecting:**
```bash
# Verify socket exists
ls -la /tmp/spectre-native.sock

# Verify native host manifest
cat ~/.mozilla/native-messaging-hosts/spectre_native_host.json
```

**qrexec export failing:**
```bash
# Test from investigation VM
echo "test" | qrexec-client-vm sys-evi qubes.EvidenceExport

# Check dom0 policy
sudo cat /etc/qubes/policy.d/50-spectre-evidence.policy

# Check sys-evi has the service
qvm-run sys-evi 'ls -la /etc/qubes-rpc/qubes.EvidenceExport'
```

**Device not mounting:**
```bash
# In dom0, list block devices
qvm-block list

# Attach specific partition
qvm-block attach sys-evi sys-usb:sda1

# In sys-evi, check device appeared
lsblk
sudo mount /dev/xvdi1 /mnt/evidence-media
```
