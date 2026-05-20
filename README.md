# SPECTRE — Secure Platform for Evidence Capture, Tracking, and Reporting in Enclaves

## QubesOS OSINT Evidence Capture System
### Daubert-Compliant Digital Forensic Evidence Platform

---

## Architecture Overview

SPECTRE is a forensic evidence capture platform designed for QubesOS compartmentalized
investigation environments. It combines passive web capture (Hunchly model), forensic
packaging (Paliscope model), and QubesOS-native inter-VM transport to create a
court-admissible evidence pipeline.

```
┌─────────────────────────────────────────────────────────────┐
│  Investigation VM (user-defined: any name, any template)     │
│                                                             │
│  ┌──────────────┐   ┌──────────────┐   ┌────────────────┐  │
│  │ Browser Ext.  │──▶│ Native Msg   │──▶│ Evidence Daemon│  │
│  │ Firefox / Tor │   │ Host Bridge  │   │ (spectred)     │  │
│  │ Chromium/Brave│   └──────────────┘   └───────┬────────┘  │
│  └──────────────┘                               │           │
│  ┌──────────────┐                     ┌────────▼────────┐  │
│  │ System Tray   │────────────────────▶│ Evidence Store  │  │
│  │ Applet (PyQt) │  manual capture     │ SQLite + WARC   │  │
│  └──────────────┘                     └────────┬────────┘  │
│  Audit Log (hash-chained, append-only)         │           │
└─────────────────────────────────────────────────┼───────────┘
                                                  │ qrexec
                                                  ▼
┌─────────────────────────────────────────────────────────────┐
│  Evidence Vault VM (user-defined name, NO network)          │
│                                                             │
│  ┌──────────────────────────────────────────────────────┐   │
│  │ Evidence Receiver                                     │   │
│  │ - Validates hash integrity on receipt                 │   │
│  │ - Stores in case-structured directories               │   │
│  │ - Generates chain-of-custody manifest                 │   │
│  │ - Syncs to external drive via sys-usb block device    │   │
│  └──────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

## Quick Start

### 1. Run the Setup Wizard

```bash
python3 setup/spectre_setup.py        # GUI (PyQt5)
python3 setup/spectre_setup.py --cli  # Terminal mode
```

The wizard configures SPECTRE for your specific QubesOS deployment:
- Operator identity (name, badge ID, organization)
- VM topology (your investigation VMs and vault VM name)
- Evidence storage paths
- Capture and export settings
- Generates all config files and qrexec policy

### 2. Install in Each Investigation VM

```bash
bash install.sh
```

The installer auto-detects installed browsers and registers SPECTRE for each.

### 3. Install Policy in dom0

```bash
sudo cp qrexec/50-spectre-evidence.policy /etc/qubes/policy.d/
```

### 4. Install Receiver in Vault VM

```bash
sudo cp qrexec/qubes.EvidenceExport /etc/qubes-rpc/qubes.EvidenceExport
sudo chmod +x /etc/qubes-rpc/qubes.EvidenceExport
```

## Browser Support

SPECTRE works with any browser found across QubesOS templates:

| Browser | Templates | Manifest | API |
|---------|-----------|----------|-----|
| Firefox | Fedora, Debian, Kali | V2 (`manifest.json`) | `browser.*` |
| Firefox ESR | Debian, Kali | V2 (`manifest.json`) | `browser.*` |
| Tor Browser | Whonix, manual | V2 (`manifest.json`) | `browser.*` |
| Chromium | BlackArch, Debian | V3 (`manifest-chromium.json`) | `chrome.*` |
| Brave | Manual installs | V3 (`manifest-chromium.json`) | `chrome.*` |

The extension uses a cross-browser compatibility layer that normalizes
the `browser.*` and `chrome.*` APIs at load time. One codebase, two manifests.

**Loading the extension:**

- **Firefox / Tor Browser:** `about:debugging` → Load Temporary Add-on → `manifest.json`
- **Chromium / Brave:** `chrome://extensions` → Developer Mode → Load Unpacked
  (rename `manifest-chromium.json` to `manifest.json` first)

## Components

| Component | Location | Purpose |
|-----------|----------|---------|
| Setup Wizard | `setup/` | GUI/CLI configuration for any QubesOS environment |
| `spectred` | `daemon/` | Core evidence daemon — capture, hash, store, export |
| Browser Extension | `extension/` | Passive/active web capture (Firefox, Tor, Chromium, Brave) |
| Tray Applet | `tray/` | Desktop system tray for manual capture, case mgmt |
| qrexec Transport | `qrexec/` | Secure inter-VM evidence transfer to vault |
| Vault Receiver | `sys-evi/` | Evidence intake, validation, backup in storage VM |

## Daubert Compliance Framework

This tool implements the following to satisfy Daubert v. Merrell Dow (1993) and
FRE 901(b)(9) requirements for digital evidence:

1. **Methodology Documentation**: Every capture records method, tool version,
   operator, and environmental context (VM name, browser, network path).

2. **Integrity Verification**: SHA-256 + SHA-512 dual hashing at point of capture.
   Hash-chained audit log prevents retroactive tampering.

3. **Chain of Custody**: Append-only JSON Lines log with each entry containing
   the hash of the previous entry (blockchain-style chain). Transfer events
   between VMs are logged on both sides.

4. **Reproducibility**: WARC format captures enable replay. Full HTTP headers,
   response bodies, and rendering metadata preserved.

5. **Timestamp Authority**: UTC timestamps at capture. Optional RFC 3161 TSA
   integration when network permits.

6. **Evidence Packaging**: Self-contained forensic packages with embedded
   verification scripts for independent validation by opposing counsel.

## Evidence Output Formats

- **WARC** (.warc.gz): Web ARChive format — full HTTP transaction preservation
- **MHTML** (.mhtml): Browser-rendered page snapshot
- **PNG** (.png): Visual screenshot with embedded EXIF metadata
- **JSON** (.json): Structured metadata + hash manifest
- **SQLite** (.db): Case database with full relational evidence model
- **Forensic Package** (.spectre.tar.gz): Self-contained evidence bundle with
  verification script, all artifacts, and chain-of-custody log

## Convenience Commands

After installation, these are available in `~/.local/bin/`:

```
spectre-start     Start daemon + tray
spectre-stop      Stop all SPECTRE processes
spectre-status    Show capture statistics
spectre-export    Force export to vault
spectre-verify    Verify audit chain integrity
spectre-setup     Re-run configuration wizard
```

## License

Internal investigative tool. Not for distribution.
