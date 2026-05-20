#!/usr/bin/env python3
"""
SPECTRE Setup Wizard
=====================
GUI configuration tool for deploying SPECTRE to any QubesOS environment.

Generates:
  - daemon/config.yaml           (persistent investigation VMs)
  - daemon/config-dispvm.yaml    (disposable VMs — immediate export)
  - qrexec/50-spectre-evidence.policy  (dom0 qrexec policy)
  - setup/deployment.conf        (machine-readable setup record)

Usage:
  python3 setup/spectre_setup.py
  python3 setup/spectre_setup.py --cli     (headless, interactive terminal)

Requires: PyQt5 (same dependency as the tray applet)
"""

import json
import os
import re
import shutil
import subprocess
import sys
import datetime
import textwrap
from pathlib import Path

# ---------------------------------------------------------------------------
# Try PyQt5; fall back to CLI mode if unavailable
# ---------------------------------------------------------------------------

HAS_GUI = True
try:
    from PyQt5.QtWidgets import (
        QApplication, QWizard, QWizardPage, QWidget,
        QVBoxLayout, QHBoxLayout, QGridLayout, QFormLayout,
        QLabel, QLineEdit, QPushButton, QCheckBox, QComboBox,
        QGroupBox, QTextEdit, QListWidget, QListWidgetItem,
        QRadioButton, QButtonGroup, QSpinBox, QFileDialog,
        QMessageBox, QFrame, QScrollArea, QSizePolicy,
        QAbstractItemView,
    )
    from PyQt5.QtCore import Qt, QSize
    from PyQt5.QtGui import QFont, QColor, QIcon, QPixmap, QPainter
except ImportError:
    HAS_GUI = False

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

VERSION = "1.0.0"
SPECTRE_DIR_DEFAULT = os.path.expanduser("~/spectre")
EVIDENCE_SUBDIR = "evidence"

DARK_STYLE = """
    QWizard, QWidget {
        background: #0f1117;
        color: #e2e8f0;
        font-family: 'Segoe UI', 'Liberation Sans', sans-serif;
        font-size: 13px;
    }
    QWizard {
        min-width: 680px;
        min-height: 520px;
    }
    QLabel {
        color: #e2e8f0;
    }
    QLabel#heading {
        font-size: 20px;
        font-weight: 700;
        color: #10b981;
        padding-bottom: 4px;
    }
    QLabel#subheading {
        font-size: 13px;
        color: #64748b;
        padding-bottom: 12px;
    }
    QLabel#section {
        font-size: 14px;
        font-weight: 600;
        color: #94a3b8;
        padding-top: 8px;
    }
    QLineEdit, QSpinBox, QComboBox {
        background: #1a1f2e;
        border: 1px solid #2d3748;
        border-radius: 6px;
        padding: 8px 12px;
        color: #e2e8f0;
        font-size: 13px;
    }
    QLineEdit:focus, QSpinBox:focus, QComboBox:focus {
        border-color: #10b981;
    }
    QLineEdit:disabled {
        background: #161922;
        color: #475569;
    }
    QComboBox::drop-down {
        border: none;
        padding-right: 8px;
    }
    QComboBox QAbstractItemView {
        background: #1a1f2e;
        border: 1px solid #2d3748;
        color: #e2e8f0;
        selection-background-color: #10b981;
    }
    QPushButton {
        background: #1e293b;
        border: 1px solid #2d3748;
        border-radius: 6px;
        padding: 8px 18px;
        color: #e2e8f0;
        font-weight: 500;
    }
    QPushButton:hover {
        background: #2d3748;
        border-color: #10b981;
    }
    QPushButton:pressed {
        background: #10b981;
        color: #000;
    }
    QPushButton#primary {
        background: #10b981;
        border: none;
        color: #000;
        font-weight: 600;
    }
    QPushButton#primary:hover {
        background: #059669;
    }
    QPushButton#danger {
        background: #7f1d1d;
        border-color: #991b1b;
        color: #fca5a5;
    }
    QPushButton#danger:hover {
        background: #991b1b;
    }
    QCheckBox {
        color: #e2e8f0;
        spacing: 8px;
    }
    QCheckBox::indicator {
        width: 18px;
        height: 18px;
        border: 2px solid #2d3748;
        border-radius: 4px;
        background: #1a1f2e;
    }
    QCheckBox::indicator:checked {
        background: #10b981;
        border-color: #10b981;
    }
    QRadioButton {
        color: #e2e8f0;
        spacing: 8px;
    }
    QRadioButton::indicator {
        width: 16px;
        height: 16px;
        border: 2px solid #2d3748;
        border-radius: 8px;
        background: #1a1f2e;
    }
    QRadioButton::indicator:checked {
        background: #10b981;
        border-color: #10b981;
    }
    QGroupBox {
        border: 1px solid #1e293b;
        border-radius: 8px;
        margin-top: 16px;
        padding: 16px 12px 12px 12px;
        background: #111827;
        font-weight: 600;
        color: #94a3b8;
    }
    QGroupBox::title {
        subcontrol-origin: margin;
        left: 12px;
        padding: 0 6px;
        color: #94a3b8;
    }
    QTextEdit {
        background: #0a0c10;
        border: 1px solid #1e293b;
        border-radius: 6px;
        padding: 8px;
        color: #10b981;
        font-family: 'Consolas', 'Liberation Mono', monospace;
        font-size: 12px;
    }
    QListWidget {
        background: #1a1f2e;
        border: 1px solid #2d3748;
        border-radius: 6px;
        color: #e2e8f0;
        padding: 4px;
    }
    QListWidget::item {
        padding: 6px 8px;
        border-radius: 4px;
    }
    QListWidget::item:selected {
        background: #10b981;
        color: #000;
    }
    QFrame#separator {
        background: #1e293b;
        max-height: 1px;
    }
    QScrollArea {
        border: none;
    }
"""


# ---------------------------------------------------------------------------
# Qubes VM Detection
# ---------------------------------------------------------------------------

def detect_qubes_environment() -> dict:
    """Detect if running inside QubesOS and gather info."""
    info = {
        "is_qubes": False,
        "vm_name": "",
        "available_vms": [],
    }

    # Check for Qubes marker files
    if os.path.exists("/usr/share/qubes"):
        info["is_qubes"] = True

    # Get this VM's name
    try:
        with open("/etc/hostname", "r") as f:
            info["vm_name"] = f.read().strip()
    except Exception:
        import socket
        info["vm_name"] = socket.gethostname()

    # Try to list VMs (works in dom0 only, will fail in AppVM — that's fine)
    try:
        result = subprocess.run(
            ["qvm-ls", "--raw-data", "--fields", "NAME,CLASS,NETVM,LABEL"],
            capture_output=True, text=True, timeout=5,
        )
        if result.returncode == 0:
            for line in result.stdout.strip().split("\n"):
                parts = line.split("|")
                if len(parts) >= 2:
                    info["available_vms"].append({
                        "name": parts[0],
                        "class": parts[1] if len(parts) > 1 else "",
                        "netvm": parts[2] if len(parts) > 2 else "",
                        "label": parts[3] if len(parts) > 3 else "",
                    })
    except Exception:
        pass

    return info


# ---------------------------------------------------------------------------
# Configuration State
# ---------------------------------------------------------------------------

class SpectreConfig:
    """Holds all user-selected configuration values."""

    def __init__(self):
        # Operator
        self.operator_name = ""
        self.operator_id = ""
        self.organization = ""

        # Qubes topology
        self.investigation_vms = []  # list of VM name strings
        self.vault_vm = ""           # evidence vault VM name
        self.dispvm_enabled = True   # allow DispVMs to export
        self.use_vm_tags = False     # use @tag:investigation instead of names
        self.policy_mode = "allow"   # "allow" or "ask"

        # Paths
        self.spectre_install_dir = SPECTRE_DIR_DEFAULT
        self.evidence_root = ""      # auto-derived or custom
        self.backup_mount_point = "/mnt/evidence-media"

        # Capture
        self.passive_mode = True
        self.warc_enabled = True
        self.screenshot_enabled = True
        self.mhtml_enabled = True
        self.dom_snapshot = True

        # Export
        self.auto_export = True
        self.export_mode = "batch"
        self.batch_interval = 300
        self.dispvm_export_mode = "immediate"

        # Classification
        self.classification = "UNCLASSIFIED"

        # CJIS Compliance
        self.cjis_enabled = False
        self.cjis_authentication = False
        self.cjis_encrypt_at_rest = False
        self.cjis_session_timeout = 1800

    @property
    def derived_evidence_root(self):
        if self.evidence_root:
            return self.evidence_root
        return os.path.join(self.spectre_install_dir, EVIDENCE_SUBDIR)


# ---------------------------------------------------------------------------
# Config File Generators
# ---------------------------------------------------------------------------

def generate_config_yaml(cfg: SpectreConfig) -> str:
    """Generate daemon/config.yaml for persistent investigation VMs."""
    evi = cfg.derived_evidence_root
    return textwrap.dedent(f"""\
        # SPECTRE Configuration
        # Generated by SPECTRE Setup Wizard — {datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")}

        operator:
          name: "{cfg.operator_name}"
          badge_id: "{cfg.operator_id}"
          organization: "{cfg.organization}"

        case:
          case_id: ""
          case_name: ""
          classification: "{cfg.classification}"

        paths:
          evidence_root: "{evi}"
          database: "{evi}/spectre.db"
          audit_log: "{evi}/audit.jsonl"
          warc_dir: "{evi}/warc"
          screenshots_dir: "{evi}/screenshots"
          exports_dir: "{evi}/exports"

        hashing:
          primary: "sha256"
          secondary: "sha512"
          chain_algorithm: "sha256"

        capture:
          passive_mode: {str(cfg.passive_mode).lower()}
          warc_enabled: {str(cfg.warc_enabled).lower()}
          screenshot_enabled: {str(cfg.screenshot_enabled).lower()}
          mhtml_enabled: {str(cfg.mhtml_enabled).lower()}
          dom_snapshot: {str(cfg.dom_snapshot).lower()}
          max_capture_size: 52428800
          exclude_patterns:
            - "^about:"
            - "^chrome:"
            - "^moz-extension:"
            - "^file:///usr/share"
            - "^qubes://"
          tor:
            preserve_circuit_info: true
            redact_circuit_ips: true

        export:
          auto_export: {str(cfg.auto_export).lower()}
          export_mode: "{cfg.export_mode}"
          batch_interval: {cfg.batch_interval}
          target_vm: "{cfg.vault_vm}"
          qrexec_service: "qubes.EvidenceExport"
          compress: true

        native_messaging:
          socket_path: "/tmp/spectre-native.sock"
          allowed_extensions:
            - "spectre-capture@investigator.local"

        tray:
          show_capture_count: true
          notification_on_capture: false
          hotkey: "Ctrl+Shift+E"

        logging:
          level: "INFO"
          daemon_log: "{cfg.spectre_install_dir}/spectre-daemon.log"

        timestamp:
          tsa_enabled: false
          tsa_url: "http://timestamp.digicert.com"
          use_utc: true

        cjis:
          enabled: {str(cfg.cjis_enabled).lower()}
          authentication: {str(cfg.cjis_authentication).lower()}
          encrypt_at_rest: {str(cfg.cjis_encrypt_at_rest).lower()}
          session_timeout: {cfg.cjis_session_timeout}
          encryption_passphrase: ""
          max_failed_attempts: 5
          lockout_duration: 1800
    """)


def generate_dispvm_config_yaml(cfg: SpectreConfig) -> str:
    """Generate daemon/config-dispvm.yaml for disposable VMs."""
    evi = cfg.derived_evidence_root
    return textwrap.dedent(f"""\
        # SPECTRE Configuration — Disposable VM Profile
        # Generated by SPECTRE Setup Wizard — {datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")}
        # IMMEDIATE export: every capture exports instantly (DispVM will be destroyed on close)

        operator:
          name: "{cfg.operator_name}"
          badge_id: "{cfg.operator_id}"
          organization: "{cfg.organization}"

        case:
          case_id: ""
          case_name: ""
          classification: "{cfg.classification}"

        paths:
          evidence_root: "{evi}"
          database: "{evi}/spectre.db"
          audit_log: "{evi}/audit.jsonl"
          warc_dir: "{evi}/warc"
          screenshots_dir: "{evi}/screenshots"
          exports_dir: "{evi}/exports"

        hashing:
          primary: "sha256"
          secondary: "sha512"
          chain_algorithm: "sha256"

        capture:
          passive_mode: {str(cfg.passive_mode).lower()}
          warc_enabled: {str(cfg.warc_enabled).lower()}
          screenshot_enabled: {str(cfg.screenshot_enabled).lower()}
          mhtml_enabled: {str(cfg.mhtml_enabled).lower()}
          dom_snapshot: {str(cfg.dom_snapshot).lower()}
          max_capture_size: 52428800
          exclude_patterns:
            - "^about:"
            - "^chrome:"
            - "^moz-extension:"
            - "^file:///usr/share"
            - "^qubes://"
          tor:
            preserve_circuit_info: true
            redact_circuit_ips: true

        export:
          auto_export: true
          export_mode: "{cfg.dispvm_export_mode}"
          batch_interval: 60
          target_vm: "{cfg.vault_vm}"
          qrexec_service: "qubes.EvidenceExport"
          compress: true

        native_messaging:
          socket_path: "/tmp/spectre-native.sock"
          allowed_extensions:
            - "spectre-capture@investigator.local"

        tray:
          show_capture_count: true
          notification_on_capture: false
          hotkey: "Ctrl+Shift+E"

        logging:
          level: "INFO"
          daemon_log: "{cfg.spectre_install_dir}/spectre-daemon.log"

        timestamp:
          tsa_enabled: false
          use_utc: true

        cjis:
          enabled: {str(cfg.cjis_enabled).lower()}
          authentication: {str(cfg.cjis_authentication).lower()}
          encrypt_at_rest: {str(cfg.cjis_encrypt_at_rest).lower()}
          session_timeout: {cfg.cjis_session_timeout}
          encryption_passphrase: ""
          max_failed_attempts: 5
          lockout_duration: 1800
    """)


def generate_qrexec_policy(cfg: SpectreConfig) -> str:
    """Generate qrexec/50-spectre-evidence.policy for dom0."""
    lines = [
        "# SPECTRE qrexec Policy — Evidence Export",
        f"# Generated by SPECTRE Setup Wizard — "
        f"{datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')}",
        "#",
        f"# Evidence Vault VM: {cfg.vault_vm}",
        f"# Policy mode: {cfg.policy_mode}",
        "#",
        "# Install in dom0:",
        "#   sudo cp 50-spectre-evidence.policy /etc/qubes/policy.d/",
        "",
        "# ---------------------------------------------------------------",
        "# ALLOW: Investigation VMs → Evidence Vault",
        "# ---------------------------------------------------------------",
        "",
    ]

    if cfg.use_vm_tags:
        lines.append(f"qubes.EvidenceExport    +   @tag:investigation"
                      f"   {cfg.vault_vm}   {cfg.policy_mode}")
    else:
        for vm in cfg.investigation_vms:
            lines.append(
                f"qubes.EvidenceExport    +   {vm:<20s}"
                f"{cfg.vault_vm:<16s}{cfg.policy_mode}"
            )

    if cfg.dispvm_enabled:
        lines.append("")
        lines.append("# Disposable VMs (Tor investigations, ephemeral research)")
        lines.append(
            f"qubes.EvidenceExport    +   @dispvm             "
            f"{cfg.vault_vm:<16s}{cfg.policy_mode}"
        )

    lines.extend([
        "",
        "# ---------------------------------------------------------------",
        "# DENY: Everything else",
        "# ---------------------------------------------------------------",
        "",
        f"# Vault cannot send anywhere (receive-only)",
        f"qubes.EvidenceExport    +   {cfg.vault_vm:<20s}@anyvm          deny",
        "",
        "# Default deny all other VM pairs",
        "qubes.EvidenceExport    +   @anyvm              @anyvm          deny",
    ])

    return "\n".join(lines) + "\n"


def generate_dom0_setup_script(cfg: SpectreConfig) -> str:
    """Generate a helper script the user runs in dom0 to install the policy."""
    return textwrap.dedent(f"""\
        #!/bin/bash
        # SPECTRE dom0 Setup Script
        # Generated by SPECTRE Setup Wizard
        # Run this in dom0 to install the qrexec policy.

        set -euo pipefail

        POLICY_SRC="$1"

        if [ -z "${{POLICY_SRC:-}}" ]; then
            echo "Usage: $0 <path-to-50-spectre-evidence.policy>"
            echo ""
            echo "Copy the policy file from an investigation VM first:"
            echo "  qvm-run --pass-io {cfg.investigation_vms[0] if cfg.investigation_vms else 'work-osint'} \\\\"
            echo "    'cat ~/spectre/qubes-evidence-capture/qrexec/50-spectre-evidence.policy' \\\\"
            echo "    | sudo tee /etc/qubes/policy.d/50-spectre-evidence.policy"
            exit 1
        fi

        echo "Installing SPECTRE qrexec policy..."
        sudo cp "$POLICY_SRC" /etc/qubes/policy.d/50-spectre-evidence.policy
        echo "Policy installed."
        echo ""
        echo "Verify:"
        sudo cat /etc/qubes/policy.d/50-spectre-evidence.policy
    """)


def generate_deployment_conf(cfg: SpectreConfig, qubes_info: dict) -> str:
    """Generate a machine-readable deployment record."""
    return json.dumps({
        "spectre_version": VERSION,
        "generated": datetime.datetime.utcnow().isoformat() + "Z",
        "operator": {
            "name": cfg.operator_name,
            "id": cfg.operator_id,
            "organization": cfg.organization,
        },
        "topology": {
            "investigation_vms": cfg.investigation_vms,
            "vault_vm": cfg.vault_vm,
            "dispvm_enabled": cfg.dispvm_enabled,
            "use_vm_tags": cfg.use_vm_tags,
            "policy_mode": cfg.policy_mode,
        },
        "paths": {
            "install_dir": cfg.spectre_install_dir,
            "evidence_root": cfg.derived_evidence_root,
            "backup_mount": cfg.backup_mount_point,
        },
        "capture": {
            "passive_mode": cfg.passive_mode,
            "warc": cfg.warc_enabled,
            "screenshot": cfg.screenshot_enabled,
            "mhtml": cfg.mhtml_enabled,
            "dom": cfg.dom_snapshot,
        },
        "export": {
            "auto": cfg.auto_export,
            "mode": cfg.export_mode,
            "batch_interval": cfg.batch_interval,
            "dispvm_mode": cfg.dispvm_export_mode,
        },
        "environment": {
            "is_qubes": qubes_info.get("is_qubes", False),
            "setup_vm": qubes_info.get("vm_name", ""),
        },
    }, indent=2)


# ---------------------------------------------------------------------------
# GUI Wizard Pages
# ---------------------------------------------------------------------------

if HAS_GUI:

    def _heading(text):
        lbl = QLabel(text)
        lbl.setObjectName("heading")
        return lbl

    def _subheading(text):
        lbl = QLabel(text)
        lbl.setObjectName("subheading")
        lbl.setWordWrap(True)
        return lbl

    def _section(text):
        lbl = QLabel(text)
        lbl.setObjectName("section")
        return lbl

    def _separator():
        f = QFrame()
        f.setObjectName("separator")
        f.setFrameShape(QFrame.HLine)
        return f

    # -----------------------------------------------------------------------
    # Page 1: Welcome
    # -----------------------------------------------------------------------

    class WelcomePage(QWizardPage):
        def __init__(self, qubes_info, parent=None):
            super().__init__(parent)
            self.setTitle("")
            layout = QVBoxLayout(self)
            layout.setSpacing(8)

            layout.addSpacing(20)
            layout.addWidget(_heading("SPECTRE Setup"))
            layout.addWidget(_subheading(
                "Secure Platform for Evidence Capture, Tracking,\n"
                "and Reporting in Enclaves"
            ))
            layout.addWidget(_separator())
            layout.addSpacing(8)

            env_text = "QubesOS detected" if qubes_info["is_qubes"] else \
                       "QubesOS not detected — running in standalone mode"
            vm_text = f"Running in VM: {qubes_info['vm_name']}" \
                      if qubes_info["vm_name"] else ""

            info = QLabel(
                f"This wizard configures SPECTRE for your environment.\n\n"
                f"It will generate all configuration files, qrexec policies,\n"
                f"and deployment scripts tailored to your QubesOS topology.\n\n"
                f"Environment: {env_text}\n"
                f"{vm_text}"
            )
            info.setWordWrap(True)
            info.setStyleSheet("color: #94a3b8; line-height: 1.5;")
            layout.addWidget(info)

            layout.addStretch()

            ver = QLabel(f"SPECTRE v{VERSION}")
            ver.setStyleSheet("color: #374151; font-size: 11px;")
            ver.setAlignment(Qt.AlignRight)
            layout.addWidget(ver)

    # -----------------------------------------------------------------------
    # Page 2: Operator Identity
    # -----------------------------------------------------------------------

    class OperatorPage(QWizardPage):
        def __init__(self, parent=None):
            super().__init__(parent)
            self.setTitle("")
            layout = QVBoxLayout(self)
            layout.setSpacing(8)

            layout.addWidget(_heading("Operator Identity"))
            layout.addWidget(_subheading(
                "This information is recorded in every evidence capture and "
                "audit log entry for chain-of-custody documentation."
            ))

            form = QFormLayout()
            form.setSpacing(12)

            self.name_input = QLineEdit()
            self.name_input.setPlaceholderText("e.g., Jane Investigator")
            form.addRow("Full Name:", self.name_input)

            self.id_input = QLineEdit()
            self.id_input.setPlaceholderText("e.g., JI-001 or badge number")
            form.addRow("Operator ID:", self.id_input)

            self.org_input = QLineEdit()
            self.org_input.setPlaceholderText("e.g., ACME Investigations LLC")
            form.addRow("Organization:", self.org_input)

            self.class_combo = QComboBox()
            self.class_combo.addItems([
                "UNCLASSIFIED", "FOUO", "CONFIDENTIAL", "SECRET"
            ])
            form.addRow("Default Classification:", self.class_combo)

            layout.addLayout(form)
            layout.addStretch()

            # Register fields for wizard access
            self.registerField("operator_name*", self.name_input)
            self.registerField("operator_id*", self.id_input)
            self.registerField("organization", self.org_input)

    # -----------------------------------------------------------------------
    # Page 3: Qubes Topology
    # -----------------------------------------------------------------------

    class TopologyPage(QWizardPage):
        def __init__(self, qubes_info, parent=None):
            super().__init__(parent)
            self.qubes_info = qubes_info
            self.setTitle("")

            layout = QVBoxLayout(self)
            layout.setSpacing(8)

            layout.addWidget(_heading("QubesOS Topology"))
            layout.addWidget(_subheading(
                "Define the VMs in your investigation environment. "
                "Investigation VMs capture evidence; the vault VM receives "
                "and stores it with no network access."
            ))

            # --- Investigation VMs ---
            layout.addWidget(_section("Investigation VMs (source)"))

            inv_layout = QHBoxLayout()
            self.inv_list = QListWidget()
            self.inv_list.setMaximumHeight(120)
            self.inv_list.setSelectionMode(QAbstractItemView.SingleSelection)
            inv_layout.addWidget(self.inv_list, stretch=3)

            inv_btn_layout = QVBoxLayout()
            self.inv_add_input = QLineEdit()
            self.inv_add_input.setPlaceholderText("VM name...")
            self.inv_add_input.returnPressed.connect(self._add_inv_vm)
            inv_btn_layout.addWidget(self.inv_add_input)

            add_btn = QPushButton("+ Add")
            add_btn.clicked.connect(self._add_inv_vm)
            inv_btn_layout.addWidget(add_btn)

            rm_btn = QPushButton("− Remove")
            rm_btn.setObjectName("danger")
            rm_btn.clicked.connect(self._remove_inv_vm)
            inv_btn_layout.addWidget(rm_btn)
            inv_btn_layout.addStretch()

            inv_layout.addLayout(inv_btn_layout, stretch=1)
            layout.addLayout(inv_layout)

            # --- Vault VM ---
            layout.addWidget(_section("Evidence Vault VM (destination)"))

            vault_layout = QHBoxLayout()
            self.vault_input = QLineEdit()
            self.vault_input.setPlaceholderText("e.g., vault-evi, sys-evi, evidence-vault")
            vault_layout.addWidget(self.vault_input)
            layout.addLayout(vault_layout)

            self.registerField("vault_vm*", self.vault_input)

            # --- DispVM and Policy options ---
            layout.addWidget(_separator())

            opts_layout = QHBoxLayout()

            left_opts = QVBoxLayout()
            self.dispvm_check = QCheckBox("Allow disposable VMs to export")
            self.dispvm_check.setChecked(True)
            left_opts.addWidget(self.dispvm_check)

            self.tag_check = QCheckBox(
                "Use @tag:investigation instead of VM names"
            )
            self.tag_check.setToolTip(
                "Tag VMs in dom0 with: qvm-tags <vm> add investigation"
            )
            left_opts.addWidget(self.tag_check)
            opts_layout.addLayout(left_opts)

            right_opts = QVBoxLayout()
            right_opts.addWidget(QLabel("Policy mode:"))
            self.policy_group = QButtonGroup(self)
            self.policy_allow = QRadioButton("allow — auto-approve transfers")
            self.policy_allow.setChecked(True)
            self.policy_ask = QRadioButton("ask — dom0 prompt each time")
            self.policy_group.addButton(self.policy_allow)
            self.policy_group.addButton(self.policy_ask)
            right_opts.addWidget(self.policy_allow)
            right_opts.addWidget(self.policy_ask)
            opts_layout.addLayout(right_opts)

            layout.addLayout(opts_layout)
            layout.addStretch()

        def _add_inv_vm(self):
            name = self.inv_add_input.text().strip()
            if name and not self._list_contains(name):
                self.inv_list.addItem(name)
                self.inv_add_input.clear()
            self.completeChanged.emit()

        def _remove_inv_vm(self):
            for item in self.inv_list.selectedItems():
                self.inv_list.takeItem(self.inv_list.row(item))
            self.completeChanged.emit()

        def _list_contains(self, name):
            for i in range(self.inv_list.count()):
                if self.inv_list.item(i).text() == name:
                    return True
            return False

        def get_investigation_vms(self):
            return [self.inv_list.item(i).text()
                    for i in range(self.inv_list.count())]

        def isComplete(self):
            return (self.inv_list.count() > 0 and
                    bool(self.vault_input.text().strip()))

    # -----------------------------------------------------------------------
    # Page 4: Storage Paths
    # -----------------------------------------------------------------------

    class StoragePage(QWizardPage):
        def __init__(self, parent=None):
            super().__init__(parent)
            self.setTitle("")

            layout = QVBoxLayout(self)
            layout.setSpacing(8)

            layout.addWidget(_heading("Storage & Paths"))
            layout.addWidget(_subheading(
                "Where SPECTRE lives and where evidence is stored. "
                "These paths apply inside each investigation VM."
            ))

            form = QFormLayout()
            form.setSpacing(12)

            # Install dir
            dir_layout = QHBoxLayout()
            self.install_input = QLineEdit(SPECTRE_DIR_DEFAULT)
            dir_layout.addWidget(self.install_input)
            browse_btn = QPushButton("Browse...")
            browse_btn.clicked.connect(self._browse_install)
            dir_layout.addWidget(browse_btn)
            form.addRow("Install directory:", dir_layout)

            # Evidence root
            evi_layout = QHBoxLayout()
            self.evidence_input = QLineEdit()
            self.evidence_input.setPlaceholderText(
                "(default: <install dir>/evidence)"
            )
            evi_layout.addWidget(self.evidence_input)
            evi_browse = QPushButton("Browse...")
            evi_browse.clicked.connect(self._browse_evidence)
            evi_layout.addWidget(evi_browse)
            form.addRow("Evidence root:", evi_layout)

            note = QLabel(
                "Leave evidence root blank to use the default location "
                "inside the install directory."
            )
            note.setStyleSheet("color: #475569; font-size: 11px;")
            note.setWordWrap(True)
            form.addRow("", note)

            layout.addLayout(form)

            # External backup media mount
            layout.addWidget(_section("External Backup Media"))

            backup_form = QFormLayout()
            self.backup_mount_input = QLineEdit("/mnt/evidence-media")
            backup_form.addRow("Backup mount point:", self.backup_mount_input)
            layout.addLayout(backup_form)

            layout.addStretch()

        def _browse_install(self):
            d = QFileDialog.getExistingDirectory(self, "Select install directory")
            if d:
                self.install_input.setText(d)

        def _browse_evidence(self):
            d = QFileDialog.getExistingDirectory(self, "Select evidence root")
            if d:
                self.evidence_input.setText(d)

    # -----------------------------------------------------------------------
    # Page 5: Capture & Export Settings
    # -----------------------------------------------------------------------

    class CapturePage(QWizardPage):
        def __init__(self, parent=None):
            super().__init__(parent)
            self.setTitle("")

            layout = QVBoxLayout(self)
            layout.setSpacing(8)

            layout.addWidget(_heading("Capture & Export"))
            layout.addWidget(_subheading(
                "Configure what SPECTRE captures and how evidence "
                "is transported to the vault."
            ))

            # Capture options
            cap_group = QGroupBox("Capture Artifacts")
            cap_layout = QVBoxLayout(cap_group)

            self.chk_passive = QCheckBox(
                "Passive mode — auto-capture every page navigation"
            )
            self.chk_passive.setChecked(True)
            cap_layout.addWidget(self.chk_passive)

            self.chk_warc = QCheckBox("WARC — full HTTP transaction archive")
            self.chk_warc.setChecked(True)
            cap_layout.addWidget(self.chk_warc)

            self.chk_screenshot = QCheckBox("Screenshot — visual page snapshot")
            self.chk_screenshot.setChecked(True)
            cap_layout.addWidget(self.chk_screenshot)

            self.chk_mhtml = QCheckBox("MHTML — browser-rendered page archive")
            self.chk_mhtml.setChecked(True)
            cap_layout.addWidget(self.chk_mhtml)

            self.chk_dom = QCheckBox("DOM snapshot — full document state")
            self.chk_dom.setChecked(True)
            cap_layout.addWidget(self.chk_dom)

            layout.addWidget(cap_group)

            # Export options
            exp_group = QGroupBox("Export to Vault")
            exp_layout = QVBoxLayout(exp_group)

            self.chk_auto = QCheckBox("Auto-export evidence to vault VM")
            self.chk_auto.setChecked(True)
            exp_layout.addWidget(self.chk_auto)

            mode_layout = QHBoxLayout()
            mode_layout.addWidget(QLabel("Persistent VM export mode:"))
            self.mode_combo = QComboBox()
            self.mode_combo.addItems(["batch", "immediate"])
            mode_layout.addWidget(self.mode_combo)
            exp_layout.addLayout(mode_layout)

            interval_layout = QHBoxLayout()
            interval_layout.addWidget(QLabel("Batch interval (seconds):"))
            self.interval_spin = QSpinBox()
            self.interval_spin.setRange(30, 3600)
            self.interval_spin.setValue(300)
            self.interval_spin.setSingleStep(30)
            interval_layout.addWidget(self.interval_spin)
            exp_layout.addLayout(interval_layout)

            disp_note = QLabel(
                "Disposable VMs always use immediate export mode\n"
                "(evidence must transfer before the VM is destroyed)."
            )
            disp_note.setStyleSheet("color: #475569; font-size: 11px;")
            disp_note.setWordWrap(True)
            exp_layout.addWidget(disp_note)

            layout.addWidget(exp_group)
            layout.addStretch()

    # -----------------------------------------------------------------------
    # Page 6: CJIS Compliance
    # -----------------------------------------------------------------------

    class CJISPage(QWizardPage):
        def __init__(self, parent=None):
            super().__init__(parent)
            self.setTitle("")

            layout = QVBoxLayout(self)
            layout.setSpacing(8)

            layout.addWidget(_heading("CJIS Compliance"))
            layout.addWidget(_subheading(
                "FBI Criminal Justice Information Services Security Policy "
                "(v5.9.5). Enable these controls for law enforcement and "
                "criminal justice deployments that handle CJI."
            ))

            cjis_group = QGroupBox("CJIS Security Controls")
            cjis_layout = QVBoxLayout(cjis_group)

            self.chk_enable = QCheckBox(
                "Enable CJIS compliance mode"
            )
            self.chk_enable.setToolTip(
                "Activates authentication, session management, "
                "enhanced audit logging, and encryption controls"
            )
            cjis_layout.addWidget(self.chk_enable)

            self.chk_auth = QCheckBox(
                "Require operator authentication (§5.6)"
            )
            self.chk_auth.setToolTip(
                "Operators must authenticate with a CJIS-compliant "
                "passphrase before using SPECTRE"
            )
            cjis_layout.addWidget(self.chk_auth)

            self.chk_encrypt = QCheckBox(
                "Encrypt evidence at rest — AES-256-GCM (§5.8, §5.10)"
            )
            self.chk_encrypt.setToolTip(
                "FIPS 140-2 validated AES-256-GCM encryption on all "
                "evidence files before storage"
            )
            cjis_layout.addWidget(self.chk_encrypt)

            timeout_layout = QHBoxLayout()
            timeout_layout.addWidget(
                QLabel("Session inactivity timeout (§5.5.5):")
            )
            self.timeout_spin = QSpinBox()
            self.timeout_spin.setRange(300, 7200)
            self.timeout_spin.setValue(1800)
            self.timeout_spin.setSingleStep(300)
            self.timeout_spin.setSuffix(" sec")
            timeout_layout.addWidget(self.timeout_spin)
            cjis_layout.addLayout(timeout_layout)

            layout.addWidget(cjis_group)

            note = QLabel(
                "CJIS compliance requires the python3-cryptography "
                "package for FIPS encryption. Install in your template:\n"
                "  sudo apt install python3-cryptography\n\n"
                "If disabled, SPECTRE operates in Daubert-only mode "
                "(sufficient for civil and most state-level proceedings)."
            )
            note.setStyleSheet(
                "color: #475569; font-size: 11px; "
                "font-family: monospace; padding: 8px;"
            )
            note.setWordWrap(True)
            layout.addWidget(note)

            # Wire enable toggle to sub-options
            self.chk_enable.toggled.connect(self._on_toggle)
            self.chk_auth.setEnabled(False)
            self.chk_encrypt.setEnabled(False)
            self.timeout_spin.setEnabled(False)

            layout.addStretch()

        def _on_toggle(self, checked):
            self.chk_auth.setEnabled(checked)
            self.chk_encrypt.setEnabled(checked)
            self.timeout_spin.setEnabled(checked)
            if checked:
                self.chk_auth.setChecked(True)
                self.chk_encrypt.setChecked(True)

    # -----------------------------------------------------------------------
    # Page 7: Review & Generate
    # -----------------------------------------------------------------------

    class ReviewPage(QWizardPage):
        def __init__(self, cfg: SpectreConfig, qubes_info: dict, parent=None):
            super().__init__(parent)
            self.cfg = cfg
            self.qubes_info = qubes_info
            self.setTitle("")
            self.setCommitPage(True)

            layout = QVBoxLayout(self)
            layout.setSpacing(8)

            layout.addWidget(_heading("Review & Generate"))
            layout.addWidget(_subheading(
                "Review your configuration below. Click Finish to write "
                "all files."
            ))

            self.review_text = QTextEdit()
            self.review_text.setReadOnly(True)
            self.review_text.setMinimumHeight(280)
            layout.addWidget(self.review_text)

            self.status_label = QLabel("")
            self.status_label.setStyleSheet("color: #10b981; font-weight: 600;")
            layout.addWidget(self.status_label)

        def initializePage(self):
            """Called when wizard navigates to this page — pull values."""
            wiz = self.wizard()

            self.cfg.operator_name = wiz.operator_page.name_input.text().strip()
            self.cfg.operator_id = wiz.operator_page.id_input.text().strip()
            self.cfg.organization = wiz.operator_page.org_input.text().strip()
            self.cfg.classification = wiz.operator_page.class_combo.currentText()

            self.cfg.investigation_vms = wiz.topology_page.get_investigation_vms()
            self.cfg.vault_vm = wiz.topology_page.vault_input.text().strip()
            self.cfg.dispvm_enabled = wiz.topology_page.dispvm_check.isChecked()
            self.cfg.use_vm_tags = wiz.topology_page.tag_check.isChecked()
            self.cfg.policy_mode = (
                "allow" if wiz.topology_page.policy_allow.isChecked()
                else "ask"
            )

            self.cfg.spectre_install_dir = (
                wiz.storage_page.install_input.text().strip()
                or SPECTRE_DIR_DEFAULT
            )
            self.cfg.evidence_root = (
                wiz.storage_page.evidence_input.text().strip()
            )
            self.cfg.backup_mount_point = (
                wiz.storage_page.backup_mount_input.text().strip()
                or "/mnt/evidence-media"
            )

            self.cfg.passive_mode = wiz.capture_page.chk_passive.isChecked()
            self.cfg.warc_enabled = wiz.capture_page.chk_warc.isChecked()
            self.cfg.screenshot_enabled = wiz.capture_page.chk_screenshot.isChecked()
            self.cfg.mhtml_enabled = wiz.capture_page.chk_mhtml.isChecked()
            self.cfg.dom_snapshot = wiz.capture_page.chk_dom.isChecked()
            self.cfg.auto_export = wiz.capture_page.chk_auto.isChecked()
            self.cfg.export_mode = wiz.capture_page.mode_combo.currentText()
            self.cfg.batch_interval = wiz.capture_page.interval_spin.value()

            # CJIS
            self.cfg.cjis_enabled = wiz.cjis_page.chk_enable.isChecked()
            self.cfg.cjis_authentication = wiz.cjis_page.chk_auth.isChecked()
            self.cfg.cjis_encrypt_at_rest = wiz.cjis_page.chk_encrypt.isChecked()
            self.cfg.cjis_session_timeout = wiz.cjis_page.timeout_spin.value()

            # Build review text
            vms = ", ".join(self.cfg.investigation_vms) or "(none)"
            cjis_status = "ENABLED" if self.cfg.cjis_enabled else "DISABLED"
            review = (
                f"OPERATOR\n"
                f"  Name:           {self.cfg.operator_name}\n"
                f"  ID:             {self.cfg.operator_id}\n"
                f"  Organization:   {self.cfg.organization}\n"
                f"  Classification: {self.cfg.classification}\n"
                f"\n"
                f"TOPOLOGY\n"
                f"  Investigation:  {vms}\n"
                f"  Vault VM:       {self.cfg.vault_vm}\n"
                f"  DispVMs:        {'yes' if self.cfg.dispvm_enabled else 'no'}\n"
                f"  Policy mode:    {self.cfg.policy_mode}\n"
                f"  VM tags:        {'yes' if self.cfg.use_vm_tags else 'no'}\n"
                f"\n"
                f"PATHS\n"
                f"  Install dir:    {self.cfg.spectre_install_dir}\n"
                f"  Evidence root:  {self.cfg.derived_evidence_root}\n"
                f"  Backup media:       {self.cfg.backup_mount_point}\n"
                f"\n"
                f"CAPTURE\n"
                f"  Passive:   {self.cfg.passive_mode}    WARC: {self.cfg.warc_enabled}\n"
                f"  Screenshot: {self.cfg.screenshot_enabled}  MHTML: {self.cfg.mhtml_enabled}\n"
                f"  DOM:        {self.cfg.dom_snapshot}\n"
                f"\n"
                f"EXPORT\n"
                f"  Auto-export:    {self.cfg.auto_export}\n"
                f"  Persistent VMs: {self.cfg.export_mode}"
                f"{f' ({self.cfg.batch_interval}s)' if self.cfg.export_mode == 'batch' else ''}\n"
                f"  Disposable VMs: immediate\n"
                f"\n"
                f"CJIS COMPLIANCE — {cjis_status}\n"
                f"  Authentication: {self.cfg.cjis_authentication}\n"
                f"  Encrypt at rest: {self.cfg.cjis_encrypt_at_rest}\n"
                f"  Session timeout: {self.cfg.cjis_session_timeout}s\n"
                f"\n"
                f"FILES TO GENERATE\n"
                f"  daemon/config.yaml\n"
                f"  daemon/config-dispvm.yaml\n"
                f"  qrexec/50-spectre-evidence.policy\n"
                f"  setup/dom0-install-policy.sh\n"
                f"  setup/deployment.conf\n"
            )
            self.review_text.setText(review)

    # -----------------------------------------------------------------------
    # Main Wizard
    # -----------------------------------------------------------------------

    class SpectreSetupWizard(QWizard):
        def __init__(self, qubes_info: dict, base_dir: str):
            super().__init__()
            self.qubes_info = qubes_info
            self.base_dir = base_dir
            self.cfg = SpectreConfig()

            self.setWindowTitle("SPECTRE Setup")
            self.setWizardStyle(QWizard.ModernStyle)
            self.setStyleSheet(DARK_STYLE)
            self.setMinimumSize(700, 540)

            # Remove the default watermark/logo areas
            self.setOption(QWizard.NoBackButtonOnStartPage, True)
            self.setOption(QWizard.NoCancelButtonOnLastPage, False)

            # Custom button text
            self.setButtonText(QWizard.NextButton, "Next →")
            self.setButtonText(QWizard.BackButton, "← Back")
            self.setButtonText(QWizard.FinishButton, "Generate Files")
            self.setButtonText(QWizard.CancelButton, "Cancel")

            # Create pages
            self.welcome_page = WelcomePage(qubes_info)
            self.operator_page = OperatorPage()
            self.topology_page = TopologyPage(qubes_info)
            self.storage_page = StoragePage()
            self.capture_page = CapturePage()
            self.cjis_page = CJISPage()
            self.review_page = ReviewPage(self.cfg, qubes_info)

            self.addPage(self.welcome_page)
            self.addPage(self.operator_page)
            self.addPage(self.topology_page)
            self.addPage(self.storage_page)
            self.addPage(self.capture_page)
            self.addPage(self.cjis_page)
            self.addPage(self.review_page)

        def accept(self):
            """Write all configuration files on Finish."""
            try:
                self._write_files()
                QMessageBox.information(
                    self,
                    "SPECTRE Setup Complete",
                    f"Configuration files written to:\n"
                    f"  {self.base_dir}/\n\n"
                    f"Next steps:\n"
                    f"  1. Run install.sh in each investigation VM\n"
                    f"  2. Run setup/dom0-install-policy.sh in dom0\n"
                    f"  3. Install qubes.EvidenceExport in {self.cfg.vault_vm}",
                )
                super().accept()
            except Exception as e:
                QMessageBox.critical(
                    self, "Error", f"Failed to write files:\n{e}"
                )

        def _write_files(self):
            """Write all generated config files."""
            # Ensure directories exist
            for subdir in ["daemon", "qrexec", "setup"]:
                os.makedirs(os.path.join(self.base_dir, subdir), exist_ok=True)

            # config.yaml
            path = os.path.join(self.base_dir, "daemon", "config.yaml")
            with open(path, "w") as f:
                f.write(generate_config_yaml(self.cfg))

            # config-dispvm.yaml
            path = os.path.join(self.base_dir, "daemon", "config-dispvm.yaml")
            with open(path, "w") as f:
                f.write(generate_dispvm_config_yaml(self.cfg))

            # qrexec policy
            path = os.path.join(self.base_dir, "qrexec",
                                "50-spectre-evidence.policy")
            with open(path, "w") as f:
                f.write(generate_qrexec_policy(self.cfg))

            # dom0 helper script
            path = os.path.join(self.base_dir, "setup",
                                "dom0-install-policy.sh")
            with open(path, "w") as f:
                f.write(generate_dom0_setup_script(self.cfg))
            os.chmod(path, 0o755)

            # deployment.conf
            path = os.path.join(self.base_dir, "setup", "deployment.conf")
            with open(path, "w") as f:
                f.write(generate_deployment_conf(self.cfg, self.qubes_info))


# ---------------------------------------------------------------------------
# CLI Fallback (no PyQt5)
# ---------------------------------------------------------------------------

def run_cli_setup(base_dir: str):
    """Interactive terminal setup when PyQt5 is not available."""
    print("=" * 60)
    print("  SPECTRE Setup — Terminal Mode")
    print("=" * 60)
    print()

    cfg = SpectreConfig()

    # Operator
    print("── Operator Identity ──")
    cfg.operator_name = input("  Full name: ").strip()
    cfg.operator_id = input("  Operator ID: ").strip()
    cfg.organization = input("  Organization: ").strip() or ""
    cfg.classification = input(
        "  Classification [UNCLASSIFIED]: "
    ).strip() or "UNCLASSIFIED"
    print()

    # Topology
    print("── QubesOS Topology ──")
    inv_input = input(
        "  Investigation VMs (comma-separated, e.g. work-osint,research): "
    ).strip()
    cfg.investigation_vms = [
        v.strip() for v in inv_input.split(",") if v.strip()
    ]
    cfg.vault_vm = input("  Evidence vault VM name: ").strip()
    cfg.dispvm_enabled = input(
        "  Allow DispVMs to export? [Y/n]: "
    ).strip().lower() != "n"
    cfg.policy_mode = "ask" if input(
        "  Policy mode — (a)llow or as(k)? [allow]: "
    ).strip().lower() == "k" else "allow"
    print()

    # Paths
    print("── Storage ──")
    cfg.spectre_install_dir = input(
        f"  Install dir [{SPECTRE_DIR_DEFAULT}]: "
    ).strip() or SPECTRE_DIR_DEFAULT
    cfg.evidence_root = input(
        "  Evidence root (blank for default): "
    ).strip() or ""
    cfg.backup_mount_point = input(
        "  Backup mount point [/mnt/evidence-media]: "
    ).strip() or "/mnt/evidence-media"
    print()

    # Capture
    print("── Capture & Export ──")
    cfg.passive_mode = input("  Passive capture? [Y/n]: ").strip().lower() != "n"
    cfg.export_mode = "immediate" if input(
        "  Export mode — (b)atch or (i)mmediate? [batch]: "
    ).strip().lower() == "i" else "batch"
    if cfg.export_mode == "batch":
        try:
            cfg.batch_interval = int(input("  Batch interval seconds [300]: ") or 300)
        except ValueError:
            cfg.batch_interval = 300
    print()

    # Write
    qubes_info = detect_qubes_environment()

    for subdir in ["daemon", "qrexec", "setup"]:
        os.makedirs(os.path.join(base_dir, subdir), exist_ok=True)

    with open(os.path.join(base_dir, "daemon", "config.yaml"), "w") as f:
        f.write(generate_config_yaml(cfg))
    with open(os.path.join(base_dir, "daemon", "config-dispvm.yaml"), "w") as f:
        f.write(generate_dispvm_config_yaml(cfg))
    with open(os.path.join(base_dir, "qrexec", "50-spectre-evidence.policy"), "w") as f:
        f.write(generate_qrexec_policy(cfg))
    with open(os.path.join(base_dir, "setup", "dom0-install-policy.sh"), "w") as f:
        f.write(generate_dom0_setup_script(cfg))
    os.chmod(os.path.join(base_dir, "setup", "dom0-install-policy.sh"), 0o755)
    with open(os.path.join(base_dir, "setup", "deployment.conf"), "w") as f:
        f.write(generate_deployment_conf(cfg, qubes_info))

    print("=" * 60)
    print("  Configuration files written:")
    print(f"    {base_dir}/daemon/config.yaml")
    print(f"    {base_dir}/daemon/config-dispvm.yaml")
    print(f"    {base_dir}/qrexec/50-spectre-evidence.policy")
    print(f"    {base_dir}/setup/dom0-install-policy.sh")
    print(f"    {base_dir}/setup/deployment.conf")
    print("=" * 60)


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------

def main():
    # Determine base directory (where the spectre project lives)
    script_dir = os.path.dirname(os.path.abspath(__file__))
    base_dir = os.path.dirname(script_dir)  # parent of setup/

    # Detect environment
    qubes_info = detect_qubes_environment()

    # CLI flag
    if "--cli" in sys.argv or not HAS_GUI:
        if not HAS_GUI:
            print("PyQt5 not available — running in terminal mode.\n")
        run_cli_setup(base_dir)
        return

    # GUI mode
    app = QApplication(sys.argv)
    app.setApplicationName("SPECTRE Setup")

    wizard = SpectreSetupWizard(qubes_info, base_dir)
    wizard.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
