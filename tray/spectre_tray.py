#!/usr/bin/env python3
"""
SPECTRE System Tray Applet
===========================
Desktop tray application for evidence capture control.
Runs within each investigation VM in QubesOS.

Provides:
- Capture toggle (green/red indicator)
- Active case display
- Quick manual capture (screenshot of active window)
- Export trigger
- Case management
- Chain integrity verification
- Capture statistics

Uses PyQt5 for cross-desktop compatibility (Xfce in Qubes).
"""

import json
import os
import signal
import socket
import struct
import subprocess
import sys
import datetime
from pathlib import Path

try:
    from PyQt5.QtWidgets import (
        QApplication, QSystemTrayIcon, QMenu, QAction, QWidget,
        QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QLineEdit,
        QDialog, QTextEdit, QGroupBox, QFrame, QMessageBox,
        QInputDialog, QProgressBar
    )
    from PyQt5.QtCore import Qt, QTimer, pyqtSignal, QThread
    from PyQt5.QtGui import QIcon, QPixmap, QPainter, QColor, QFont
except ImportError:
    print("ERROR: PyQt5 required. Install with: sudo apt install python3-pyqt5")
    sys.exit(1)


SOCKET_PATH = "/tmp/spectre-native.sock"


# ---------------------------------------------------------------------------
# Daemon Communication
# ---------------------------------------------------------------------------

class DaemonClient:
    """Communicates with spectred via Unix domain socket."""

    def __init__(self, socket_path: str = SOCKET_PATH):
        self.socket_path = socket_path

    def send(self, message: dict) -> dict:
        """Send a message to the daemon and return the response."""
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(5.0)
            sock.connect(self.socket_path)

            # Send
            data = json.dumps(message).encode('utf-8')
            sock.sendall(struct.pack('<I', len(data)))
            sock.sendall(data)

            # Receive
            raw_len = self._recv_exact(sock, 4)
            if not raw_len:
                return {"error": "No response"}
            resp_len = struct.unpack('<I', raw_len)[0]
            raw_resp = self._recv_exact(sock, resp_len)
            sock.close()

            return json.loads(raw_resp.decode('utf-8'))
        except Exception as e:
            return {"error": str(e)}

    def _recv_exact(self, sock, n):
        data = b''
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            if not chunk:
                return None
            data += chunk
        return data

    def is_connected(self) -> bool:
        try:
            result = self.send({"type": "get_status"})
            return "daemon" in result
        except Exception:
            return False


# ---------------------------------------------------------------------------
# Dynamic Icon Generator
# ---------------------------------------------------------------------------

def create_icon(color: str = "#10b981", text: str = "", size: int = 64) -> QIcon:
    """Create a tray icon programmatically — no external files needed."""
    pixmap = QPixmap(size, size)
    pixmap.fill(QColor(0, 0, 0, 0))

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)

    # Background circle
    painter.setBrush(QColor(color))
    painter.setPen(Qt.NoPen)
    painter.drawEllipse(4, 4, size - 8, size - 8)

    # Inner ring
    painter.setBrush(QColor(0, 0, 0, 60))
    painter.drawEllipse(10, 10, size - 20, size - 20)

    # Center letter or text
    painter.setPen(QColor("#ffffff"))
    font = QFont("Consolas", int(size * 0.35), QFont.Bold)
    painter.setFont(font)
    painter.drawText(pixmap.rect(), Qt.AlignCenter, text or "S")

    painter.end()
    return QIcon(pixmap)


# ---------------------------------------------------------------------------
# Case Dialog
# ---------------------------------------------------------------------------

class NewCaseDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("SPECTRE — New Case")
        self.setFixedWidth(400)
        self.setStyleSheet("""
            QDialog { background: #1a1f2e; color: #e2e8f0; }
            QLabel { color: #94a3b8; font-size: 12px; }
            QLineEdit {
                background: #0f1117; border: 1px solid #2d3748;
                border-radius: 4px; padding: 8px; color: #e2e8f0;
            }
            QLineEdit:focus { border-color: #10b981; }
            QPushButton {
                background: #10b981; border: none; border-radius: 4px;
                padding: 8px 16px; color: #fff; font-weight: 600;
            }
            QPushButton:hover { background: #059669; }
            QPushButton#cancel {
                background: #374151; color: #94a3b8;
            }
        """)

        layout = QVBoxLayout(self)

        layout.addWidget(QLabel("Case ID:"))
        self.case_id_input = QLineEdit()
        self.case_id_input.setPlaceholderText("e.g., CASE-2026-001")
        layout.addWidget(self.case_id_input)

        layout.addWidget(QLabel("Case Name:"))
        self.case_name_input = QLineEdit()
        self.case_name_input.setPlaceholderText("e.g., Subject Alpha Investigation")
        layout.addWidget(self.case_name_input)

        layout.addWidget(QLabel("Classification:"))
        self.classification_input = QLineEdit()
        self.classification_input.setPlaceholderText("UNCLASSIFIED")
        self.classification_input.setText("UNCLASSIFIED")
        layout.addWidget(self.classification_input)

        btn_layout = QHBoxLayout()
        cancel_btn = QPushButton("Cancel")
        cancel_btn.setObjectName("cancel")
        cancel_btn.clicked.connect(self.reject)

        create_btn = QPushButton("Create Case")
        create_btn.clicked.connect(self.accept)

        btn_layout.addWidget(cancel_btn)
        btn_layout.addWidget(create_btn)
        layout.addLayout(btn_layout)

    def get_case_data(self) -> dict:
        return {
            "case_id": self.case_id_input.text().strip(),
            "case_name": self.case_name_input.text().strip(),
            "classification": self.classification_input.text().strip() or "UNCLASSIFIED",
        }


# ---------------------------------------------------------------------------
# Stats Window
# ---------------------------------------------------------------------------

class StatsWindow(QDialog):
    def __init__(self, stats: dict, parent=None):
        super().__init__(parent)
        self.setWindowTitle("SPECTRE — Evidence Statistics")
        self.setFixedSize(350, 300)
        self.setStyleSheet("""
            QDialog { background: #1a1f2e; color: #e2e8f0; }
            QLabel { font-size: 13px; }
            QLabel#heading { font-size: 16px; font-weight: 600; color: #10b981; }
            QLabel#value { font-size: 28px; font-weight: 700; font-family: Consolas;
                          color: #10b981; }
        """)

        layout = QVBoxLayout(self)

        heading = QLabel("Evidence Statistics")
        heading.setObjectName("heading")
        heading.setAlignment(Qt.AlignCenter)
        layout.addWidget(heading)

        for label, key in [
            ("Total Captures", "total_captures"),
            ("Pending Export", "unexported"),
            ("Active Cases", "cases"),
        ]:
            frame = QFrame()
            frame.setStyleSheet("background: #0f1117; border-radius: 8px; padding: 12px;")
            fl = QVBoxLayout(frame)
            val = QLabel(str(stats.get(key, 0)))
            val.setObjectName("value")
            val.setAlignment(Qt.AlignCenter)
            fl.addWidget(val)
            lbl = QLabel(label)
            lbl.setAlignment(Qt.AlignCenter)
            lbl.setStyleSheet("color: #64748b; font-size: 11px; text-transform: uppercase;")
            fl.addWidget(lbl)
            layout.addWidget(frame)


# ---------------------------------------------------------------------------
# CJIS Operator Login Dialog
# ---------------------------------------------------------------------------

DARK_DIALOG_STYLE = """
    QDialog { background: #1a1f2e; color: #e2e8f0; }
    QLabel { color: #94a3b8; font-size: 12px; }
    QLabel#title { color: #10b981; font-size: 16px; font-weight: 600; }
    QLabel#error { color: #ef4444; font-size: 11px; }
    QLineEdit {
        background: #0f1117; border: 1px solid #2d3748;
        border-radius: 4px; padding: 8px; color: #e2e8f0;
    }
    QLineEdit:focus { border-color: #10b981; }
    QPushButton {
        background: #10b981; border: none; border-radius: 4px;
        padding: 8px 16px; color: #000; font-weight: 600;
    }
    QPushButton:hover { background: #059669; }
    QPushButton#secondary {
        background: #374151; color: #94a3b8;
    }
"""


class CJISLoginDialog(QDialog):
    """CJIS operator authentication dialog (§5.6)."""

    def __init__(self, client, parent=None):
        super().__init__(parent)
        self.client = client
        self.authenticated = False
        self.operator_id = None

        self.setWindowTitle("SPECTRE — CJIS Authentication")
        self.setFixedWidth(380)
        self.setStyleSheet(DARK_DIALOG_STYLE)

        layout = QVBoxLayout(self)
        title = QLabel("Operator Authentication")
        title.setObjectName("title")
        layout.addWidget(title)

        layout.addWidget(QLabel("CJIS 5.6 — Identification and Authentication"))
        layout.addSpacing(8)

        layout.addWidget(QLabel("Operator ID:"))
        self.id_input = QLineEdit()
        self.id_input.setPlaceholderText("e.g., EW-001")
        layout.addWidget(self.id_input)

        layout.addWidget(QLabel("Passphrase:"))
        self.pass_input = QLineEdit()
        self.pass_input.setEchoMode(QLineEdit.Password)
        self.pass_input.setPlaceholderText("Enter passphrase")
        self.pass_input.returnPressed.connect(self._login)
        layout.addWidget(self.pass_input)

        self.error_label = QLabel("")
        self.error_label.setObjectName("error")
        layout.addWidget(self.error_label)

        btn_layout = QHBoxLayout()
        cancel_btn = QPushButton("Cancel")
        cancel_btn.setObjectName("secondary")
        cancel_btn.clicked.connect(self.reject)
        login_btn = QPushButton("Authenticate")
        login_btn.clicked.connect(self._login)
        btn_layout.addWidget(cancel_btn)
        btn_layout.addWidget(login_btn)
        layout.addLayout(btn_layout)

    def _login(self):
        oid = self.id_input.text().strip()
        pw = self.pass_input.text()
        if not oid or not pw:
            self.error_label.setText("Both fields required")
            return

        result = self.client.send({
            "type": "authenticate",
            "operator_id": oid,
            "passphrase": pw,
        })

        if result.get("status") == "authenticated":
            self.authenticated = True
            self.operator_id = oid
            self.accept()
        else:
            self.error_label.setText(result.get("message", "Auth failed"))
            self.pass_input.clear()
            self.pass_input.setFocus()


class CJISRegisterDialog(QDialog):
    """CJIS operator registration dialog (§5.6, §5.12)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("SPECTRE — Register Operator")
        self.setFixedWidth(420)
        self.setStyleSheet(DARK_DIALOG_STYLE)
        self.result_data = None

        layout = QVBoxLayout(self)
        title = QLabel("Register New Operator")
        title.setObjectName("title")
        layout.addWidget(title)

        layout.addWidget(QLabel(
            "CJIS 5.6/5.12 — credentials must include uppercase, lowercase, "
            "digit, and special character. Minimum 8 characters."
        ))
        layout.addSpacing(8)

        form = QVBoxLayout()
        form.addWidget(QLabel("Operator ID:"))
        self.id_input = QLineEdit()
        self.id_input.setPlaceholderText("e.g., EW-001")
        form.addWidget(self.id_input)

        form.addWidget(QLabel("Full Name:"))
        self.name_input = QLineEdit()
        self.name_input.setPlaceholderText("e.g., E. Whitaker")
        form.addWidget(self.name_input)

        form.addWidget(QLabel("Organization:"))
        self.org_input = QLineEdit()
        form.addWidget(self.org_input)

        form.addWidget(QLabel("Passphrase:"))
        self.pass_input = QLineEdit()
        self.pass_input.setEchoMode(QLineEdit.Password)
        form.addWidget(self.pass_input)

        form.addWidget(QLabel("Confirm Passphrase:"))
        self.pass_confirm = QLineEdit()
        self.pass_confirm.setEchoMode(QLineEdit.Password)
        form.addWidget(self.pass_confirm)

        layout.addLayout(form)

        self.error_label = QLabel("")
        self.error_label.setObjectName("error")
        layout.addWidget(self.error_label)

        btn_layout = QHBoxLayout()
        cancel_btn = QPushButton("Cancel")
        cancel_btn.setObjectName("secondary")
        cancel_btn.clicked.connect(self.reject)
        reg_btn = QPushButton("Register")
        reg_btn.clicked.connect(self._register)
        btn_layout.addWidget(cancel_btn)
        btn_layout.addWidget(reg_btn)
        layout.addLayout(btn_layout)

    def _register(self):
        oid = self.id_input.text().strip()
        name = self.name_input.text().strip()
        pw = self.pass_input.text()
        pw2 = self.pass_confirm.text()

        if not all([oid, name, pw]):
            self.error_label.setText("ID, name, and passphrase required")
            return
        if pw != pw2:
            self.error_label.setText("Passphrases do not match")
            return
        if len(pw) < 8:
            self.error_label.setText("Minimum 8 characters (CJIS 5.6.2.1)")
            return

        has_upper = any(c.isupper() for c in pw)
        has_lower = any(c.islower() for c in pw)
        has_digit = any(c.isdigit() for c in pw)
        has_special = any(not c.isalnum() for c in pw)
        if not (has_upper and has_lower and has_digit and has_special):
            self.error_label.setText(
                "Must include upper, lower, digit, and special character"
            )
            return

        self.result_data = {
            "operator_id": oid,
            "name": name,
            "organization": self.org_input.text().strip(),
            "passphrase": pw,
        }
        self.accept()


# ---------------------------------------------------------------------------
# Main Tray Application
# ---------------------------------------------------------------------------

class SpectreTray(QSystemTrayIcon):
    def __init__(self, app: QApplication):
        super().__init__()
        self.app = app
        self.client = DaemonClient()
        self.enabled = True
        self.case_id = None
        self.case_name = None
        self.capture_count = 0
        self.target_vm = "vault"

        # Create icons for different states
        self.icon_active = create_icon("#10b981", "S")
        self.icon_inactive = create_icon("#6b7280", "S")
        self.icon_error = create_icon("#ef4444", "!")
        self.icon_no_case = create_icon("#f59e0b", "?")

        self.setIcon(self.icon_active)
        self.setToolTip("SPECTRE — Initializing...")

        # Build context menu
        self.menu = QMenu()
        self._build_menu()
        self.setContextMenu(self.menu)

        # Activated signal (left click)
        self.activated.connect(self._on_activated)

        # Status poll timer
        self.poll_timer = QTimer()
        self.poll_timer.timeout.connect(self._poll_status)
        self.poll_timer.start(5000)  # every 5 seconds

        # Initial status check
        self._poll_status()

    def _build_menu(self):
        """Build the right-click context menu."""
        self.menu.setStyleSheet("""
            QMenu {
                background: #1a1f2e; color: #e2e8f0; border: 1px solid #2d3748;
                padding: 4px;
            }
            QMenu::item { padding: 6px 20px; }
            QMenu::item:selected { background: #2d3748; }
            QMenu::separator { background: #2d3748; height: 1px; margin: 4px 0; }
        """)

        # Case info (non-clickable header)
        self.case_action = QAction("No active case")
        self.case_action.setEnabled(False)
        self.menu.addAction(self.case_action)

        self.menu.addSeparator()

        # Toggle capture
        self.toggle_action = QAction("⚡ Disable Capture")
        self.toggle_action.triggered.connect(self._toggle_capture)
        self.menu.addAction(self.toggle_action)

        # Manual capture
        capture_action = QAction("📸 Capture Current Window")
        capture_action.triggered.connect(self._manual_screenshot)
        self.menu.addAction(capture_action)

        self.menu.addSeparator()

        # Case management
        new_case = QAction("📁 New Case...")
        new_case.triggered.connect(self._new_case)
        self.menu.addAction(new_case)

        # Export
        self.export_action = QAction("📤 Export to vault")
        self.export_action.triggered.connect(self._export)
        self.menu.addAction(self.export_action)

        self.menu.addSeparator()

        # Verification
        verify_action = QAction("🔗 Verify Chain Integrity")
        verify_action.triggered.connect(self._verify_chain)
        self.menu.addAction(verify_action)

        # Stats
        stats_action = QAction("📊 Statistics")
        stats_action.triggered.connect(self._show_stats)
        self.menu.addAction(stats_action)

        self.menu.addSeparator()

        # CJIS submenu (shown dynamically when CJIS enabled)
        self.cjis_menu = self.menu.addMenu("🔒 CJIS Compliance")
        self.cjis_login_action = QAction("Authenticate...")
        self.cjis_login_action.triggered.connect(self._cjis_login)
        self.cjis_menu.addAction(self.cjis_login_action)

        self.cjis_register_action = QAction("Register Operator...")
        self.cjis_register_action.triggered.connect(self._cjis_register)
        self.cjis_menu.addAction(self.cjis_register_action)

        self.cjis_assess_action = QAction("Run Self-Assessment")
        self.cjis_assess_action.triggered.connect(self._cjis_assess)
        self.cjis_menu.addAction(self.cjis_assess_action)

        self.cjis_status_label = QAction("Status: checking...")
        self.cjis_status_label.setEnabled(False)
        self.cjis_menu.addAction(self.cjis_status_label)

        # Initially hidden — shown when CJIS detected
        self.cjis_menu.menuAction().setVisible(False)

        self.menu.addSeparator()

        # Quit
        quit_action = QAction("✖ Quit SPECTRE Tray")
        quit_action.triggered.connect(self._quit)
        self.menu.addAction(quit_action)

    def _on_activated(self, reason):
        """Left click — toggle capture."""
        if reason == QSystemTrayIcon.Trigger:
            self._toggle_capture()

    def _toggle_capture(self):
        self.enabled = not self.enabled
        if self.enabled:
            self.toggle_action.setText("⚡ Disable Capture")
            self._update_icon()
        else:
            self.toggle_action.setText("⚡ Enable Capture")
            self.setIcon(self.icon_inactive)
        self.setToolTip(f"SPECTRE — {'ACTIVE' if self.enabled else 'PAUSED'}")

    def _manual_screenshot(self):
        """Take a screenshot of the active window using scrot/import."""
        try:
            ts = datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%S")
            tmp_path = f"/tmp/spectre-screenshot-{ts}.png"

            # Try scrot first, fall back to import (ImageMagick)
            try:
                subprocess.run(
                    ["scrot", "-u", "-q", "100", tmp_path],
                    check=True, timeout=10
                )
            except FileNotFoundError:
                subprocess.run(
                    ["import", "-window", "root", tmp_path],
                    check=True, timeout=10
                )

            # Read and send to daemon
            import base64
            with open(tmp_path, 'rb') as f:
                screenshot_data = base64.b64encode(f.read()).decode('ascii')

            result = self.client.send({
                "type": "capture_screenshot",
                "screenshot": screenshot_data,
                "url": "desktop_capture",
                "title": f"Manual Screenshot {ts}",
            })

            os.unlink(tmp_path)

            if result.get("status") == "captured":
                self.showMessage("SPECTRE", "Screenshot captured",
                               QSystemTrayIcon.Information, 2000)
            else:
                self.showMessage("SPECTRE",
                               f"Capture error: {result.get('error', 'unknown')}",
                               QSystemTrayIcon.Warning, 3000)

        except Exception as e:
            self.showMessage("SPECTRE", f"Screenshot failed: {e}",
                           QSystemTrayIcon.Critical, 3000)

    def _new_case(self):
        dialog = NewCaseDialog()
        if dialog.exec_() == QDialog.Accepted:
            data = dialog.get_case_data()
            if data["case_id"]:
                result = self.client.send({
                    "type": "create_case",
                    "case_id": data["case_id"],
                    "case_name": data["case_name"],
                })
                if result.get("status") == "case_created":
                    self.case_id = data["case_id"]
                    self.case_name = data["case_name"]
                    self._update_case_display()
                    self.showMessage("SPECTRE",
                                   f"Case created: {data['case_id']}",
                                   QSystemTrayIcon.Information, 2000)

    def _export(self):
        result = self.client.send({"type": "export_now"})
        if result.get("status") == "export_triggered":
            self.showMessage("SPECTRE",
                           f"Export to {self.target_vm} triggered",
                           QSystemTrayIcon.Information, 2000)
        else:
            self.showMessage("SPECTRE",
                           f"Export issue: {result.get('error', 'unknown')}",
                           QSystemTrayIcon.Warning, 3000)

    def _verify_chain(self):
        result = self.client.send({"type": "verify_chain"})
        if result.get("valid"):
            self.showMessage("SPECTRE",
                           f"✓ Chain verified: {result['entries']} entries intact",
                           QSystemTrayIcon.Information, 3000)
        elif "error" in result:
            self.showMessage("SPECTRE",
                           f"Daemon error: {result['error']}",
                           QSystemTrayIcon.Warning, 3000)
        else:
            self.showMessage("SPECTRE",
                           f"✗ Chain BROKEN: {result.get('message', 'unknown')}",
                           QSystemTrayIcon.Critical, 5000)

    def _show_stats(self):
        result = self.client.send({"type": "get_stats"})
        if "error" not in result:
            dialog = StatsWindow(result)
            dialog.exec_()
        else:
            self.showMessage("SPECTRE", "Cannot reach daemon",
                           QSystemTrayIcon.Warning, 2000)

    # --- CJIS Handlers ---

    def _cjis_login(self):
        dialog = CJISLoginDialog(self.client)
        if dialog.exec_() == QDialog.Accepted and dialog.authenticated:
            self.showMessage("SPECTRE",
                           f"Authenticated as {dialog.operator_id}",
                           QSystemTrayIcon.Information, 2000)
            self._poll_status()

    def _cjis_register(self):
        dialog = CJISRegisterDialog()
        if dialog.exec_() == QDialog.Accepted and dialog.result_data:
            d = dialog.result_data
            try:
                import sys, os
                sys.path.insert(0, os.path.join(
                    os.path.expanduser("~/spectre"), "..",
                    "qubes-evidence-capture"))
                from compliance.cjis import OperatorDB
                db_path = os.path.expanduser(
                    "~/spectre/evidence/cjis_operators.db")
                db = OperatorDB(db_path)
                db.register_operator(
                    d["operator_id"], d["name"], d["passphrase"],
                    organization=d.get("organization", ""))
                db.close()
                self.showMessage("SPECTRE",
                               f"Operator {d['operator_id']} registered",
                               QSystemTrayIcon.Information, 2000)
            except ValueError as e:
                self.showMessage("SPECTRE", f"Registration failed: {e}",
                               QSystemTrayIcon.Warning, 3000)
            except Exception as e:
                self.showMessage("SPECTRE", f"Error: {e}",
                               QSystemTrayIcon.Critical, 3000)

    def _cjis_assess(self):
        result = self.client.send({"type": "cjis_assessment"})
        if "error" in result:
            self.showMessage("SPECTRE", f"Assessment error: {result['error']}",
                           QSystemTrayIcon.Warning, 3000)
            return
        score = result.get("score", {})
        pct = score.get("percentage", 0)
        compliant = score.get("compliant", 0)
        total = score.get("total_areas", 0)
        gaps = score.get("gaps", 0)
        self.showMessage("SPECTRE",
                        f"CJIS Assessment: {pct}%\n"
                        f"Compliant: {compliant}/{total}, Gaps: {gaps}",
                        QSystemTrayIcon.Information, 5000)

    # --- Status Polling ---

    def _poll_status(self):
        """Periodic status poll from daemon."""
        result = self.client.send({"type": "get_status"})
        if "error" in result:
            self.setIcon(self.icon_error)
            self.setToolTip("SPECTRE — Daemon not responding")
            return

        self.case_id = result.get("case_id")
        self.case_name = result.get("case_name")
        self.capture_count = result.get("total_captures", 0)

        # Read vault VM name from daemon config (dynamic, not hardcoded)
        vm = result.get("target_vm")
        if vm:
            self.target_vm = vm
            self.export_action.setText(f"📤 Export to {vm}")

        # CJIS menu visibility and status
        cjis_on = result.get("cjis_enabled", False)
        self.cjis_menu.menuAction().setVisible(cjis_on)
        if cjis_on:
            authed = result.get("cjis_authenticated", False)
            if authed:
                self.cjis_status_label.setText("Status: Authenticated ✓")
                self.cjis_login_action.setText("Re-authenticate...")
            else:
                self.cjis_status_label.setText("Status: Not authenticated")
                self.cjis_login_action.setText("Authenticate...")

        self._update_case_display()
        self._update_icon()

    def _update_icon(self):
        if not self.enabled:
            self.setIcon(self.icon_inactive)
        elif not self.case_id:
            self.setIcon(self.icon_no_case)
        else:
            self.setIcon(self.icon_active)

    def _update_case_display(self):
        if self.case_id:
            self.case_action.setText(f"📁 {self.case_id} — {self.case_name or 'Unnamed'}")
            self.setToolTip(
                f"SPECTRE — {self.case_id}\n"
                f"Captures: {self.capture_count}"
            )
        else:
            self.case_action.setText("No active case")

    def _quit(self):
        self.hide()
        self.app.quit()


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------

def main():
    # Allow Ctrl+C to kill the app
    signal.signal(signal.SIGINT, signal.SIG_DFL)

    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setApplicationName("SPECTRE")

    if not QSystemTrayIcon.isSystemTrayAvailable():
        print("ERROR: System tray not available")
        sys.exit(1)

    tray = SpectreTray(app)
    tray.show()

    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
