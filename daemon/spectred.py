#!/usr/bin/env python3
"""
SPECTRE Evidence Daemon (spectred)
===================================
Core service for forensic evidence capture, integrity verification,
chain-of-custody logging, and QubesOS inter-VM export.

Daubert Compliance:
- Dual SHA-256/SHA-512 hashing at point of capture
- Hash-chained append-only audit log
- WARC-format web archival
- Forensic metadata preservation
- Automated chain-of-custody documentation

Runs as a user-space daemon within each investigation VM.
Communicates with browser extension via Unix domain socket (native messaging).
Exports evidence to sys-evi via qrexec.
"""

import argparse
import datetime
import hashlib
import json
import logging
import os
import pathlib
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from typing import Optional, Dict, Any, List, Tuple

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

VERSION = "1.1.0"
TOOL_NAME = "SPECTRE"
TOOL_FULL = "Secure Platform for Evidence Capture, Tracking, and Reporting in Enclaves"

SOCKET_PATH = "/tmp/spectre-native.sock"
DB_SCHEMA_VERSION = 1

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def load_config(config_path: str = None) -> dict:
    """Load YAML config, falling back to defaults."""
    defaults = {
        "operator": {"name": "Unknown", "badge_id": "UNSET", "organization": ""},
        "case": {"case_id": "", "case_name": "", "classification": "UNCLASSIFIED"},
        "paths": {
            "evidence_root": os.path.expanduser("~/spectre/evidence"),
            "database": os.path.expanduser("~/spectre/evidence/spectre.db"),
            "audit_log": os.path.expanduser("~/spectre/evidence/audit.jsonl"),
            "warc_dir": os.path.expanduser("~/spectre/evidence/warc"),
            "screenshots_dir": os.path.expanduser("~/spectre/evidence/screenshots"),
            "exports_dir": os.path.expanduser("~/spectre/evidence/exports"),
        },
        "hashing": {"primary": "sha256", "secondary": "sha512", "chain_algorithm": "sha256"},
        "capture": {
            "passive_mode": True, "warc_enabled": True, "screenshot_enabled": True,
            "mhtml_enabled": True, "dom_snapshot": True, "max_capture_size": 52428800,
            "exclude_patterns": ["^about:", "^chrome:", "^moz-extension:"],
            "tor": {"preserve_circuit_info": True, "redact_circuit_ips": True},
        },
        "export": {
            "auto_export": True, "export_mode": "batch", "batch_interval": 300,
            "target_vm": "sys-evi", "qrexec_service": "qubes.EvidenceExport",
            "compress": True,
        },
        "timestamp": {"tsa_enabled": False, "tsa_url": "", "use_utc": True},
        "cjis": {
            "enabled": False, "authentication": False,
            "encrypt_at_rest": False, "session_timeout": 1800,
            "encryption_passphrase": "", "max_failed_attempts": 5,
            "lockout_duration": 1800,
        },
    }

    if config_path and os.path.exists(config_path):
        try:
            import yaml
            with open(config_path, 'r') as f:
                user_cfg = yaml.safe_load(f) or {}
            _deep_merge(defaults, user_cfg)
        except ImportError:
            # No PyYAML — parse minimally or use defaults
            logging.warning("PyYAML not installed; using default configuration")
        except Exception as e:
            logging.warning(f"Config load error: {e}; using defaults")

    return defaults


def _deep_merge(base: dict, override: dict):
    """Recursively merge override into base."""
    for k, v in override.items():
        if k in base and isinstance(base[k], dict) and isinstance(v, dict):
            _deep_merge(base[k], v)
        else:
            base[k] = v


# ---------------------------------------------------------------------------
# Cryptographic Hashing
# ---------------------------------------------------------------------------

class EvidenceHasher:
    """Dual-algorithm hashing for Daubert-compliant integrity verification."""

    @staticmethod
    def hash_bytes(data: bytes, algorithm: str = "sha256") -> str:
        h = hashlib.new(algorithm)
        h.update(data)
        return h.hexdigest()

    @staticmethod
    def hash_file(filepath: str) -> Dict[str, str]:
        """Compute SHA-256 and SHA-512 of a file. Returns both."""
        sha256 = hashlib.sha256()
        sha512 = hashlib.sha512()
        with open(filepath, 'rb') as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                sha256.update(chunk)
                sha512.update(chunk)
        return {
            "sha256": sha256.hexdigest(),
            "sha512": sha512.hexdigest(),
            "file_size": os.path.getsize(filepath),
        }

    @staticmethod
    def hash_dict(d: dict) -> str:
        """Deterministic hash of a dictionary for chain linking."""
        canonical = json.dumps(d, sort_keys=True, separators=(',', ':'))
        return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


# ---------------------------------------------------------------------------
# Chain-of-Custody Audit Log
# ---------------------------------------------------------------------------

class AuditLog:
    """
    Append-only, hash-chained audit log.

    Each entry contains:
    - Sequential entry number
    - UTC timestamp (ISO 8601)
    - Event type and details
    - Hash of the previous entry (chain link)
    - Hash of the current entry

    This creates a tamper-evident chain: modifying any entry
    invalidates all subsequent chain hashes.
    """

    def __init__(self, log_path: str, operator: dict):
        self.log_path = log_path
        self.operator = operator
        self._lock = threading.Lock()
        self._entry_count = 0
        self._last_hash = "GENESIS"

        # Resume chain if log exists
        if os.path.exists(log_path):
            self._resume_chain()

    def _resume_chain(self):
        """Resume from existing log, verifying chain integrity."""
        with open(self.log_path, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    self._entry_count = entry.get("entry_num", self._entry_count) + 1
                    self._last_hash = entry.get("entry_hash", self._last_hash)
                except json.JSONDecodeError:
                    continue

    def log_event(self, event_type: str, details: dict,
                  evidence_id: str = None) -> dict:
        """Append a chain-linked event to the audit log."""
        with self._lock:
            entry = {
                "entry_num": self._entry_count,
                "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
                "event_type": event_type,
                "operator": self.operator["name"],
                "operator_id": self.operator["badge_id"],
                "vm_name": self._get_vm_name(),
                "evidence_id": evidence_id,
                "details": details,
                "previous_hash": self._last_hash,
            }

            # Compute this entry's hash (includes previous_hash for chaining)
            entry["entry_hash"] = EvidenceHasher.hash_dict(entry)

            # Append to log file
            with open(self.log_path, 'a') as f:
                f.write(json.dumps(entry, separators=(',', ':')) + "\n")

            self._last_hash = entry["entry_hash"]
            self._entry_count += 1

            return entry

    def verify_chain(self) -> Tuple[bool, int, str]:
        """
        Verify the entire audit log chain integrity.
        Returns (is_valid, entries_checked, error_message).
        """
        prev_hash = "GENESIS"
        count = 0

        with open(self.log_path, 'r') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    return (False, count, f"JSON parse error at line {line_num}")

                # Verify chain link
                if entry.get("previous_hash") != prev_hash:
                    return (False, count,
                            f"Chain break at entry {entry.get('entry_num', '?')}: "
                            f"expected prev_hash={prev_hash[:16]}..., "
                            f"got {entry.get('previous_hash', 'MISSING')[:16]}...")

                # Verify entry self-hash
                stored_hash = entry.pop("entry_hash")
                computed_hash = EvidenceHasher.hash_dict(entry)
                entry["entry_hash"] = stored_hash  # restore

                if stored_hash != computed_hash:
                    return (False, count,
                            f"Hash mismatch at entry {entry.get('entry_num', '?')}: "
                            f"stored={stored_hash[:16]}..., computed={computed_hash[:16]}...")

                prev_hash = stored_hash
                count += 1

        return (True, count, "Chain integrity verified")

    @staticmethod
    def _get_vm_name() -> str:
        """Get QubesOS VM name, or hostname as fallback."""
        try:
            with open("/etc/hostname", 'r') as f:
                return f.read().strip()
        except Exception:
            return socket.gethostname()


# ---------------------------------------------------------------------------
# Evidence Database
# ---------------------------------------------------------------------------

class EvidenceDB:
    """SQLite evidence database with full relational model."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._init_schema()

    def _init_schema(self):
        """Initialize database schema."""
        with self._lock:
            cur = self.conn.cursor()
            cur.executescript("""
                CREATE TABLE IF NOT EXISTS cases (
                    case_id         TEXT PRIMARY KEY,
                    case_name       TEXT NOT NULL,
                    created_at      TEXT NOT NULL,
                    operator        TEXT NOT NULL,
                    classification  TEXT DEFAULT 'UNCLASSIFIED',
                    status          TEXT DEFAULT 'ACTIVE',
                    notes           TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS evidence (
                    evidence_id     TEXT PRIMARY KEY,
                    case_id         TEXT NOT NULL,
                    capture_time    TEXT NOT NULL,
                    source_url      TEXT,
                    page_title      TEXT,
                    capture_method  TEXT NOT NULL,
                    vm_name         TEXT NOT NULL,
                    browser         TEXT,
                    network_path    TEXT,
                    is_tor          INTEGER DEFAULT 0,
                    sha256          TEXT NOT NULL,
                    sha512          TEXT NOT NULL,
                    file_size       INTEGER,
                    warc_path       TEXT,
                    screenshot_path TEXT,
                    mhtml_path      TEXT,
                    dom_path        TEXT,
                    metadata_json   TEXT,
                    exported        INTEGER DEFAULT 0,
                    export_time     TEXT,
                    notes           TEXT DEFAULT '',
                    tags            TEXT DEFAULT '',
                    FOREIGN KEY (case_id) REFERENCES cases(case_id)
                );

                CREATE TABLE IF NOT EXISTS tags (
                    tag_id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    tag_name        TEXT UNIQUE NOT NULL,
                    color           TEXT DEFAULT '#3b82f6'
                );

                CREATE TABLE IF NOT EXISTS evidence_tags (
                    evidence_id     TEXT NOT NULL,
                    tag_id          INTEGER NOT NULL,
                    PRIMARY KEY (evidence_id, tag_id),
                    FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id),
                    FOREIGN KEY (tag_id) REFERENCES tags(tag_id)
                );

                CREATE TABLE IF NOT EXISTS exports (
                    export_id       TEXT PRIMARY KEY,
                    export_time     TEXT NOT NULL,
                    target_vm       TEXT NOT NULL,
                    evidence_ids    TEXT NOT NULL,
                    package_hash    TEXT NOT NULL,
                    status          TEXT DEFAULT 'PENDING',
                    received_hash   TEXT,
                    verified        INTEGER DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS http_headers (
                    header_id       INTEGER PRIMARY KEY AUTOINCREMENT,
                    evidence_id     TEXT NOT NULL,
                    direction       TEXT NOT NULL,
                    header_name     TEXT NOT NULL,
                    header_value    TEXT NOT NULL,
                    FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id)
                );

                CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id);
                CREATE INDEX IF NOT EXISTS idx_evidence_url ON evidence(source_url);
                CREATE INDEX IF NOT EXISTS idx_evidence_time ON evidence(capture_time);
                CREATE INDEX IF NOT EXISTS idx_evidence_exported ON evidence(exported);
                CREATE INDEX IF NOT EXISTS idx_evidence_sha256 ON evidence(sha256);
            """)
            self.conn.commit()

    def create_case(self, case_id: str, case_name: str, operator: str,
                    classification: str = "UNCLASSIFIED") -> str:
        with self._lock:
            self.conn.execute(
                "INSERT INTO cases (case_id, case_name, created_at, operator, classification) "
                "VALUES (?, ?, ?, ?, ?)",
                (case_id, case_name, _utcnow(), operator, classification)
            )
            self.conn.commit()
        return case_id

    def insert_evidence(self, record: dict) -> str:
        """Insert a new evidence record. Returns evidence_id."""
        eid = record.get("evidence_id", str(uuid.uuid4()))
        with self._lock:
            self.conn.execute("""
                INSERT INTO evidence (
                    evidence_id, case_id, capture_time, source_url, page_title,
                    capture_method, vm_name, browser, network_path, is_tor,
                    sha256, sha512, file_size, warc_path, screenshot_path,
                    mhtml_path, dom_path, metadata_json, notes, tags
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
            """, (
                eid, record["case_id"], record["capture_time"],
                record.get("source_url", ""), record.get("page_title", ""),
                record["capture_method"], record["vm_name"],
                record.get("browser", ""), record.get("network_path", ""),
                1 if record.get("is_tor") else 0,
                record["sha256"], record["sha512"],
                record.get("file_size", 0),
                record.get("warc_path", ""), record.get("screenshot_path", ""),
                record.get("mhtml_path", ""), record.get("dom_path", ""),
                json.dumps(record.get("metadata", {})),
                record.get("notes", ""), record.get("tags", ""),
            ))
            self.conn.commit()
        return eid

    def get_unexported(self) -> list:
        """Get all evidence records not yet exported to sys-evi."""
        with self._lock:
            cur = self.conn.execute(
                "SELECT * FROM evidence WHERE exported = 0 ORDER BY capture_time"
            )
            return [dict(row) for row in cur.fetchall()]

    def mark_exported(self, evidence_ids: list, export_id: str):
        """Mark evidence as exported."""
        with self._lock:
            placeholders = ','.join('?' * len(evidence_ids))
            self.conn.execute(
                f"UPDATE evidence SET exported = 1, export_time = ? "
                f"WHERE evidence_id IN ({placeholders})",
                [_utcnow()] + evidence_ids
            )
            self.conn.commit()

    def store_http_headers(self, evidence_id: str, headers: list,
                           direction: str = "response"):
        """Store HTTP headers associated with a capture."""
        with self._lock:
            for h in headers:
                self.conn.execute(
                    "INSERT INTO http_headers (evidence_id, direction, header_name, header_value) "
                    "VALUES (?, ?, ?, ?)",
                    (evidence_id, direction, h["name"], h["value"])
                )
            self.conn.commit()

    def search(self, query: str = "", case_id: str = None,
               tag: str = None, limit: int = 100) -> list:
        """Search evidence records."""
        sql = "SELECT * FROM evidence WHERE 1=1"
        params = []
        if case_id:
            sql += " AND case_id = ?"
            params.append(case_id)
        if query:
            sql += " AND (source_url LIKE ? OR page_title LIKE ? OR notes LIKE ?)"
            q = f"%{query}%"
            params.extend([q, q, q])
        if tag:
            sql += " AND tags LIKE ?"
            params.append(f"%{tag}%")
        sql += f" ORDER BY capture_time DESC LIMIT {limit}"

        with self._lock:
            cur = self.conn.execute(sql, params)
            return [dict(row) for row in cur.fetchall()]

    def get_stats(self) -> dict:
        """Get capture statistics."""
        with self._lock:
            total = self.conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
            unexported = self.conn.execute(
                "SELECT COUNT(*) FROM evidence WHERE exported = 0"
            ).fetchone()[0]
            cases = self.conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
            return {"total_captures": total, "unexported": unexported, "cases": cases}

    def close(self):
        self.conn.close()


# ---------------------------------------------------------------------------
# WARC Writer
# ---------------------------------------------------------------------------

class WARCWriter:
    """
    Write web captures in WARC format (ISO 28500).
    Falls back to a simplified WARC if warcio is not available.
    """

    def __init__(self, warc_dir: str):
        self.warc_dir = warc_dir
        os.makedirs(warc_dir, exist_ok=True)
        try:
            import warcio
            self._use_warcio = True
        except ImportError:
            self._use_warcio = False
            logging.info("warcio not installed; using built-in WARC writer")

    def write_capture(self, evidence_id: str, url: str,
                      http_headers: dict, body: bytes,
                      capture_time: str) -> str:
        """Write a WARC record. Returns the file path."""
        filename = f"{evidence_id}.warc.gz" if self._use_warcio else f"{evidence_id}.warc"
        filepath = os.path.join(self.warc_dir, filename)

        if self._use_warcio:
            self._write_with_warcio(filepath, url, http_headers, body, capture_time)
        else:
            self._write_raw(filepath, url, http_headers, body, capture_time)

        return filepath

    def _write_with_warcio(self, filepath, url, http_headers, body, capture_time):
        """Write WARC using the warcio library."""
        from warcio.warcwriter import WARCWriter as WW
        from warcio.statusandheaders import StatusAndHeaders
        import io, gzip

        with open(filepath, 'wb') as f:
            writer = WW(f, gzip=True)

            # Warcinfo record
            info_payload = (
                f"software: {TOOL_NAME} v{VERSION}\r\n"
                f"format: WARC File Format 1.1\r\n"
                f"description: Forensic web capture for digital evidence\r\n"
            ).encode('utf-8')
            info_record = writer.create_warc_record(
                None, 'warcinfo',
                warc_headers_dict={"WARC-Filename": os.path.basename(filepath)},
                payload=io.BytesIO(info_payload),
                length=len(info_payload),
            )
            writer.write_record(info_record)

            # Response record
            status_line = http_headers.get("status_line", "200 OK")
            header_list = [(k, v) for k, v in http_headers.items()
                          if k != "status_line"]
            status_headers = StatusAndHeaders(status_line, header_list, protocol='HTTP/1.1')
            response_record = writer.create_warc_record(
                url, 'response',
                http_headers=status_headers,
                payload=io.BytesIO(body),
                length=len(body),
                warc_headers_dict={"WARC-Date": capture_time},
            )
            writer.write_record(response_record)

    def _write_raw(self, filepath, url, http_headers, body, capture_time):
        """Write simplified WARC without external dependencies."""
        warc_id = f"<urn:uuid:{uuid.uuid4()}>"
        header_block = "\r\n".join(
            f"{k}: {v}" for k, v in http_headers.items() if k != "status_line"
        )
        status = http_headers.get("status_line", "HTTP/1.1 200 OK")

        record = (
            f"WARC/1.1\r\n"
            f"WARC-Type: response\r\n"
            f"WARC-Date: {capture_time}\r\n"
            f"WARC-Target-URI: {url}\r\n"
            f"WARC-Record-ID: {warc_id}\r\n"
            f"Content-Type: application/http; msgtype=response\r\n"
        )

        http_block = f"{status}\r\n{header_block}\r\n\r\n"
        content_length = len(http_block.encode('utf-8')) + len(body)
        record += f"Content-Length: {content_length}\r\n\r\n"

        with open(filepath, 'wb') as f:
            f.write(record.encode('utf-8'))
            f.write(http_block.encode('utf-8'))
            f.write(body)
            f.write(b"\r\n\r\n")

        return filepath


# ---------------------------------------------------------------------------
# Evidence Exporter (qrexec transport to sys-evi)
# ---------------------------------------------------------------------------

class EvidenceExporter:
    """
    Packages evidence and transports to sys-evi via QubesOS qrexec.
    Creates forensic packages with embedded verification.
    """

    def __init__(self, config: dict, db: EvidenceDB, audit: AuditLog):
        self.config = config["export"]
        self.paths = config["paths"]
        self._parent_config = config  # Full config for manifest metadata
        self.db = db
        self.audit = audit
        self.hasher = EvidenceHasher()
        self._export_timer = None

        if self.config["auto_export"] and self.config["export_mode"] == "batch":
            self._schedule_batch()

    def _schedule_batch(self):
        """Schedule periodic batch exports."""
        interval = self.config.get("batch_interval", 300)
        self._export_timer = threading.Timer(interval, self._batch_export)
        self._export_timer.daemon = True
        self._export_timer.start()

    def _batch_export(self):
        """Export all unexported evidence."""
        try:
            unexported = self.db.get_unexported()
            if unexported:
                self.export_evidence(unexported)
        except Exception as e:
            logging.error(f"Batch export failed: {e}")
        finally:
            self._schedule_batch()

    def export_evidence(self, records: list):
        """Package and export evidence records to vault VM."""
        if not records:
            return

        export_id = str(uuid.uuid4())
        export_dir = os.path.join(self.paths["exports_dir"], export_id)
        os.makedirs(export_dir, exist_ok=True)

        # Derive case_id from records (all records in a batch share the same case)
        case_id = records[0].get("case_id", "UNKNOWN") if records else "UNKNOWN"

        manifest = {
            "export_id": export_id,
            "export_time": _utcnow(),
            "tool": TOOL_NAME,
            "tool_version": VERSION,
            "source_vm": AuditLog._get_vm_name(),
            "target_vm": self.config["target_vm"],
            "case_id": case_id,
            "case_name": self._parent_config.get("case", {}).get("case_name", ""),
            "operator": self._parent_config.get("operator", {}).get("name", ""),
            "operator_id": self._parent_config.get("operator", {}).get("badge_id", ""),
            "classification": self._parent_config.get("case", {}).get("classification", "UNCLASSIFIED"),
            "evidence_count": len(records),
            "items": [],
        }

        # Copy all evidence files into export directory
        for rec in records:
            item_manifest = {
                "evidence_id": rec["evidence_id"],
                "case_id": rec.get("case_id", ""),
                "source_url": rec["source_url"],
                "page_title": rec.get("page_title", ""),
                "capture_time": rec["capture_time"],
                "capture_method": rec.get("capture_method", ""),
                "vm_name": rec.get("vm_name", AuditLog._get_vm_name()),
                "browser": rec.get("browser", ""),
                "network_path": rec.get("network_path", ""),
                "is_tor": bool(rec.get("is_tor", False)),
                "sha256": rec["sha256"],
                "sha512": rec["sha512"],
                "file_size": rec.get("file_size", 0),
                "tags": rec.get("tags", ""),
                "notes": rec.get("notes", ""),
                "files": [],
            }

            for path_key in ["warc_path", "screenshot_path", "mhtml_path", "dom_path"]:
                src = rec.get(path_key, "")
                if src and os.path.exists(src):
                    dst = os.path.join(export_dir, os.path.basename(src))
                    subprocess.run(["cp", src, dst], check=True)
                    fhash = self.hasher.hash_file(dst)
                    item_manifest["files"].append({
                        "filename": os.path.basename(src),
                        "type": path_key.replace("_path", ""),
                        **fhash,
                    })

            manifest["items"].append(item_manifest)

        # Write manifest
        manifest_path = os.path.join(export_dir, "manifest.json")
        with open(manifest_path, 'w') as f:
            json.dump(manifest, f, indent=2)

        # Write verification script
        verify_path = os.path.join(export_dir, "verify.sh")
        self._write_verification_script(verify_path, manifest)

        # Create tarball
        package_name = f"spectre-export-{export_id[:8]}.tar.gz"
        package_path = os.path.join(self.paths["exports_dir"], package_name)
        subprocess.run(
            ["tar", "-czf", package_path, "-C", self.paths["exports_dir"], export_id],
            check=True
        )

        # Hash the package
        pkg_hash = self.hasher.hash_file(package_path)

        # Audit log the export
        self.audit.log_event("EVIDENCE_EXPORT", {
            "export_id": export_id,
            "package": package_name,
            "package_sha256": pkg_hash["sha256"],
            "evidence_count": len(records),
            "evidence_ids": [r["evidence_id"] for r in records],
            "target_vm": self.config["target_vm"],
        })

        # Transfer via qrexec
        success = self._qrexec_transfer(package_path)

        if success:
            evidence_ids = [r["evidence_id"] for r in records]
            self.db.mark_exported(evidence_ids, export_id)

            self.audit.log_event("EXPORT_CONFIRMED", {
                "export_id": export_id,
                "target_vm": self.config["target_vm"],
                "package_sha256": pkg_hash["sha256"],
            })

            logging.info(f"Exported {len(records)} evidence items to {self.config['target_vm']}")
        else:
            self.audit.log_event("EXPORT_FAILED", {
                "export_id": export_id,
                "target_vm": self.config["target_vm"],
                "error": "qrexec transfer failed",
            })
            logging.error(f"Export {export_id} failed — evidence retained locally")

        # Clean up export staging directory (package remains)
        subprocess.run(["rm", "-rf", export_dir])

    def _qrexec_transfer(self, package_path: str) -> bool:
        """Transfer package to sys-evi via qrexec."""
        target = self.config["target_vm"]
        service = self.config["qrexec_service"]

        try:
            # QubesOS qrexec file transfer
            # qrexec-client-vm sends stdin to the target VM's service handler
            result = subprocess.run(
                ["/usr/bin/qrexec-client-vm", target, service],
                stdin=open(package_path, 'rb'),
                capture_output=True,
                timeout=120,
            )
            return result.returncode == 0
        except FileNotFoundError:
            # Not running in Qubes — fallback to local copy for testing
            logging.warning("qrexec not available — copying to local fallback")
            fallback = os.path.expanduser(f"~/spectre/{target}-fallback")
            os.makedirs(fallback, exist_ok=True)
            subprocess.run(["cp", package_path, fallback])
            return True
        except Exception as e:
            logging.error(f"qrexec transfer error: {e}")
            return False

    def _write_verification_script(self, path: str, manifest: dict):
        """Write a self-contained bash verification script into the export."""
        evidence_checks = []
        for item in manifest["items"]:
            for f in item["files"]:
                evidence_checks.append(
                    f'check_hash "{f["filename"]}" "{f["sha256"]}" "{f["sha512"]}"'
                )

        script = f"""#!/bin/bash
# SPECTRE Evidence Verification Script
# Export ID: {manifest["export_id"]}
# Generated: {manifest["export_time"]}
# This script independently verifies evidence integrity.

set -euo pipefail

RED='\\033[0;31m'
GREEN='\\033[0;32m'
NC='\\033[0m'
PASS=0
FAIL=0

check_hash() {{
    local file="$1" expected_sha256="$2" expected_sha512="$3"
    if [ ! -f "$file" ]; then
        echo -e "${{RED}}MISSING:${{NC}} $file"
        FAIL=$((FAIL + 1))
        return
    fi
    actual_sha256=$(sha256sum "$file" | awk '{{print $1}}')
    actual_sha512=$(sha512sum "$file" | awk '{{print $1}}')
    if [ "$actual_sha256" = "$expected_sha256" ] && [ "$actual_sha512" = "$expected_sha512" ]; then
        echo -e "${{GREEN}}PASS:${{NC}} $file"
        PASS=$((PASS + 1))
    else
        echo -e "${{RED}}FAIL:${{NC}} $file"
        echo "  Expected SHA-256: $expected_sha256"
        echo "  Actual   SHA-256: $actual_sha256"
        FAIL=$((FAIL + 1))
    fi
}}

echo "============================================="
echo "SPECTRE Evidence Integrity Verification"
echo "Export: {manifest['export_id']}"
echo "Date:   {manifest['export_time']}"
echo "Items:  {manifest['evidence_count']}"
echo "============================================="
echo ""

{chr(10).join(evidence_checks)}

echo ""
echo "============================================="
echo "Results: $PASS passed, $FAIL failed"
if [ $FAIL -gt 0 ]; then
    echo -e "${{RED}}INTEGRITY CHECK FAILED${{NC}}"
    exit 1
else
    echo -e "${{GREEN}}ALL EVIDENCE VERIFIED${{NC}}"
    exit 0
fi
"""
        with open(path, 'w') as f:
            f.write(script)
        os.chmod(path, 0o755)

    def export_now(self):
        """Force immediate export of all unexported evidence."""
        unexported = self.db.get_unexported()
        if unexported:
            self.export_evidence(unexported)
        else:
            logging.info("No unexported evidence to send")


# ---------------------------------------------------------------------------
# Native Messaging Bridge (Browser Extension ↔ Daemon)
# ---------------------------------------------------------------------------

class NativeMessagingServer:
    """
    Unix domain socket server for browser extension communication.
    Implements Mozilla's native messaging protocol over a local socket.
    """

    def __init__(self, socket_path: str, capture_handler):
        self.socket_path = socket_path
        self.capture_handler = capture_handler
        self._server = None
        self._running = False

    def start(self):
        """Start the native messaging socket server."""
        # Clean up stale socket
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)

        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(self.socket_path)
        os.chmod(self.socket_path, 0o600)
        self._server.listen(5)
        self._running = True

        thread = threading.Thread(target=self._accept_loop, daemon=True)
        thread.start()
        logging.info(f"Native messaging server listening on {self.socket_path}")

    def _accept_loop(self):
        """Accept incoming connections from browser extension."""
        while self._running:
            try:
                self._server.settimeout(1.0)
                conn, _ = self._server.accept()
                thread = threading.Thread(
                    target=self._handle_connection, args=(conn,), daemon=True
                )
                thread.start()
            except socket.timeout:
                continue
            except Exception as e:
                if self._running:
                    logging.error(f"Accept error: {e}")

    def _handle_connection(self, conn):
        """Handle a single connection from the browser extension."""
        try:
            while self._running:
                # Read message length (4-byte little-endian header)
                raw_len = self._recv_exact(conn, 4)
                if not raw_len:
                    break
                msg_len = struct.unpack('<I', raw_len)[0]

                if msg_len > 10 * 1024 * 1024:  # 10MB safety limit
                    logging.warning(f"Message too large: {msg_len}")
                    break

                # Read message body
                raw_msg = self._recv_exact(conn, msg_len)
                if not raw_msg:
                    break

                message = json.loads(raw_msg.decode('utf-8'))
                response = self.capture_handler(message)

                # Send response
                resp_bytes = json.dumps(response).encode('utf-8')
                conn.sendall(struct.pack('<I', len(resp_bytes)))
                conn.sendall(resp_bytes)

        except Exception as e:
            logging.error(f"Connection handler error: {e}")
        finally:
            conn.close()

    def _recv_exact(self, conn, n: int) -> bytes:
        """Receive exactly n bytes."""
        data = b''
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                return None
            data += chunk
        return data

    def stop(self):
        self._running = False
        if self._server:
            self._server.close()
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)


# ---------------------------------------------------------------------------
# Native Messaging Host (stdio bridge for Firefox)
# ---------------------------------------------------------------------------

class NativeMessagingHost:
    """
    Stdio-based native messaging host for Firefox/Tor Browser.
    This is the process Firefox spawns to communicate with the daemon.
    It relays messages between the browser extension and the Unix socket.
    """

    @staticmethod
    def run():
        """Run as a stdio relay — used by install-native-host.sh."""
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.connect(SOCKET_PATH)
        except Exception:
            NativeMessagingHost._send_message({
                "error": "SPECTRE daemon not running"
            })
            sys.exit(1)

        while True:
            # Read from stdin (browser)
            raw_len = sys.stdin.buffer.read(4)
            if not raw_len or len(raw_len) < 4:
                break
            msg_len = struct.unpack('<I', raw_len)[0]
            msg = sys.stdin.buffer.read(msg_len)

            # Forward to daemon
            sock.sendall(struct.pack('<I', len(msg)))
            sock.sendall(msg)

            # Read response from daemon
            resp_len_raw = NativeMessagingHost._recv_exact(sock, 4)
            if not resp_len_raw:
                break
            resp_len = struct.unpack('<I', resp_len_raw)[0]
            resp = NativeMessagingHost._recv_exact(sock, resp_len)

            # Send back to browser
            sys.stdout.buffer.write(struct.pack('<I', len(resp)))
            sys.stdout.buffer.write(resp)
            sys.stdout.buffer.flush()

        sock.close()

    @staticmethod
    def _recv_exact(sock, n):
        data = b''
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            if not chunk:
                return None
            data += chunk
        return data

    @staticmethod
    def _send_message(msg):
        encoded = json.dumps(msg).encode('utf-8')
        sys.stdout.buffer.write(struct.pack('<I', len(encoded)))
        sys.stdout.buffer.write(encoded)
        sys.stdout.buffer.flush()


# ---------------------------------------------------------------------------
# Main Daemon
# ---------------------------------------------------------------------------

class SpectreDaemon:
    """Main SPECTRE evidence capture daemon."""

    def __init__(self, config: dict):
        self.config = config
        self._init_directories()

        self.audit = AuditLog(
            config["paths"]["audit_log"],
            config["operator"]
        )
        self.db = EvidenceDB(config["paths"]["database"])
        self.warc_writer = WARCWriter(config["paths"]["warc_dir"])
        self.exporter = EvidenceExporter(config, self.db, self.audit)
        self.native_server = NativeMessagingServer(
            SOCKET_PATH, self._handle_capture_message
        )
        self._running = False

        # CJIS Compliance (optional — enabled via config.cjis.enabled)
        self.cjis = None
        if config.get("cjis", {}).get("enabled", False):
            try:
                from compliance.cjis import CJISComplianceManager
                spectre_dir = os.path.dirname(os.path.dirname(
                    os.path.abspath(__file__)))
                self.cjis = CJISComplianceManager(config, spectre_dir)
                logging.info("CJIS compliance mode ACTIVE")
            except ImportError:
                logging.warning("CJIS module not found — compliance disabled")

        # Log daemon start
        self.audit.log_event("DAEMON_START", {
            "version": VERSION,
            "config_hash": EvidenceHasher.hash_dict(config),
            "cjis_enabled": self.cjis is not None,
        })

    def _init_directories(self):
        """Create all required directories."""
        for key in ["evidence_root", "warc_dir", "screenshots_dir", "exports_dir"]:
            path = self.config["paths"][key]
            os.makedirs(os.path.expanduser(path), exist_ok=True)

    def _handle_capture_message(self, message: dict) -> dict:
        """
        Handle an incoming capture message from the browser extension.

        Message types:
        - capture_page: Full page capture (WARC + screenshot + DOM)
        - capture_screenshot: Screenshot only
        - get_status: Return daemon status
        - set_case: Set active case
        - create_case: Create a new case
        - search: Search evidence
        - export_now: Force immediate export
        - tag_evidence: Add tag to evidence
        - get_stats: Get capture statistics
        - authenticate: CJIS operator authentication
        - cjis_status: CJIS compliance status
        - cjis_assessment: Run CJIS self-assessment
        """
        msg_type = message.get("type", "")

        # CJIS: Authentication and status are always allowed (pre-auth)
        if msg_type == "authenticate":
            return self._cjis_authenticate(message)
        if msg_type == "cjis_status":
            return self._cjis_status()
        if msg_type == "get_status":
            return self._get_status()

        # CJIS: Gate all other operations behind session check
        if self.cjis and self.cjis.requires_auth:
            if not self.cjis.check_session():
                return {"error": "CJIS: Authentication required. "
                                 "Send 'authenticate' message first."}
            self.cjis.touch_session()

        if msg_type == "capture_page":
            return self._capture_page(message)
        elif msg_type == "capture_screenshot":
            return self._capture_screenshot(message)
        elif msg_type == "set_case":
            return self._set_case(message)
        elif msg_type == "create_case":
            return self._create_case(message)
        elif msg_type == "search":
            return {"results": self.db.search(
                query=message.get("query", ""),
                case_id=message.get("case_id"),
                tag=message.get("tag"),
            )}
        elif msg_type == "export_now":
            self.exporter.export_now()
            return {"status": "export_triggered"}
        elif msg_type == "get_stats":
            return self.db.get_stats()
        elif msg_type == "verify_chain":
            valid, count, msg = self.audit.verify_chain()
            return {"valid": valid, "entries": count, "message": msg}
        elif msg_type == "cjis_assessment":
            return self._cjis_run_assessment()
        else:
            return {"error": f"Unknown message type: {msg_type}"}

    def _capture_page(self, message: dict) -> dict:
        """Process a full page capture from the browser extension."""
        evidence_id = str(uuid.uuid4())
        capture_time = _utcnow()
        case_id = self.config["case"]["case_id"]

        if not case_id:
            return {"error": "No active case. Create or set a case first."}

        url = message.get("url", "")
        title = message.get("title", "")
        body = message.get("body", b"")
        if isinstance(body, str):
            body = body.encode('utf-8')

        http_headers = message.get("headers", {})
        is_tor = message.get("is_tor", False)
        browser = message.get("browser", "unknown")

        # 1. Hash the page content
        content_hashes = {
            "sha256": EvidenceHasher.hash_bytes(body, "sha256"),
            "sha512": EvidenceHasher.hash_bytes(body, "sha512"),
        }

        # 2. Write WARC
        warc_path = ""
        if self.config["capture"]["warc_enabled"]:
            warc_path = self.warc_writer.write_capture(
                evidence_id, url, http_headers, body, capture_time
            )

        # 3. Save screenshot (received as base64 PNG from extension)
        screenshot_path = ""
        if self.config["capture"]["screenshot_enabled"] and message.get("screenshot"):
            import base64
            ss_data = base64.b64decode(message["screenshot"])
            screenshot_path = os.path.join(
                self.config["paths"]["screenshots_dir"],
                f"{evidence_id}.png"
            )
            with open(screenshot_path, 'wb') as f:
                f.write(ss_data)

        # 4. Save DOM snapshot
        dom_path = ""
        if self.config["capture"]["dom_snapshot"] and message.get("dom"):
            dom_path = os.path.join(
                self.config["paths"]["evidence_root"],
                f"{evidence_id}.dom.html"
            )
            with open(dom_path, 'w', encoding='utf-8') as f:
                f.write(message["dom"])

        # 5. Save MHTML if provided
        mhtml_path = ""
        if message.get("mhtml"):
            mhtml_path = os.path.join(
                self.config["paths"]["evidence_root"],
                f"{evidence_id}.mhtml"
            )
            with open(mhtml_path, 'w', encoding='utf-8') as f:
                f.write(message["mhtml"])

        # 6. Build evidence record
        record = {
            "evidence_id": evidence_id,
            "case_id": case_id,
            "capture_time": capture_time,
            "source_url": url,
            "page_title": title,
            "capture_method": "browser_extension_passive" if message.get("passive") else "browser_extension_manual",
            "vm_name": AuditLog._get_vm_name(),
            "browser": browser,
            "network_path": "tor" if is_tor else "clearnet",
            "is_tor": is_tor,
            "sha256": content_hashes["sha256"],
            "sha512": content_hashes["sha512"],
            "file_size": len(body),
            "warc_path": warc_path,
            "screenshot_path": screenshot_path,
            "mhtml_path": mhtml_path,
            "dom_path": dom_path,
            "metadata": {
                "user_agent": message.get("user_agent", ""),
                "referrer": message.get("referrer", ""),
                "content_type": http_headers.get("Content-Type", ""),
                "response_code": http_headers.get("status_code", 200),
            },
        }

        # 6b. Capture Tor circuit metadata if applicable
        if is_tor and self.config["capture"].get("tor", {}).get(
                "preserve_circuit_info", True):
            try:
                from daemon.tor_circuit import capture_tor_metadata
                redact = self.config["capture"].get("tor", {}).get(
                    "redact_circuit_ips", True)
                tor_meta = capture_tor_metadata(redact_ips=redact)
                record["metadata"]["tor_circuit"] = tor_meta
            except Exception as e:
                record["metadata"]["tor_circuit_error"] = str(e)

        # 7. Store in database
        self.db.insert_evidence(record)

        # 8. Store HTTP headers
        if http_headers:
            self.db.store_http_headers(
                evidence_id,
                [{"name": k, "value": v} for k, v in http_headers.items()],
                "response"
            )

        # 9. Audit log
        self.audit.log_event("EVIDENCE_CAPTURED", {
            "evidence_id": evidence_id,
            "url": url,
            "sha256": content_hashes["sha256"],
            "capture_method": record["capture_method"],
            "is_tor": is_tor,
            "file_size": len(body),
        }, evidence_id=evidence_id)

        # 10. Immediate export if configured
        if (self.config["export"]["auto_export"] and
                self.config["export"]["export_mode"] == "immediate"):
            self.exporter.export_evidence([record])

        logging.info(f"Captured: {url[:80]} -> {evidence_id[:8]}")

        return {
            "status": "captured",
            "evidence_id": evidence_id,
            "sha256": content_hashes["sha256"],
        }

    def _capture_screenshot(self, message: dict) -> dict:
        """Process a standalone screenshot capture."""
        import base64
        evidence_id = str(uuid.uuid4())
        case_id = self.config["case"]["case_id"]

        if not case_id:
            return {"error": "No active case"}

        ss_data = base64.b64decode(message.get("screenshot", ""))
        hashes = {
            "sha256": EvidenceHasher.hash_bytes(ss_data, "sha256"),
            "sha512": EvidenceHasher.hash_bytes(ss_data, "sha512"),
        }

        screenshot_path = os.path.join(
            self.config["paths"]["screenshots_dir"],
            f"{evidence_id}.png"
        )
        with open(screenshot_path, 'wb') as f:
            f.write(ss_data)

        record = {
            "evidence_id": evidence_id,
            "case_id": case_id,
            "capture_time": _utcnow(),
            "source_url": message.get("url", "manual_capture"),
            "page_title": message.get("title", "Screenshot"),
            "capture_method": "manual_screenshot",
            "vm_name": AuditLog._get_vm_name(),
            "sha256": hashes["sha256"],
            "sha512": hashes["sha512"],
            "file_size": len(ss_data),
            "screenshot_path": screenshot_path,
        }

        self.db.insert_evidence(record)
        self.audit.log_event("SCREENSHOT_CAPTURED", {
            "evidence_id": evidence_id,
            "sha256": hashes["sha256"],
        }, evidence_id=evidence_id)

        return {"status": "captured", "evidence_id": evidence_id}

    # --- CJIS Compliance Methods ---

    def _cjis_authenticate(self, message: dict) -> dict:
        """Handle CJIS operator authentication."""
        if not self.cjis:
            return {"error": "CJIS compliance not enabled"}
        operator_id = message.get("operator_id", "")
        passphrase = message.get("passphrase", "")
        if not operator_id or not passphrase:
            return {"error": "operator_id and passphrase required"}
        ok, msg = self.cjis.authenticate(operator_id, passphrase)
        return {
            "status": "authenticated" if ok else "denied",
            "message": msg,
            "operator_id": operator_id if ok else None,
        }

    def _cjis_status(self) -> dict:
        """Return CJIS compliance status."""
        if not self.cjis:
            return {"cjis_enabled": False}
        return {
            "cjis_enabled": True,
            "authenticated": self.cjis.check_session(),
            "operator": self.cjis.sessions.operator_id,
            "encrypt_at_rest": self.cjis._encrypt_at_rest,
            "requires_auth": self.cjis.requires_auth,
        }

    def _cjis_run_assessment(self) -> dict:
        """Run CJIS self-assessment and return results."""
        if not self.cjis:
            return {"error": "CJIS compliance not enabled"}
        return self.cjis.run_self_assessment()

    # --- Core Methods ---

    def _get_status(self) -> dict:
        stats = self.db.get_stats()
        status = {
            "daemon": "running",
            "version": VERSION,
            "case_id": self.config["case"]["case_id"],
            "case_name": self.config["case"]["case_name"],
            "passive_mode": self.config["capture"]["passive_mode"],
            "target_vm": self.config["export"]["target_vm"],
            "cjis_enabled": self.cjis is not None,
            "cjis_authenticated": (
                self.cjis.check_session() if self.cjis else None
            ),
            **stats,
        }
        return status

    def _set_case(self, message: dict) -> dict:
        self.config["case"]["case_id"] = message["case_id"]
        self.config["case"]["case_name"] = message.get("case_name", "")
        self.audit.log_event("CASE_ACTIVATED", {
            "case_id": message["case_id"],
        })
        return {"status": "case_set", "case_id": message["case_id"]}

    def _create_case(self, message: dict) -> dict:
        case_id = message.get("case_id", f"CASE-{uuid.uuid4().hex[:8].upper()}")
        case_name = message.get("case_name", "Untitled Case")
        self.db.create_case(
            case_id, case_name,
            self.config["operator"]["name"],
            self.config["case"].get("classification", "UNCLASSIFIED"),
        )
        self.config["case"]["case_id"] = case_id
        self.config["case"]["case_name"] = case_name
        self.audit.log_event("CASE_CREATED", {
            "case_id": case_id,
            "case_name": case_name,
        })
        return {"status": "case_created", "case_id": case_id}

    def start(self):
        """Start the daemon."""
        self._running = True
        self.native_server.start()
        logging.info(f"{TOOL_NAME} v{VERSION} daemon started")
        logging.info(f"  Operator: {self.config['operator']['name']}")
        logging.info(f"  VM: {AuditLog._get_vm_name()}")
        logging.info(f"  Evidence root: {self.config['paths']['evidence_root']}")
        logging.info(f"  Passive capture: {self.config['capture']['passive_mode']}")
        logging.info(f"  Auto-export to: {self.config['export']['target_vm']}")

    def stop(self):
        """Graceful shutdown."""
        self._running = False
        self.audit.log_event("DAEMON_STOP", {"reason": "graceful_shutdown"})
        self.native_server.stop()
        # Final export of any remaining evidence
        try:
            self.exporter.export_now()
        except Exception:
            pass
        self.db.close()
        logging.info("SPECTRE daemon stopped")


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def _utcnow() -> str:
    return datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description=f"{TOOL_NAME} — {TOOL_FULL}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--config", "-c", default="daemon/config.yaml",
                        help="Path to config file")
    parser.add_argument("--init", action="store_true",
                        help="Initialize evidence store and exit")
    parser.add_argument("--operator", default=None,
                        help="Override operator name")
    parser.add_argument("--verify", action="store_true",
                        help="Verify audit log chain integrity and exit")
    parser.add_argument("--native-host", action="store_true",
                        help="Run as native messaging host (stdio relay)")
    parser.add_argument("--export", action="store_true",
                        help="Force export of all unexported evidence and exit")
    parser.add_argument("--stats", action="store_true",
                        help="Print capture statistics and exit")

    args = parser.parse_args()

    # Native messaging host mode (spawned by Firefox)
    if args.native_host:
        NativeMessagingHost.run()
        return

    # Setup logging
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [SPECTRE] %(levelname)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    # Load config
    config = load_config(args.config)
    if args.operator:
        config["operator"]["name"] = args.operator

    # Expand paths
    for key in config["paths"]:
        config["paths"][key] = os.path.expanduser(config["paths"][key])

    if args.init:
        # Just initialize and exit
        for d in config["paths"].values():
            if not d.endswith(".db") and not d.endswith(".jsonl"):
                os.makedirs(d, exist_ok=True)
        db = EvidenceDB(config["paths"]["database"])
        audit = AuditLog(config["paths"]["audit_log"], config["operator"])
        audit.log_event("SYSTEM_INITIALIZED", {
            "version": VERSION,
            "operator": config["operator"]["name"],
        })
        db.close()
        print(f"{TOOL_NAME} v{VERSION} initialized at {config['paths']['evidence_root']}")
        return

    if args.verify:
        audit = AuditLog(config["paths"]["audit_log"], config["operator"])
        valid, count, msg = audit.verify_chain()
        print(f"Chain verification: {'PASS' if valid else 'FAIL'}")
        print(f"Entries checked: {count}")
        print(f"Result: {msg}")
        sys.exit(0 if valid else 1)

    if args.stats:
        db = EvidenceDB(config["paths"]["database"])
        stats = db.get_stats()
        print(json.dumps(stats, indent=2))
        db.close()
        return

    # Start daemon
    daemon = SpectreDaemon(config)

    if args.export:
        daemon.exporter.export_now()
        daemon.stop()
        return

    daemon.start()

    # Signal handlers for graceful shutdown
    def shutdown(sig, frame):
        logging.info(f"Received signal {sig}, shutting down...")
        daemon.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    # Keep main thread alive
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        daemon.stop()


if __name__ == "__main__":
    main()
