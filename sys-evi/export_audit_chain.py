#!/usr/bin/env python3
"""
SPECTRE Audit Chain Exporter
==============================
Extracts, verifies, and formats the hash-chained audit log for
court submission. Outputs both machine-readable JSON and a
human-readable text report.

Usage:
    python3 export_audit_chain.py audit.jsonl
    python3 export_audit_chain.py audit.jsonl --output chain-report.txt
    python3 export_audit_chain.py audit.jsonl --format json --output chain.json
    python3 export_audit_chain.py audit.jsonl --verify-only
"""

import argparse
import hashlib
import json
import sys
from datetime import datetime


def verify_chain(log_path: str) -> tuple:
    """
    Verify the complete audit chain.
    Returns (is_valid, entries, breaks, details).
    """
    entries = []
    prev_hash = "GENESIS"
    breaks = []

    with open(log_path, 'r') as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue

            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                breaks.append({
                    "line": line_num,
                    "error": "JSON parse error",
                    "content": line[:100],
                })
                continue

            # Verify chain link
            chain_ok = entry.get("previous_hash") == prev_hash

            # Verify self-hash
            stored_hash = entry.get("entry_hash", "")
            entry_copy = dict(entry)
            del entry_copy["entry_hash"]
            canonical = json.dumps(entry_copy, sort_keys=True, separators=(',', ':'))
            computed_hash = hashlib.sha256(canonical.encode('utf-8')).hexdigest()
            hash_ok = stored_hash == computed_hash

            entry_info = {
                "line": line_num,
                "entry_num": entry.get("entry_num"),
                "timestamp": entry.get("timestamp"),
                "event_type": entry.get("event_type"),
                "operator": entry.get("operator"),
                "vm_name": entry.get("vm_name"),
                "evidence_id": entry.get("evidence_id"),
                "entry_hash": stored_hash,
                "previous_hash": entry.get("previous_hash"),
                "chain_valid": chain_ok,
                "hash_valid": hash_ok,
                "details": entry.get("details", {}),
            }

            if not chain_ok:
                breaks.append({
                    "line": line_num,
                    "entry_num": entry.get("entry_num"),
                    "error": "Chain link broken",
                    "expected_prev": prev_hash[:24] + "...",
                    "actual_prev": entry.get("previous_hash", "MISSING")[:24] + "...",
                })

            if not hash_ok:
                breaks.append({
                    "line": line_num,
                    "entry_num": entry.get("entry_num"),
                    "error": "Entry hash mismatch",
                    "stored": stored_hash[:24] + "...",
                    "computed": computed_hash[:24] + "...",
                })

            entries.append(entry_info)
            prev_hash = stored_hash

    is_valid = len(breaks) == 0
    return is_valid, entries, breaks


def format_text_report(is_valid, entries, breaks, log_path) -> str:
    """Generate a human-readable text report."""
    lines = []
    lines.append("=" * 72)
    lines.append("SPECTRE — Audit Chain Verification Report")
    lines.append("=" * 72)
    lines.append("")
    lines.append(f"Source:       {log_path}")
    lines.append(f"Verified:     {datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')}")
    lines.append(f"Entries:      {len(entries)}")
    lines.append(f"Chain Intact: {'YES' if is_valid else 'NO — BREAKS DETECTED'}")
    lines.append(f"Breaks Found: {len(breaks)}")
    lines.append("")

    if breaks:
        lines.append("-" * 72)
        lines.append("CHAIN BREAKS (evidence of potential tampering)")
        lines.append("-" * 72)
        for b in breaks:
            lines.append(f"  Line {b['line']}: {b['error']}")
            for k, v in b.items():
                if k not in ("line", "error"):
                    lines.append(f"    {k}: {v}")
            lines.append("")

    lines.append("-" * 72)
    lines.append("COMPLETE AUDIT LOG")
    lines.append("-" * 72)
    lines.append("")

    for e in entries:
        chain_mark = "✓" if e["chain_valid"] and e["hash_valid"] else "✗"
        lines.append(f"[{chain_mark}] Entry #{e['entry_num']}")
        lines.append(f"    Time:        {e['timestamp']}")
        lines.append(f"    Event:       {e['event_type']}")
        lines.append(f"    Operator:    {e['operator']}")
        lines.append(f"    VM:          {e['vm_name']}")
        if e['evidence_id']:
            lines.append(f"    Evidence ID: {e['evidence_id']}")
        lines.append(f"    Hash:        {e['entry_hash'][:32]}...")
        lines.append(f"    Prev Hash:   {e['previous_hash'][:32]}...")
        lines.append(f"    Chain OK:    {e['chain_valid']}")
        lines.append(f"    Hash OK:     {e['hash_valid']}")

        # Summarize details
        details = e.get("details", {})
        if details:
            summary_parts = []
            if "url" in details:
                summary_parts.append(f"URL: {details['url'][:60]}")
            if "sha256" in details:
                summary_parts.append(f"Content SHA-256: {details['sha256'][:20]}...")
            if "target_vm" in details:
                summary_parts.append(f"Target: {details['target_vm']}")
            if "evidence_count" in details:
                summary_parts.append(f"Items: {details['evidence_count']}")
            if "version" in details:
                summary_parts.append(f"Version: {details['version']}")
            for part in summary_parts:
                lines.append(f"    Detail:      {part}")

        lines.append("")

    lines.append("=" * 72)
    if is_valid:
        lines.append("RESULT: CHAIN INTEGRITY VERIFIED")
        lines.append("All entries are properly linked and self-consistent.")
    else:
        lines.append("RESULT: CHAIN INTEGRITY FAILED")
        lines.append(f"{len(breaks)} break(s) detected — evidence may have been altered.")
    lines.append("=" * 72)

    return "\n".join(lines)


def format_json_report(is_valid, entries, breaks, log_path) -> str:
    """Generate a machine-readable JSON report."""
    report = {
        "report_type": "SPECTRE Audit Chain Verification",
        "source_file": log_path,
        "verification_time": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_entries": len(entries),
        "chain_intact": is_valid,
        "breaks": breaks,
        "entries": entries,
    }
    return json.dumps(report, indent=2, default=str)


def main():
    parser = argparse.ArgumentParser(
        description="SPECTRE Audit Chain Exporter — verify and format audit logs for court"
    )
    parser.add_argument("audit_log", help="Path to audit.jsonl")
    parser.add_argument("--output", "-o", default=None, help="Output file path")
    parser.add_argument("--format", "-f", choices=["text", "json"], default="text",
                        help="Output format (default: text)")
    parser.add_argument("--verify-only", action="store_true",
                        help="Only verify chain, print result, exit")

    args = parser.parse_args()

    is_valid, entries, breaks = verify_chain(args.audit_log)

    if args.verify_only:
        print(f"Chain: {'INTACT' if is_valid else 'BROKEN'}")
        print(f"Entries: {len(entries)}")
        print(f"Breaks: {len(breaks)}")
        for b in breaks:
            print(f"  - Line {b['line']}: {b['error']}")
        sys.exit(0 if is_valid else 1)

    if args.format == "json":
        output = format_json_report(is_valid, entries, breaks, args.audit_log)
    else:
        output = format_text_report(is_valid, entries, breaks, args.audit_log)

    if args.output:
        with open(args.output, 'w') as f:
            f.write(output)
        print(f"Report written to: {args.output}")
        print(f"Chain integrity: {'VERIFIED' if is_valid else 'BROKEN'}")
    else:
        print(output)

    sys.exit(0 if is_valid else 1)


if __name__ == "__main__":
    main()
