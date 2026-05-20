#!/usr/bin/env python3
"""
SPECTRE Tor Circuit Resolver
================================
Queries the Tor control port to capture circuit metadata for evidence records.
Works with Tor Browser (port 9150/9151) and system Tor (port 9050/9051).
Whonix gateway uses control socket at /var/run/tor/control.

Circuit data is attached to evidence records when is_tor=True.
Respects config.capture.tor.redact_circuit_ips — when True, relay IPs
are replaced with fingerprint-only identifiers.

Usage:
    from daemon.tor_circuit import TorCircuitResolver
    resolver = TorCircuitResolver(redact_ips=True)
    info = resolver.get_circuit_info()
"""

import logging
import re
import socket
from typing import Dict, List, Optional

# ---------------------------------------------------------------------------
# Default Tor Ports
# ---------------------------------------------------------------------------

# Tor Browser SOCKS and control ports
TOR_BROWSER_SOCKS = 9150
TOR_BROWSER_CONTROL = 9151

# System Tor (standalone or Whonix)
SYSTEM_TOR_SOCKS = 9050
SYSTEM_TOR_CONTROL = 9051

# Whonix control socket
WHONIX_CONTROL_SOCKET = "/var/run/tor/control"

# Default control auth (Tor Browser uses no auth or cookie)
DEFAULT_AUTH_METHODS = ["", "SAFECOOKIE"]


# ---------------------------------------------------------------------------
# Tor Circuit Resolver
# ---------------------------------------------------------------------------

class TorCircuitResolver:
    """
    Connects to the Tor control port and retrieves circuit information.
    Designed for forensic evidence metadata — captures the relay chain
    used for a given connection.
    """

    def __init__(self, control_port: int = None,
                 control_socket: str = None,
                 auth_password: str = None,
                 redact_ips: bool = True):
        self.control_port = control_port
        self.control_socket = control_socket
        self.auth_password = auth_password
        self.redact_ips = redact_ips
        self._conn = None

    def get_circuit_info(self) -> Dict:
        """
        Retrieve current Tor circuit information.
        Returns a dict with circuit metadata suitable for evidence records.
        """
        result = {
            "tor_available": False,
            "socks_port": None,
            "control_port": None,
            "circuits": [],
            "exit_node": None,
            "exit_country": None,
            "guard_node": None,
            "circuit_count": 0,
            "tor_version": None,
            "error": None,
        }

        try:
            self._connect()
            self._authenticate()
            result["tor_available"] = True

            # Get Tor version
            result["tor_version"] = self._command("GETINFO version")

            # Get SOCKS listeners
            socks_info = self._command("GETINFO net/listeners/socks")
            if socks_info:
                # Parse "250-net/listeners/socks="127.0.0.1:9150""
                port_match = re.search(r':(\d+)', socks_info)
                if port_match:
                    result["socks_port"] = int(port_match.group(1))

            result["control_port"] = self.control_port

            # Get active circuits
            circuits_raw = self._command("GETINFO circuit-status")
            if circuits_raw:
                result["circuits"] = self._parse_circuits(circuits_raw)
                result["circuit_count"] = len(result["circuits"])

                # Find the most recent BUILT circuit for exit/guard info
                built = [c for c in result["circuits"]
                         if c.get("status") == "BUILT"]
                if built:
                    latest = built[-1]
                    relays = latest.get("relays", [])
                    if relays:
                        result["guard_node"] = relays[0]
                        result["exit_node"] = relays[-1]

            # Get exit country if available
            if result["exit_node"]:
                fp = result["exit_node"].get("fingerprint", "")
                if fp:
                    country = self._command(
                        f"GETINFO ip-to-country/{fp}"
                    )
                    if country and "=" in country:
                        result["exit_country"] = country.split("=")[-1].strip()

        except Exception as e:
            result["error"] = str(e)
            logging.debug(f"Tor circuit query failed: {e}")
        finally:
            self._disconnect()

        return result

    def is_tor_running(self) -> bool:
        """Quick check: is Tor control port reachable?"""
        try:
            self._connect()
            self._disconnect()
            return True
        except Exception:
            return False

    # -----------------------------------------------------------------------
    # Control Port Communication
    # -----------------------------------------------------------------------

    def _connect(self):
        """Connect to Tor control port or socket."""
        # Try control socket first (Whonix)
        if self.control_socket:
            try:
                self._conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self._conn.settimeout(3.0)
                self._conn.connect(self.control_socket)
                return
            except Exception:
                self._conn = None

        # Try specified port, then auto-detect
        ports = []
        if self.control_port:
            ports.append(self.control_port)
        ports.extend([
            TOR_BROWSER_CONTROL,   # 9151 — Tor Browser
            SYSTEM_TOR_CONTROL,    # 9051 — system Tor
        ])

        for port in ports:
            try:
                self._conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self._conn.settimeout(3.0)
                self._conn.connect(("127.0.0.1", port))
                self.control_port = port
                return
            except Exception:
                self._conn = None
                continue

        # Last resort: try Whonix socket
        import os
        for sock_path in [WHONIX_CONTROL_SOCKET,
                          "/run/tor/control",
                          "/var/run/tor/control"]:
            if os.path.exists(sock_path):
                try:
                    self._conn = socket.socket(
                        socket.AF_UNIX, socket.SOCK_STREAM
                    )
                    self._conn.settimeout(3.0)
                    self._conn.connect(sock_path)
                    self.control_socket = sock_path
                    return
                except Exception:
                    self._conn = None

        raise ConnectionError("Cannot reach Tor control port")

    def _disconnect(self):
        if self._conn:
            try:
                self._send("QUIT")
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def _authenticate(self):
        """Authenticate to the Tor control port."""
        if self.auth_password:
            resp = self._send(f'AUTHENTICATE "{self.auth_password}"')
        else:
            # Try no-auth first (common for Tor Browser)
            resp = self._send('AUTHENTICATE')

        if resp and "250" in resp:
            return

        # Try cookie auth
        try:
            import os
            for cookie_path in [
                os.path.expanduser(
                    "~/.tor-browser/Browser/TorBrowser/"
                    "Data/Tor/control_auth_cookie"
                ),
                "/var/run/tor/control.authcookie",
                os.path.expanduser("~/.tor/control_auth_cookie"),
            ]:
                if os.path.exists(cookie_path):
                    with open(cookie_path, "rb") as f:
                        cookie = f.read().hex()
                    resp = self._send(f"AUTHENTICATE {cookie}")
                    if resp and "250" in resp:
                        return
        except Exception:
            pass

        raise PermissionError("Tor control authentication failed")

    def _send(self, command: str) -> str:
        """Send a command and read the response."""
        self._conn.sendall((command + "\r\n").encode())
        return self._recv()

    def _recv(self) -> str:
        """Read response lines until we get a final status line."""
        data = b""
        while True:
            chunk = self._conn.recv(4096)
            if not chunk:
                break
            data += chunk
            # Final line matches "250 OK" or "NNN message"
            lines = data.decode("utf-8", errors="replace").split("\r\n")
            for line in lines:
                if re.match(r'^\d{3} ', line):
                    return data.decode("utf-8", errors="replace")
            if len(data) > 65536:
                break
        return data.decode("utf-8", errors="replace")

    def _command(self, cmd: str) -> Optional[str]:
        """Send a GETINFO command and parse the response value."""
        try:
            resp = self._send(cmd)
            if not resp:
                return None
            # Parse "250-key=value" or "250+key=\r\nvalue\r\n.\r\n"
            for line in resp.split("\r\n"):
                if "=" in line and line.startswith("250"):
                    return line.split("=", 1)[1].strip()
            return None
        except Exception:
            return None

    # -----------------------------------------------------------------------
    # Circuit Parsing
    # -----------------------------------------------------------------------

    def _parse_circuits(self, raw: str) -> List[Dict]:
        """
        Parse GETINFO circuit-status output.
        Format: CircID Status Path BuildFlags Purpose ...
        """
        circuits = []
        for line in raw.split("\r\n"):
            line = line.strip()
            # Skip status prefix and empty lines
            if line.startswith("250+") or line.startswith("250 ") or \
               line == "." or not line:
                continue
            if line.startswith("250-"):
                line = line[4:]

            parts = line.split()
            if len(parts) < 3:
                continue

            try:
                circ_id = parts[0]
                status = parts[1]

                # Parse relay path: $fingerprint~name,$fingerprint~name,...
                path_str = parts[2] if len(parts) > 2 else ""
                relays = []
                for relay in path_str.split(","):
                    relay = relay.strip()
                    if not relay:
                        continue
                    r = self._parse_relay(relay)
                    if r:
                        relays.append(r)

                # Parse build flags and purpose
                build_flags = ""
                purpose = ""
                for part in parts[3:]:
                    if part.startswith("BUILD_FLAGS="):
                        build_flags = part.split("=", 1)[1]
                    elif part.startswith("PURPOSE="):
                        purpose = part.split("=", 1)[1]

                circuits.append({
                    "circuit_id": circ_id,
                    "status": status,
                    "relays": relays,
                    "relay_count": len(relays),
                    "build_flags": build_flags,
                    "purpose": purpose,
                })
            except Exception:
                continue

        return circuits

    def _parse_relay(self, relay_str: str) -> Optional[Dict]:
        """Parse a single relay entry like $FP~Name or $FP=IP~Name."""
        relay = {"fingerprint": "", "name": "", "ip": ""}

        # $FINGERPRINT~Name or $FINGERPRINT=IP~Name
        match = re.match(
            r'\$([A-Fa-f0-9]+)(?:=([^~]+))?~?(.+)?', relay_str
        )
        if not match:
            return None

        relay["fingerprint"] = match.group(1)
        if match.group(2):
            ip = match.group(2)
            relay["ip"] = "[REDACTED]" if self.redact_ips else ip
        relay["name"] = match.group(3) or ""

        return relay


# ---------------------------------------------------------------------------
# Convenience function for daemon integration
# ---------------------------------------------------------------------------

def capture_tor_metadata(redact_ips: bool = True) -> Dict:
    """
    One-call function for the daemon to get Tor circuit metadata.
    Returns a dict safe to embed in evidence records.
    """
    resolver = TorCircuitResolver(redact_ips=redact_ips)
    info = resolver.get_circuit_info()

    # Flatten to evidence-friendly format
    return {
        "tor_available": info["tor_available"],
        "tor_version": info["tor_version"],
        "socks_port": info["socks_port"],
        "circuit_count": info["circuit_count"],
        "guard_node": _relay_summary(info.get("guard_node")),
        "exit_node": _relay_summary(info.get("exit_node")),
        "exit_country": info.get("exit_country"),
        "circuits": [
            {
                "id": c["circuit_id"],
                "status": c["status"],
                "hops": c["relay_count"],
                "purpose": c["purpose"],
                "relays": [_relay_summary(r) for r in c.get("relays", [])],
            }
            for c in info.get("circuits", [])
            if c.get("status") == "BUILT"
        ],
    }


def _relay_summary(relay: Optional[Dict]) -> Optional[str]:
    """Format a relay dict as a compact string for evidence records."""
    if not relay:
        return None
    parts = []
    if relay.get("name"):
        parts.append(relay["name"])
    if relay.get("fingerprint"):
        parts.append(f"${relay['fingerprint'][:8]}...")
    if relay.get("ip") and relay["ip"] != "[REDACTED]":
        parts.append(relay["ip"])
    elif relay.get("ip") == "[REDACTED]":
        parts.append("[REDACTED]")
    return " ".join(parts) if parts else None
