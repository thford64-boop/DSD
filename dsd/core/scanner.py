"""
dsd/core/scanner.py
====================
Network scanner module wrapping python-nmap.

Responsibilities:
- Detect whether Nmap is installed on the host system
- Run scans using predefined profiles
- Parse XML output into structured Python data
- Generate plain-English explanations of findings
"""

import subprocess
import shutil
import logging
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime

logger = logging.getLogger(__name__)


# ------------------------------------------------------------------ #
#  Data classes                                                         #
# ------------------------------------------------------------------ #

@dataclass
class PortInfo:
    """Information about a single port found during a scan."""
    port: int
    protocol: str
    state: str
    service: str
    version: str
    explanation: str = ""


@dataclass
class HostResult:
    """Information about a single discovered host."""
    ip_address: str
    hostname: str
    state: str
    os_guess: str
    ports: list[PortInfo] = field(default_factory=list)
    explanation: str = ""

    def to_dict(self) -> dict:
        """Convert to a JSON-serialisable dict."""
        return {
            "ip_address": self.ip_address,
            "hostname": self.hostname,
            "state": self.state,
            "os_guess": self.os_guess,
            "ports": [
                {
                    "port": p.port,
                    "protocol": p.protocol,
                    "state": p.state,
                    "service": p.service,
                    "version": p.version,
                }
                for p in self.ports
            ],
        }


@dataclass
class ScanResult:
    """Complete result of a single scan."""
    target: str
    profile: str
    started_at: str
    finished_at: str
    hosts: list[HostResult] = field(default_factory=list)
    raw_xml: str = ""
    error: Optional[str] = None

    @property
    def host_count(self) -> int:
        return len(self.hosts)

    @property
    def open_port_count(self) -> int:
        return sum(
            1 for h in self.hosts for p in h.ports if p.state == "open"
        )


# ------------------------------------------------------------------ #
#  Scan profiles                                                        #
# ------------------------------------------------------------------ #

SCAN_PROFILES: dict[str, dict] = {
    "host_discovery": {
        "label": "Host Discovery",
        "description": "Quickly find which hosts are alive on the network (ping scan, no port scan).",
        "args": "-sn",
    },
    "quick": {
        "label": "Quick Scan",
        "description": "Scan the most common 100 ports — fast and low-noise.",
        "args": "-F",
    },
    "service_detection": {
        "label": "Service Detection",
        "description": "Identify services and their versions running on open ports.",
        "args": "-sV --version-intensity 5",
    },
    "full": {
        "label": "Full Port Scan",
        "description": "Scan all 65,535 ports with service detection — thorough but slow.",
        "args": "-p- -sV",
    },
}


# ------------------------------------------------------------------ #
#  Known-service explanations                                           #
# ------------------------------------------------------------------ #

SERVICE_EXPLANATIONS: dict[str, str] = {
    "ssh":   "SSH (port {port}) allows remote command-line access. Ensure only authorised users can connect and disable password authentication in favour of key-based login.",
    "ftp":   "FTP (port {port}) transfers files in plain text. Consider replacing it with SFTP or FTPS to encrypt data in transit.",
    "http":  "HTTP (port {port}) serves unencrypted web traffic. Consider enforcing HTTPS to protect data and user credentials.",
    "https": "HTTPS (port {port}) serves encrypted web traffic — good. Verify the TLS certificate is up to date.",
    "smtp":  "SMTP (port {port}) sends email. Ensure relaying is restricted to prevent spam abuse.",
    "dns":   "DNS (port {port}) resolves domain names. Restrict zone transfers to authorised name servers only.",
    "rdp":   "RDP (port {port}) enables remote desktop access. Limit exposure to VPN users and enforce MFA.",
    "smb":   "SMB (port {port}) is a Windows file-sharing protocol. Disable SMBv1 and restrict access to required systems.",
    "mysql": "MySQL (port {port}) is a database server. Never expose it directly to the internet; use a firewall rule.",
    "mssql": "MSSQL (port {port}) is a Microsoft SQL Server. Apply the same caution as MySQL above.",
    "telnet":"Telnet (port {port}) transmits data in plain text. Replace with SSH immediately.",
}


def nmap_available() -> bool:
    """Return True if the nmap binary is on the system PATH."""
    return shutil.which("nmap") is not None


# ------------------------------------------------------------------ #
#  Scanner class                                                        #
# ------------------------------------------------------------------ #

class NetworkScanner:
    """
    Wrapper around the system nmap binary.

    Usage::

        scanner = NetworkScanner()
        result = scanner.run_scan("192.168.1.0/24", "quick")
    """

    def __init__(self) -> None:
        self._nmap_path = shutil.which("nmap") or "nmap"

    # ------------------------------------------------------------------ #

    def run_scan(self, target: str, profile_key: str) -> ScanResult:
        """
        Execute an Nmap scan and return a structured ScanResult.

        Parameters
        ----------
        target:
            IP address, hostname, or CIDR range (e.g. ``192.168.1.0/24``).
        profile_key:
            One of the keys in ``SCAN_PROFILES``.
        """
        if profile_key not in SCAN_PROFILES:
            raise ValueError(f"Unknown scan profile: {profile_key}")

        profile = SCAN_PROFILES[profile_key]
        started_at = datetime.now().isoformat()

        # Build the command — always request XML output
        cmd = [
            self._nmap_path,
            *profile["args"].split(),
            "-oX", "-",   # XML to stdout
            target,
        ]

        logger.info("Running: %s", " ".join(cmd))

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300,   # 5-minute hard timeout
            )
        except FileNotFoundError:
            return ScanResult(
                target=target,
                profile=profile_key,
                started_at=started_at,
                finished_at=datetime.now().isoformat(),
                error="Nmap binary not found. Please install Nmap and ensure it is on your PATH.",
            )
        except subprocess.TimeoutExpired:
            return ScanResult(
                target=target,
                profile=profile_key,
                started_at=started_at,
                finished_at=datetime.now().isoformat(),
                error="Scan timed out after 5 minutes.",
            )

        finished_at = datetime.now().isoformat()

        if proc.returncode != 0:
            return ScanResult(
                target=target,
                profile=profile_key,
                started_at=started_at,
                finished_at=finished_at,
                error=f"Nmap returned error code {proc.returncode}: {proc.stderr.strip()}",
            )

        hosts = self._parse_xml(proc.stdout)
        result = ScanResult(
            target=target,
            profile=profile_key,
            started_at=started_at,
            finished_at=finished_at,
            hosts=hosts,
            raw_xml=proc.stdout,
        )
        return result

    # ------------------------------------------------------------------ #

    def _parse_xml(self, xml_text: str) -> list[HostResult]:
        """Parse Nmap XML output into a list of HostResult objects."""
        hosts: list[HostResult] = []
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as exc:
            logger.error("Failed to parse Nmap XML: %s", exc)
            return hosts

        for host_el in root.iter("host"):
            ip = ""
            hostname = ""
            state = "unknown"
            os_guess = "Unknown"

            # IP address
            for addr_el in host_el.findall("address"):
                if addr_el.get("addrtype") == "ipv4":
                    ip = addr_el.get("addr", "")

            # Hostname
            hostnames_el = host_el.find("hostnames")
            if hostnames_el is not None:
                for hn in hostnames_el.findall("hostname"):
                    hostname = hn.get("name", "")
                    break

            # Status
            status_el = host_el.find("status")
            if status_el is not None:
                state = status_el.get("state", "unknown")

            # OS guess
            os_el = host_el.find("os")
            if os_el is not None:
                osmatch = os_el.find("osmatch")
                if osmatch is not None:
                    os_guess = osmatch.get("name", "Unknown")

            # Ports
            ports: list[PortInfo] = []
            ports_el = host_el.find("ports")
            if ports_el is not None:
                for port_el in ports_el.findall("port"):
                    port_id = int(port_el.get("portid", 0))
                    proto = port_el.get("protocol", "tcp")
                    state_el = port_el.find("state")
                    port_state = state_el.get("state", "unknown") if state_el is not None else "unknown"
                    service_el = port_el.find("service")
                    svc_name = ""
                    svc_version = ""
                    if service_el is not None:
                        svc_name = service_el.get("name", "")
                        product = service_el.get("product", "")
                        version = service_el.get("version", "")
                        svc_version = f"{product} {version}".strip()

                    explanation = self._explain_port(port_id, svc_name)
                    ports.append(
                        PortInfo(
                            port=port_id,
                            protocol=proto,
                            state=port_state,
                            service=svc_name,
                            version=svc_version,
                            explanation=explanation,
                        )
                    )

            host_result = HostResult(
                ip_address=ip,
                hostname=hostname,
                state=state,
                os_guess=os_guess,
                ports=ports,
                explanation=self._explain_host(ip, state, ports),
            )
            hosts.append(host_result)

        return hosts

    # ------------------------------------------------------------------ #

    def _explain_port(self, port: int, service: str) -> str:
        """Return a plain-English explanation for a service/port."""
        template = SERVICE_EXPLANATIONS.get(service.lower())
        if template:
            return template.format(port=port)
        return (
            f"Port {port} is open and running '{service or 'an unknown service'}'. "
            "Verify this port should be accessible and restrict it if it is not needed."
        )

    def _explain_host(self, ip: str, state: str, ports: list[PortInfo]) -> str:
        """Return a top-level explanation for a discovered host."""
        if state != "up":
            return f"Host {ip} did not respond — it may be offline or blocking pings."
        open_ports = [p for p in ports if p.state == "open"]
        if not open_ports:
            return f"Host {ip} is online but no open ports were found in this scan."
        return (
            f"Host {ip} is online with {len(open_ports)} open port(s). "
            "Review each service below and close any that are not required."
        )
