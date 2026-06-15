"""
dsd/core/recommendations.py
============================
Generates defensive security recommendations from scan and capture results.

Each recommendation has:
- severity: 'critical', 'warning', or 'info'
- title:    Short summary
- description: Full plain-English explanation and suggested action
"""

from dataclasses import dataclass
from typing import Optional


@dataclass
class Recommendation:
    severity: str       # 'critical' | 'warning' | 'info'
    title: str
    description: str
    source: str = ""    # e.g. "192.168.1.1:23/tcp"


# ------------------------------------------------------------------ #
#  Severity colour/icon helpers (used by the UI)                       #
# ------------------------------------------------------------------ #

SEVERITY_COLOURS = {
    "critical": "#e74c3c",
    "warning":  "#f39c12",
    "info":     "#2980b9",
}

SEVERITY_ICONS = {
    "critical": "🔴",
    "warning":  "🟡",
    "info":     "🔵",
}


# ------------------------------------------------------------------ #
#  Rules                                                                #
# ------------------------------------------------------------------ #

# Port-based rules: (port, protocol, severity, title, description)
PORT_RULES: list[tuple[int, str, str, str, str]] = [
    (23, "tcp", "critical",
     "Telnet is enabled (port 23)",
     "Telnet transmits all data — including usernames and passwords — in plain text. "
     "Anyone on the same network segment can intercept this traffic. "
     "Disable Telnet and replace it with SSH."),

    (21, "tcp", "warning",
     "FTP is enabled (port 21)",
     "FTP transfers files and credentials without encryption. "
     "Replace FTP with SFTP (SSH File Transfer Protocol) or FTPS. "
     "If FTP must remain, restrict access by IP address and use strong passwords."),

    (20, "tcp", "warning",
     "FTP Data channel open (port 20)",
     "FTP data transfers are unencrypted. See the FTP (port 21) recommendation."),

    (3389, "tcp", "warning",
     "RDP is exposed (port 3389)",
     "Remote Desktop Protocol is a frequent brute-force target. "
     "Move RDP behind a VPN so it is not directly accessible from the internet. "
     "Enable Network Level Authentication (NLA) and enforce multi-factor authentication."),

    (445, "tcp", "warning",
     "SMB is exposed (port 445)",
     "Windows file sharing (SMB) has a history of critical vulnerabilities (e.g. EternalBlue/WannaCry). "
     "Ensure SMBv1 is completely disabled. Restrict port 445 to trusted internal hosts via firewall rules."),

    (139, "tcp", "warning",
     "NetBIOS Session Service exposed (port 139)",
     "Legacy Windows networking protocol. Disable NetBIOS over TCP/IP unless required for legacy compatibility."),

    (1433, "tcp", "critical",
     "MSSQL exposed to network (port 1433)",
     "A database server should never be directly accessible from untrusted networks. "
     "Place a firewall rule restricting access to the application servers that need it."),

    (3306, "tcp", "critical",
     "MySQL exposed to network (port 3306)",
     "As above — database ports must be firewalled. "
     "Bind MySQL to 127.0.0.1 or a private interface only."),

    (5432, "tcp", "warning",
     "PostgreSQL exposed to network (port 5432)",
     "Restrict access to the application servers that require it. "
     "Review pg_hba.conf to ensure only authorised hosts can connect."),

    (6379, "tcp", "critical",
     "Redis exposed to network (port 6379)",
     "Redis has no authentication by default and has been used in many real-world breaches. "
     "Bind Redis to localhost or enable AUTH and TLS."),

    (27017, "tcp", "critical",
     "MongoDB exposed to network (port 27017)",
     "MongoDB instances without authentication enabled have been widely exploited. "
     "Enable authentication, restrict the bind address, and firewall the port."),

    (80, "tcp", "info",
     "Unencrypted HTTP service (port 80)",
     "Traffic on port 80 is sent in plain text. "
     "Redirect all HTTP requests to HTTPS and obtain a TLS certificate if you have not already."),

    (8080, "tcp", "info",
     "HTTP alternate port open (port 8080)",
     "Ensure this is intentional. If serving a web application, enforce HTTPS."),

    (111, "tcp", "warning",
     "RPC portmapper exposed (port 111)",
     "The RPC portmapper can reveal information about running services. "
     "Restrict access with a firewall unless NFS or other RPC services are required."),

    (2049, "tcp", "warning",
     "NFS exposed (port 2049)",
     "NFS shares can expose sensitive data if misconfigured. "
     "Restrict access to trusted hosts and verify /etc/exports entries."),
]


# ------------------------------------------------------------------ #
#  General recommendations always included                              #
# ------------------------------------------------------------------ #

GENERAL_RECOMMENDATIONS: list[Recommendation] = [
    Recommendation(
        severity="info",
        title="Keep software and firmware up to date",
        description=(
            "Regularly apply security patches for your operating system, firmware, "
            "and all installed services. Most successful attacks exploit known, "
            "patched vulnerabilities that have not yet been applied."
        ),
    ),
    Recommendation(
        severity="info",
        title="Enable host-based firewalls",
        description=(
            "Ensure every system runs a host-based firewall (e.g. Windows Defender Firewall, "
            "ufw on Linux) in addition to any network-level firewall. "
            "Use a default-deny stance and only open ports explicitly required."
        ),
    ),
    Recommendation(
        severity="info",
        title="Enforce strong authentication",
        description=(
            "Use long, unique passwords for every account. "
            "Enable multi-factor authentication (MFA/2FA) on all internet-facing services "
            "and privileged accounts. Consider a password manager."
        ),
    ),
    Recommendation(
        severity="info",
        title="Minimise the attack surface",
        description=(
            "Disable or uninstall services, features, and software that are not actively used. "
            "Every open port and running service is a potential entry point."
        ),
    ),
    Recommendation(
        severity="info",
        title="Monitor and log activity",
        description=(
            "Enable logging on network devices, servers, and authentication systems. "
            "Review logs regularly or use a SIEM/log-aggregation tool to detect anomalies. "
            "Ensure logs are stored securely and not modifiable by an attacker."
        ),
    ),
    Recommendation(
        severity="info",
        title="Back up your data",
        description=(
            "Maintain regular, tested backups of critical data. "
            "Follow the 3-2-1 rule: 3 copies, 2 different media types, 1 off-site. "
            "Test restoration regularly — a backup you have never restored may be unreadable."
        ),
    ),
]


# ------------------------------------------------------------------ #
#  Engine                                                               #
# ------------------------------------------------------------------ #

class RecommendationEngine:
    """
    Generate security recommendations from scan and capture data.

    Usage::

        engine = RecommendationEngine()
        recs = engine.from_scan_hosts(host_list)
    """

    def from_scan_hosts(self, hosts: list[dict]) -> list[Recommendation]:
        """
        Build recommendations from a list of host dicts.

        Each dict should have at minimum::

            {
                "ip_address": str,
                "ports": [{"port": int, "protocol": str, "state": str}, ...]
            }
        """
        recs: list[Recommendation] = []
        seen_titles: set[str] = set()

        for host in hosts:
            ip = host.get("ip_address", "")
            ports = host.get("ports", [])

            for port_info in ports:
                if port_info.get("state") != "open":
                    continue
                port_num = port_info.get("port", 0)
                proto = port_info.get("protocol", "tcp")

                for rule_port, rule_proto, sev, title, desc in PORT_RULES:
                    if port_num == rule_port and proto == rule_proto:
                        key = f"{title}@{ip}"
                        if key not in seen_titles:
                            seen_titles.add(key)
                            recs.append(
                                Recommendation(
                                    severity=sev,
                                    title=title,
                                    description=desc,
                                    source=f"{ip}:{port_num}/{proto}",
                                )
                            )

        # Add general recommendations always
        for rec in GENERAL_RECOMMENDATIONS:
            recs.append(rec)

        # Sort: critical → warning → info
        order = {"critical": 0, "warning": 1, "info": 2}
        recs.sort(key=lambda r: order.get(r.severity, 3))
        return recs

    def from_capture(self, protocols: list[str]) -> list[Recommendation]:
        """
        Build recommendations from a list of protocol names found in a capture.
        """
        recs: list[Recommendation] = []
        proto_set = {p.upper() for p in protocols}

        if "TELNET" in proto_set:
            recs.append(Recommendation(
                severity="critical",
                title="Telnet traffic detected in capture",
                description=(
                    "Telnet traffic was observed in this packet capture. "
                    "All Telnet sessions are transmitted in plain text — usernames, "
                    "passwords, and all commands are visible to any observer on the path. "
                    "Migrate to SSH immediately."
                ),
                source="capture",
            ))

        if "FTP" in proto_set or "FTP-DATA" in proto_set:
            recs.append(Recommendation(
                severity="warning",
                title="FTP traffic detected in capture",
                description=(
                    "Unencrypted file-transfer traffic was observed. "
                    "Replace FTP with SFTP or FTPS to encrypt credentials and file contents."
                ),
                source="capture",
            ))

        if "HTTP" in proto_set:
            recs.append(Recommendation(
                severity="warning",
                title="Unencrypted HTTP traffic detected",
                description=(
                    "Plain HTTP traffic was observed. Any data — including cookies and "
                    "form fields — is visible to network observers. "
                    "Enforce HTTPS everywhere and use HSTS."
                ),
                source="capture",
            ))

        if "SMB" in proto_set:
            recs.append(Recommendation(
                severity="warning",
                title="SMB file-sharing traffic detected",
                description=(
                    "SMB traffic was observed. Ensure SMBv1 is disabled and that "
                    "SMB traffic is restricted to internal, trusted hosts."
                ),
                source="capture",
            ))

        if "RDP" in proto_set:
            recs.append(Recommendation(
                severity="warning",
                title="RDP remote-desktop traffic detected",
                description=(
                    "RDP sessions were observed in the capture. "
                    "Ensure RDP is not accessible from the internet without a VPN "
                    "and that MFA is enforced."
                ),
                source="capture",
            ))

        # Always append general recommendations
        for rec in GENERAL_RECOMMENDATIONS:
            recs.append(rec)

        order = {"critical": 0, "warning": 1, "info": 2}
        recs.sort(key=lambda r: order.get(r.severity, 3))
        return recs
