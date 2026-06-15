"""
dsd/core/packet_analyzer.py
============================
Packet capture analysis using Scapy.

Analyses .pcap / .pcapng files and returns structured statistics:
- Protocol distribution
- Top talkers (src/dst IPs)
- Traffic timeline
- Plain-English explanations
"""

import logging
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from datetime import datetime

logger = logging.getLogger(__name__)


@dataclass
class ProtocolStat:
    name: str
    count: int
    percentage: float


@dataclass
class IPStat:
    ip: str
    sent: int
    received: int

    @property
    def total(self) -> int:
        return self.sent + self.received


@dataclass
class TimelineBucket:
    timestamp: str   # ISO format, truncated to second
    packet_count: int
    byte_count: int


@dataclass
class CaptureAnalysis:
    """Complete result of analysing a .pcap file."""
    filename: str
    file_path: str
    packet_count: int
    total_bytes: int
    duration_seconds: float
    start_time: Optional[str]
    end_time: Optional[str]
    protocols: list[ProtocolStat] = field(default_factory=list)
    top_sources: list[IPStat] = field(default_factory=list)
    top_destinations: list[IPStat] = field(default_factory=list)
    timeline: list[TimelineBucket] = field(default_factory=list)
    conversations: list[dict] = field(default_factory=list)
    explanations: list[str] = field(default_factory=list)
    error: Optional[str] = None

    def to_summary_dict(self) -> dict:
        return {
            "filename": self.filename,
            "packet_count": self.packet_count,
            "total_bytes": self.total_bytes,
            "duration_seconds": self.duration_seconds,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "protocols": [
                {"name": p.name, "count": p.count, "percentage": p.percentage}
                for p in self.protocols
            ],
            "top_sources": [
                {"ip": s.ip, "sent": s.sent, "received": s.received}
                for s in self.top_sources[:10]
            ],
        }


# ------------------------------------------------------------------ #
#  Protocol name helpers                                                #
# ------------------------------------------------------------------ #

# Map common port numbers to friendly service names
PORT_NAMES: dict[int, str] = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 587: "SMTP-Sub", 993: "IMAPS",
    995: "POP3S", 1433: "MSSQL", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}

PROTOCOL_EXPLANATIONS: dict[str, str] = {
    "HTTP":  "Unencrypted web traffic detected. This data (including any credentials) is visible to anyone on the network path.",
    "HTTPS": "Encrypted web traffic. This is the expected standard for secure browsing.",
    "DNS":   "Domain name resolution traffic. An unusually high DNS volume may indicate DNS tunnelling.",
    "SSH":   "Encrypted remote access sessions. Verify only authorised hosts are initiating connections.",
    "Telnet":"Unencrypted terminal traffic detected. Replace Telnet with SSH immediately.",
    "FTP":   "Unencrypted file transfer detected. Replace FTP with SFTP or FTPS.",
    "SMB":   "Windows file-sharing protocol detected. Ensure SMBv1 is disabled and access is restricted.",
    "RDP":   "Remote desktop traffic detected. Ensure RDP is accessible only via VPN and MFA is enforced.",
    "ICMP":  "Ping/diagnostic traffic. A large volume may indicate a network sweep or DoS attempt.",
}


def _layer_name(packet) -> str:  # type: ignore[no-untyped-def]
    """Return the highest-level protocol name for a Scapy packet."""
    try:
        # Walk layers from outermost to innermost
        layer = packet
        name = "Other"
        while layer:
            lname = layer.__class__.__name__
            if lname in ("TCP", "UDP", "ICMP", "ICMPv6", "ARP"):
                name = lname
                break
            layer = layer.payload if hasattr(layer, "payload") else None
        return name
    except Exception:
        return "Other"


def _resolve_port(port: Optional[int], protocol: str) -> str:
    """Resolve a port number to a service name."""
    if port is None:
        return protocol
    return PORT_NAMES.get(port, f"{protocol}/{port}")


# ------------------------------------------------------------------ #
#  Analyser                                                             #
# ------------------------------------------------------------------ #

class PacketAnalyzer:
    """
    Analyse a .pcap or .pcapng file using Scapy.

    Usage::

        analyser = PacketAnalyzer()
        result = analyser.analyse("/path/to/capture.pcap")
    """

    def analyse(self, file_path: str) -> CaptureAnalysis:
        """
        Load and analyse a capture file.

        Returns a CaptureAnalysis dataclass with all statistics.
        """
        path = Path(file_path)
        filename = path.name

        try:
            from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP, ARP, Raw
        except ImportError:
            return CaptureAnalysis(
                filename=filename,
                file_path=file_path,
                packet_count=0,
                total_bytes=0,
                duration_seconds=0,
                start_time=None,
                end_time=None,
                error="Scapy is not installed. Run: pip install scapy",
            )

        try:
            packets = rdpcap(file_path)
        except Exception as exc:
            return CaptureAnalysis(
                filename=filename,
                file_path=file_path,
                packet_count=0,
                total_bytes=0,
                duration_seconds=0,
                start_time=None,
                end_time=None,
                error=f"Could not open file: {exc}",
            )

        if not packets:
            return CaptureAnalysis(
                filename=filename,
                file_path=file_path,
                packet_count=0,
                total_bytes=0,
                duration_seconds=0,
                start_time=None,
                end_time=None,
                error="The capture file contains no packets.",
            )

        # ---- Core counters ----
        total_bytes = 0
        timestamps: list[float] = []
        protocol_counter: Counter = Counter()
        src_counter: Counter = Counter()
        dst_counter: Counter = Counter()
        timeline_raw: dict[str, dict] = defaultdict(lambda: {"count": 0, "bytes": 0})
        conversations: dict[str, dict] = defaultdict(lambda: {"packets": 0, "bytes": 0})

        for pkt in packets:
            pkt_len = len(bytes(pkt))
            total_bytes += pkt_len

            # Timestamp
            ts = float(pkt.time)
            timestamps.append(ts)
            ts_key = datetime.fromtimestamp(ts).strftime("%Y-%m-%dT%H:%M:%S")
            timeline_raw[ts_key]["count"] += 1
            timeline_raw[ts_key]["bytes"] += pkt_len

            # Protocol
            proto = _layer_name(pkt)
            if pkt.haslayer(TCP):
                dport = pkt[TCP].dport if pkt.haslayer(TCP) else None
                sport = pkt[TCP].sport if pkt.haslayer(TCP) else None
                svc = _resolve_port(dport or sport, "TCP")
                protocol_counter[svc] += 1
            elif pkt.haslayer(UDP):
                dport = pkt[UDP].dport if pkt.haslayer(UDP) else None
                sport = pkt[UDP].sport if pkt.haslayer(UDP) else None
                svc = _resolve_port(dport or sport, "UDP")
                protocol_counter[svc] += 1
            elif pkt.haslayer(ICMP):
                protocol_counter["ICMP"] += 1
            elif pkt.haslayer(ARP):
                protocol_counter["ARP"] += 1
            else:
                protocol_counter[proto] += 1

            # IP layer
            if pkt.haslayer(IP):
                src = pkt[IP].src
                dst = pkt[IP].dst
                src_counter[src] += 1
                dst_counter[dst] += 1
                # Conversation key (sorted so A↔B = B↔A)
                convo_key = "↔".join(sorted([src, dst]))
                conversations[convo_key]["packets"] += 1
                conversations[convo_key]["bytes"] += pkt_len

        # ---- Derived stats ----
        pkt_count = len(packets)
        start_ts = min(timestamps)
        end_ts = max(timestamps)
        duration = end_ts - start_ts

        # Protocols
        total_proto = sum(protocol_counter.values())
        protocols = [
            ProtocolStat(
                name=name,
                count=count,
                percentage=round(count / total_proto * 100, 1),
            )
            for name, count in protocol_counter.most_common(20)
        ]

        # Top talkers
        all_ips = set(src_counter.keys()) | set(dst_counter.keys())
        ip_stats = [
            IPStat(ip=ip, sent=src_counter.get(ip, 0), received=dst_counter.get(ip, 0))
            for ip in all_ips
        ]
        ip_stats.sort(key=lambda x: x.total, reverse=True)
        top_sources = ip_stats[:10]
        top_destinations = sorted(
            ip_stats, key=lambda x: x.received, reverse=True
        )[:10]

        # Timeline
        timeline = [
            TimelineBucket(
                timestamp=ts,
                packet_count=v["count"],
                byte_count=v["bytes"],
            )
            for ts, v in sorted(timeline_raw.items())
        ]

        # Conversations
        convo_list = [
            {
                "pair": k,
                "packets": v["packets"],
                "bytes": v["bytes"],
            }
            for k, v in sorted(
                conversations.items(), key=lambda x: x[1]["packets"], reverse=True
            )[:20]
        ]

        # Explanations
        explanations = self._build_explanations(protocols, pkt_count, duration)

        return CaptureAnalysis(
            filename=filename,
            file_path=file_path,
            packet_count=pkt_count,
            total_bytes=total_bytes,
            duration_seconds=round(duration, 3),
            start_time=datetime.fromtimestamp(start_ts).isoformat(),
            end_time=datetime.fromtimestamp(end_ts).isoformat(),
            protocols=protocols,
            top_sources=top_sources,
            top_destinations=top_destinations,
            timeline=timeline,
            conversations=convo_list,
            explanations=explanations,
        )

    # ------------------------------------------------------------------ #

    def _build_explanations(
        self,
        protocols: list[ProtocolStat],
        pkt_count: int,
        duration: float,
    ) -> list[str]:
        """Generate plain-English observations about the capture."""
        notes: list[str] = []
        proto_names = {p.name.upper() for p in protocols}
        pps = pkt_count / max(duration, 1)

        notes.append(
            f"This capture contains {pkt_count:,} packets over "
            f"{duration:.1f} seconds (~{pps:.1f} packets/sec)."
        )

        for p in protocols[:5]:
            expl = PROTOCOL_EXPLANATIONS.get(p.name.upper())
            if expl:
                notes.append(f"[{p.name} – {p.percentage}%] {expl}")

        if "Telnet" in proto_names or "FTP" in proto_names or "FTP-Data" in proto_names:
            notes.append(
                "⚠ Insecure protocol detected (Telnet/FTP). "
                "This traffic is transmitted in plain text and should be replaced with encrypted alternatives."
            )

        if "ARP" in proto_names:
            arp = next((p for p in protocols if p.name == "ARP"), None)
            if arp and arp.percentage > 10:
                notes.append(
                    "⚠ Unusually high ARP traffic may indicate an ARP spoofing/poisoning attempt or a misconfigured device."
                )

        if pps > 1000:
            notes.append(
                "⚠ High packet rate detected. This may indicate a DoS/DDoS attempt, a misconfigured device, or a broadcast storm."
            )

        return notes
