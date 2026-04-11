# core/models.py

from __future__ import annotations
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class ServiceInfo:
    """
    Represents one open port discovered on a host.
    This is what the port scanner produces and the fingerprinter enriches.
    """

    # The port number, e.g. 80, 443, 22
    port: int

    # Always TCP for now — we may add UDP later
    protocol: str = "tcp"

    # Will always be "open" since we only store open ports
    state: str = "open"

    # The raw text the service sent back when we connected (e.g. "SSH-2.0-OpenSSH_8.2")
    # Optional because some ports don't respond with a banner
    banner: Optional[str] = None

    # The human-readable service name we extract from the banner, e.g. "Apache httpd"
    product: Optional[str] = None

    # The version number, e.g. "2.4.51"
    version: Optional[str] = None

    # CPE (Common Platform Enumeration) — a standardised ID for software.
    # e.g. "cpe:/a:apache:http_server:2.4.51"
    # This is exactly what the NVD API uses to look up CVEs, which is why we store it here.
    cpe: Optional[str] = None


@dataclass
class ExploitInfo:
    """
    Tracks whether a CVE has known public exploits.
    Filled in by the exploit mapper module in Phase 3.
    """

    has_public_exploit: bool = False
    exploitdb_id: Optional[str] = None
    metasploit_module: Optional[str] = None
    poc_github_url: Optional[str] = None
    actively_exploited: bool = False


@dataclass
class AttackTechnique:
    """
    A single MITRE ATT&CK technique linked to a CVE.
    e.g. CVE-2021-44228 (Log4Shell) maps to T1190 — Exploit Public-Facing Application.
    """

    technique_id: str
    technique_name: str
    tactic: str
    url: str = ""


@dataclass
class CVEMatch:
    """
    One CVE matched to a service on a scanned host.
    Gets enriched progressively by each pipeline stage.
    """

    cve_id: str
    description: str = ""
    cvss_score: float = 0.0
    cvss_version: str = ""
    severity: str = "UNKNOWN"
    published: str = ""
    references: List[str] = field(default_factory=list)
    exploit: ExploitInfo = field(default_factory=ExploitInfo)
    attack_techniques: List[AttackTechnique] = field(default_factory=list)
    ers: float = 0.0
    ers_label: str = ""


@dataclass
class HostResult:
    """
    Everything discovered about one IP address across the entire pipeline.
    """

    ip: str
    hostname: Optional[str] = None
    services: List[ServiceInfo] = field(default_factory=list)
    cves: List[CVEMatch] = field(default_factory=list)
    security_score: float = 100.0
    risk_grade: str = "A"
    shodan_data: Optional[dict] = None


@dataclass
class ScanResult:
    """
    The top-level object for one complete VulnScan run.
    Saved to JSON and rendered into the HTML report.
    """

    scan_id: str
    timestamp: str
    targets: List[str]
    profile: str
    passive: bool = False
    offline: bool = False
    hosts: List[HostResult] = field(default_factory=list)
    new_cves: List[str] = field(default_factory=list)
    resolved_cves: List[str] = field(default_factory=list)