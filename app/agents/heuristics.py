"""
Lightweight, deterministic heuristics over free-text queries.

Production deployments typically swap these for TI feeds, SIEM queries, and
sandbox summaries; the graph structure stays the same.
"""

from __future__ import annotations

import re
from typing import Literal

ThreatBand = Literal["low", "medium", "high", "critical"]

MALWARE_TERMS = (
    "malware",
    "trojan",
    "ransomware",
    "payload",
    "persistence",
    "privilege escalation",
    "rootkit",
    "keylogger",
    "c2",
    "c&c",
    "command and control",
    "dropper",
    "exe",
    "dll injection",
    "powershell encoded",
    "wmic",
    "living off the land",
)

NETWORK_TERMS = (
    "brute force",
    "ssh",
    "rdp",
    "beacon",
    "scan",
    "port scan",
    "ddos",
    "syn flood",
    "firewall",
    "packet",
    "netflow",
    "dns tunnel",
    "beacon",
    "traffic spike",
    "unusual outbound",
)

TI_TERMS = (
    "ioc",
    "ip reputation",
    "domain",
    "hash",
    "threat intel",
    "apt",
    "ttps",
    "cve",
    "exploit",
    "blacklist",
    "sinkhole",
)


def normalize_query(q: str) -> str:
    return q.strip().lower()


def is_malware_related(query: str) -> bool:
    n = normalize_query(query)
    return any(term in n for term in MALWARE_TERMS)


def extract_ips(text: str) -> list[str]:
    # IPv4 simple pattern
    return re.findall(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b",
        text,
    )


def extract_domains(text: str) -> list[str]:
    return re.findall(
        r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b",
        text.lower(),
        flags=re.IGNORECASE,
    )


def coarse_signal_strength(query: str, keywords: tuple[str, ...]) -> ThreatBand:
    n = normalize_query(query)
    hits = sum(1 for k in keywords if k in n)
    if hits >= 4:
        return "critical"
    if hits >= 2:
        return "high"
    if hits == 1:
        return "medium"
    return "low"
