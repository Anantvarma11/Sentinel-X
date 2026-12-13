from app.agents.heuristics import (
    MALWARE_TERMS,
    NETWORK_TERMS,
    coarse_signal_strength,
    extract_domains,
    extract_ips,
    is_malware_related,
    normalize_query,
)


def test_normalize_query_strips_and_lowercases():
    assert normalize_query("  SSH Brute FORCE  ") == "ssh brute force"


def test_extract_ips_finds_valid_ipv4_only():
    text = "Traffic from 203.0.113.4 and 10.0.0.1, but not 999.1.1.1"
    assert extract_ips(text) == ["203.0.113.4", "10.0.0.1"]


def test_extract_domains():
    assert extract_domains("Beacon to Evil.Example.com every 60s") == ["evil.example.com"]


def test_is_malware_related():
    assert is_malware_related("Possible ransomware with persistence")
    assert not is_malware_related("Quarterly firewall review")


def test_coarse_signal_strength_bands():
    assert coarse_signal_strength("nothing interesting", NETWORK_TERMS) == "low"
    assert coarse_signal_strength("ssh", NETWORK_TERMS) == "medium"
    assert coarse_signal_strength("ssh brute force", NETWORK_TERMS) == "high"
    assert (
        coarse_signal_strength("trojan dropper with persistence and c2 beacon", MALWARE_TERMS)
        == "critical"
    )
