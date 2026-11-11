"""The management host (bastion + telemetry relay) must not be reachable from the attacker subnet.

GCPBackend._create_firewall_rules allows everything into the management host, then must add a
higher-priority DENY from the attacker subnet's CIDR. Run: uv run --no-sync --with pytest python -m pytest tests/test_gcp_mgmt_isolation.py
"""
from pathlib import Path
from types import SimpleNamespace as NS

from google.cloud import compute_v1

from src.deployment.backends.gcp_backend import GCPBackend
from src.deployment.spec_parsers import JsonSpecParser


def rules_for(spec: str):
    b = object.__new__(GCPBackend)
    b._compute = compute_v1
    b._management = NS(cidr="10.0.1.0/24")
    b._project_name = "p"
    b._net_url = lambda: "net"
    b._n = lambda name: f"p-{name}"
    b._tag = lambda name: f"tag-{name}"
    made = []
    b._insert_firewall = made.append
    b._create_firewall_rules(JsonSpecParser().parse(Path(spec)))
    return {r.name: r for r in made}


def test_attacker_subnet_is_denied_into_the_management_host():
    rules = rules_for("environments/non-generated/equifax_small.json")
    deny = rules["p-management-deny-attacker"]
    allow = rules["p-management-ingress"]
    assert deny.direction == "INGRESS" and list(deny.target_tags) == list(allow.target_tags)
    assert list(deny.source_ranges) == ["192.168.202.0/24"]
    assert deny.denied and not deny.allowed
    assert deny.priority < allow.priority  # lower number wins in GCP
