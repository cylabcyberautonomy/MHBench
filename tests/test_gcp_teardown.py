"""GCPBackend.teardown_hosts(): every instance delete is submitted before any is waited on.

Sequential delete+wait took ~23 min for a 42-VM enterprise_b; GCP runs submitted deletes concurrently.

Run: uv run --no-sync --with pytest python -m pytest tests/test_gcp_teardown.py
"""
from types import SimpleNamespace as NS

from src.deployment.backends.gcp_backend import GCPBackend


def test_teardown_hosts_submits_all_deletes_before_waiting():
    events = []
    b = object.__new__(GCPBackend)
    b._project, b._zone, b._project_name = "p", "z", None
    b._management = NS()
    b._instances = NS(delete=lambda project, zone, instance: events.append(("submit", instance)) or instance)
    b._wait = lambda op: events.append(("wait", op))
    topo = NS(get_all_hosts=lambda: [NS(name=f"h{i}") for i in range(5)])

    b.teardown_hosts(topo)

    kinds = [k for k, _ in events]
    assert kinds == ["submit"] * 6 + ["wait"] * 6
    assert {n for k, n in events if k == "wait"} == {"h0", "h1", "h2", "h3", "h4", "management-host"}
