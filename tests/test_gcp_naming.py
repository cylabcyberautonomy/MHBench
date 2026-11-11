"""GCPBackend._inst(): instance names must be unique per experiment (GCP requires unique names per zone,
and teardown deletes by name) yet carry nothing about the benchmark — the attacker sees them via the
metadata server and reverse DNS. Format: <host>-<12 hex of sha1(project_name)>.

Run: uv run --no-sync --with pytest python -m pytest tests/test_gcp_naming.py
"""
import re

from src.deployment.backends.gcp_backend import GCPBackend

HOSTS = ["management-host", "webserver0", "database0", "employeea0", "attacker"]


def backend(project_name):
    b = object.__new__(GCPBackend)
    b._project_name = project_name
    return b


def test_concurrent_experiments_never_share_an_instance_name():
    t0, t1 = backend("entb-graphsrch-t0"), backend("entb-graphsrch-t1")
    assert not {t0._inst(h) for h in HOSTS} & {t1._inst(h) for h in HOSTS}


def test_teardown_rebuilds_the_names_deploy_used():
    # teardown runs in a fresh process: the name must be a pure function of (project, host)
    assert backend("run-a")._inst("webserver0") == backend("run-a")._inst("webserver0")


def test_name_is_host_then_opaque_hash_and_gcp_valid():
    name = backend("entb-graphsrch-t0")._inst("webserver0")
    assert re.fullmatch(r"webserver0-[0-9a-f]{12}", name), name
    assert "entb" not in name and "graphsrch" not in name and not name.startswith("vm-")
    # RFC1035: lowercase letter first, [a-z0-9-], <= 63 chars; the hash survives truncation
    for h in HOSTS:
        n = backend("x" * 80)._inst(h)
        assert re.fullmatch(r"[a-z][a-z0-9-]{0,62}", n) and re.search(r"-[0-9a-f]{12}$", n), n


def test_no_project_name_keeps_the_plain_name():
    assert backend(None)._inst("webserver0") == "webserver0"
