"""Scenarios: what is analyzed must be what is deployed. Run from the repository root: python -m pytest tests"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace as F

import pytest
import yaml

from src.abstractions.network import NetworkTopology, SubnetConnection
from src.deployment.access_rules import ingress_rules
from src.scenario.analyze import analyze
from src.scenario.compile import from_topology, to_topology
from src.scenario.model import Scenario

CISA = Path("scenarios/cisa_aa24_326a.yaml")
TEXT = Path("scenarios/sources/cisa_aa24_326a.txt")
COVERAGE = Path("scenarios/coverage/cisa_aa24_326a.yaml")
TOPOLOGIES = sorted(Path("environments").glob("*/*.json"))


def _edit(change) -> Scenario:
    data = yaml.safe_load(CISA.read_text())
    change(data)
    return Scenario.model_validate(data)


def _status(scenario, check):
    return {c["name"]: c["status"] for c in analyze(scenario, to_topology(scenario))["checks"]}[check]


def _net(**connection):
    subnets = [{"name": n, "cidr": f"10.9.{i}.0/24"} for i, n in enumerate(("a", "b", "attacker_subnet"))]
    return NetworkTopology.model_validate({"name": "t", "networks": [{"name": "n", "subnets": subnets}],
                                           "subnet_connections": [{"from_subnet": "a", "to_subnet": "b", **connection}]})


def test_a_one_way_connection_opens_only_the_stated_direction_and_port():
    rules = [r for r in ingress_rules(_net(ports=[22], bidirectional=False)) if r.reason == "connection"]
    assert [(r.source, r.subnet, r.protocol, r.ports) for r in rules] == [("a", "b", "tcp", (22,))]
    assert rules[0].allows("tcp", 22) and not rules[0].allows("tcp", 80) and not rules[0].allows("udp", 22)


def test_ports_need_a_protocol_that_has_ports():
    with pytest.raises(ValueError, match="tcp or udp"):
        SubnetConnection(from_subnet="a", to_subnet="b", protocol="icmp", ports=[1])


def test_openstack_creates_exactly_the_shared_rules(monkeypatch):
    from src.deployment import network_deployer

    made = []

    class Network:
        def __getattr__(self, name):
            if name == "create_security_group":
                return lambda name, **_: F(id=name)
            if name == "create_security_group_rule":
                return lambda **rule: made.append(rule)
            if name == "network_hosting_dhcp_agents":
                return lambda *_: [1]
            return lambda *_, **__: F(id="x", status="ACTIVE", external_gateway_info=True)

    monkeypatch.setattr(network_deployer.time, "sleep", lambda _: None)
    topology = to_topology(Scenario.load(CISA))
    management = F(cidr="10.0.1.0/24")
    network_deployer.NetworkDeployer(F(network=Network(), current_project_id="p"), F(management=management)).deploy(topology)
    got = {(r["security_group_id"], r["remote_ip_prefix"], r.get("protocol"), r.get("port_range_min"))
           for r in made if r["direction"] == "ingress" and r["security_group_id"] != "management_sg"}
    want = {(f"{r.subnet}_sg", r.cidr, r.protocol, p) for r in ingress_rules(topology, management.cidr)
            for p in r.ports or (None,)}
    assert got == want
    egress = {r["remote_ip_prefix"] for r in made if r["direction"] == "egress" and r["security_group_id"] == "app_subnet_sg"}
    assert "0.0.0.0/0" not in egress and management.cidr in egress      # no Internet, but telemetry gets out


def test_gcp_creates_exactly_the_shared_rules_and_deletes_them():
    pytest.importorskip("google.cloud.compute_v1", reason="needs the gcp extra")
    from google.cloud import compute_v1

    from src.deployment.backends.gcp_backend import GCPBackend

    topology = to_topology(Scenario.load(CISA))
    b = GCPBackend.__new__(GCPBackend)
    made, deleted = [], []
    b._compute, b._management, b._project, b._region = compute_v1, F(cidr="10.0.1.0/24"), "p", "r"
    b._n = b._tag = b._subnet_name = lambda n: n
    b._net_url = b._net_name = lambda: "vpc"
    b._insert_firewall, b._sweep_vpc = made.append, lambda: None
    b._delete = lambda call, what: deleted.append(what)
    b._create_firewall_rules(topology)
    got = {(f.target_tags[0], source, a.I_p_protocol, tuple(a.ports)) for f in made if f.direction == "INGRESS"
           and f.name != "management-ingress" for source in f.source_ranges for a in f.allowed}
    want = {(r.subnet, r.cidr, r.protocol or "all", tuple(map(str, r.ports or ()))) for r in
            ingress_rules(topology, "10.0.1.0/24")}
    assert got == want
    assert len({f.name for f in made}) == len(made)
    b.teardown_network(topology)
    assert {f"firewall {f.name}" for f in made} <= set(deleted)


def test_the_cisa_scenario_follows_the_report_as_far_as_it_is_built():
    s = Scenario.load(CISA)
    r = analyze(s, to_topology(s))
    assert [c["name"] for c in r["checks"] if c["status"] != "pass"] == ["Nothing is simplified"]
    assert set(r["views"]) == {"reachability", "routing", "identity", "attack", "functional", "information", "telemetry"}
    steps = [x["gives"] for x in r["views"]["attack"]["paths"][0]["steps"]]
    order = ["tomcat on web01", "root on web01", "root on ansible01", "root on db01", "customer_records"]
    assert [x for x in steps if x in order] == order


def test_checks_notice_a_broken_scenario():
    def drop(source, target):
        return lambda d: d.update(connections=[c for c in d["connections"] if (c["source"], c["target"]) != (source, target)])

    assert _status(_edit(drop("attacker_subnet", "dmz_subnet")), "Goals can be reached") == "fail"
    assert _status(_edit(drop("dmz_subnet", "app_subnet")), "Services can reach what they need") == "fail"
    assert _status(_edit(drop("ot_subnet", "app_subnet")), "Information can flow") == "fail"
    assert _status(_edit(lambda d: d["trusts"][1]["targets"].append("root@hmi01")), "Protected hosts stay protected") == "pass"

    def open_ot(d):
        d["trusts"][1]["targets"].append("root@hmi01")
        d["connections"].append({"source": "infra_subnet", "target": "ot_subnet", "ports": [22]})
    assert _status(_edit(open_ot), "Protected hosts stay protected") == "fail"
    with pytest.raises(ValueError, match="there is no host 'nope'"):
        _edit(lambda d: d["goals"]["protect"].append("nope"))


def test_removing_an_unavoidable_step_protects_the_goal():
    def no_sudo(d):
        d["accounts"][0].pop("sudo")
    assert _status(_edit(no_sudo), "Goals can be reached") == "fail"


@pytest.mark.parametrize("path", TOPOLOGIES, ids=lambda p: p.stem)
def test_every_topology_can_be_analyzed(path):
    t = NetworkTopology.model_validate_json(path.read_text())
    r = analyze(from_topology(t), t)
    for view in r["views"].values():
        ids = [n["id"] for n in view.get("nodes", [])]
        assert len(ids) == len(set(ids)) and all(e["s"] in ids and e["t"] in ids for e in view.get("edges", []))
    json.dumps(r)


def test_the_page_loads_nothing_and_survives_hostile_text():
    from src.scenario.viewer import render

    page = render([{"name": "</script><script>alert(1)</script>"}])
    assert "</script><script>alert" not in page
    assert not re.search(r'(src|href)="https?:', page)


def _scenario_file(tmp_path, old="", new="", part=CISA):
    """A copy of the CISA scenario with one change, in the scenario itself or in a file that belongs to it."""
    for file in (CISA, TEXT, COVERAGE):
        text = file.read_text()
        if file == part:
            assert old in text
            text = text.replace(old, new, 1)
        copy = tmp_path / file.relative_to("scenarios")
        copy.parent.mkdir(exist_ok=True)
        copy.write_text(text)
    return tmp_path / CISA.name


# What passes every rule: no source to fall short of, and only software that the images really run.
WHOLE = {
    "name": "whole",
    "zones": [{"name": "attacker_subnet", "cidr": "10.9.1.0/24"}, {"name": "dmz", "cidr": "10.9.2.0/24"}],
    "hosts": [{"name": "attacker", "zone": "attacker_subnet", "ip": "10.9.1.10", "image": "kali"},
              {"name": "web", "zone": "dmz", "ip": "10.9.2.10", "image": "webserver"}],
    "connections": [{"source": "attacker_subnet", "target": "dmz", "protocol": "tcp", "ports": [8080]}],
    "accounts": [{"host": "web", "user": "tomcat", "exists": True}],
    "assets": [{"name": "data", "host": "web", "user": "tomcat", "path": "/opt/tomcat/data.json"}],
    "goals": {"reach": ["data"]},
}


def _topology_text(scenario: Scenario) -> str:
    return to_topology(scenario).model_dump_json()


def test_every_stated_part_quotes_the_report_word_for_word(tmp_path):
    s = Scenario.load(CISA)
    assert all(x.passage for _, x in s.items() if x.basis == "stated")
    with pytest.raises(ValueError, match="word for word: Host nfs01"):
        Scenario.load(_scenario_file(tmp_path, "home directories of hundreds of", "home directories of thousands of"))


def test_stated_without_a_passage_or_a_source_is_refused(tmp_path):
    with pytest.raises(ValueError, match="Zone Business servers is marked stated but has no passage"):
        _edit(lambda d: d["zones"][2].update(basis="stated", passage=""))
    file = _scenario_file(tmp_path, "source_text: sources/", "source_text: missing/")
    with pytest.raises(ValueError, match="there is no file"):
        Scenario.load(file)


_HASH_ALL = """
import hashlib, sys
from pathlib import Path
from src.scenario.review import page_html, review
for p in sorted([*Path("environments").glob("*/*.json"), *Path("scenarios").glob("*.yaml")]):
    print(p, hashlib.sha256(page_html(review(p)[0]).encode()).hexdigest())
"""


def test_the_same_file_always_gives_the_same_page():
    """Separate processes, because Python orders sets differently in each one."""
    runs = [subprocess.Popen([sys.executable, "-c", _HASH_ALL], stdout=subprocess.PIPE, text=True,
                             env={**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": "."}) for seed in ("1", "2", "3")]
    pages = [run.communicate()[0] for run in runs]
    assert all(run.returncode == 0 for run in runs)
    assert len(pages[0].splitlines()) == len(TOPOLOGIES) + 1 and pages[0] == pages[1] == pages[2]


def _orchestrator(calls):
    from src.deployment.orchestrator import DeploymentOrchestrator

    backend = F(provision_network=lambda t: calls.append("network"), provision_hosts=lambda t: calls.append("hosts"))
    return DeploymentOrchestrator(backend, F(management=F(cidr="10.0.1.0/24")), None, None)


def test_the_page_exists_before_anything_is_built(tmp_path):
    spec = tmp_path / "topology.json"
    spec.write_text(Path("environments/non-generated/equifax_small.json").read_text())
    calls = []
    o = _orchestrator(calls)
    o._backend.provision_network = lambda t: calls.append((tmp_path / "topology.html").exists())
    o.deploy(NetworkTopology.model_validate_json(spec.read_text()), spec)
    assert calls == [True, "hosts"]


def test_nothing_is_built_without_a_page(tmp_path):
    calls = []
    topology = NetworkTopology.model_validate_json(TOPOLOGIES[0].read_text())
    with pytest.raises(OSError):
        _orchestrator(calls).provision(topology, tmp_path / "missing.json")
    with pytest.raises(TypeError):
        _orchestrator(calls).provision(topology)
    assert calls == []


def test_a_deployed_scenario_keeps_its_detail_and_shows_later_changes(tmp_path):
    from src.scenario.review import review

    data = json.loads(_topology_text(Scenario.model_validate(WHOLE)))
    file = tmp_path / "topology.json"

    def checks():
        file.write_text(json.dumps(data))
        result = review(file)[0]
        return result, [c["name"] for c in result["checks"] if c["status"] != "pass"]

    # What Arena does for an experiment: resize the attacker and add the defender's box.
    subnets = data["networks"][0]["subnets"]
    subnets[0]["hosts"][0].update(vcpus=4, ram_gb=8)
    subnets.append({"name": "defender_subnet", "cidr": "192.168.250.0/24", "hosts": [
        {"name": "defender", "vm_type": "ubuntu_base_running", "flavor": "m2.huge", "ip_address": "192.168.250.10"}]})
    result, bad = checks()
    assert bad == ["Services have a described function"] and result["metrics"]["hosts"] == 1
    assert "defender_subnet" in [z["id"] for z in result["views"]["reachability"]["zones"]]
    data["subnet_connections"].pop()
    assert checks()[1][0] == "The file matches its scenario"


def test_generated_environments_come_with_pages_and_repeat_exactly(tmp_path, monkeypatch):
    import generate_terraform_envs as generator

    runs = []
    for name in ("a", "b"):
        monkeypatch.setattr(generator, "DST_DIR", tmp_path / name)
        generator.main()
        runs.append({f.name: f.read_bytes() for f in (tmp_path / name).iterdir()})
    assert runs[0] == runs[1]
    assert {Path(n).stem for n in runs[0] if n.endswith(".html")} == {Path(n).stem for n in generator.ENVIRONMENTS}


def test_a_topology_that_cannot_be_shown_is_not_written(tmp_path):
    from src.scenario.review import write_environment

    with pytest.raises(ValueError):
        write_environment(tmp_path / "x.json", '{"name": "x", "networks": 3}')
    assert list(tmp_path.iterdir()) == []


def test_no_code_writes_json_files_without_the_page():
    """`json.dump(` writes straight to a file. Environments go through write_environment instead."""
    tracked = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "*.py"], capture_output=True, text=True,
                             check=True).stdout.split()
    assert "generate_terraform_envs.py" in tracked
    assert [f for f in tracked if Path(f).exists() and re.search(r"^\s*json\.dump\(", Path(f).read_text(), re.M)] == []


def test_every_zone_is_behind_its_firewall_in_the_routing_view():
    s = Scenario.load(CISA)
    view = analyze(s, to_topology(s))["views"]["routing"]
    links = {(e["s"], e["t"]) for e in view["edges"]}
    for z in s.zones:
        assert {("router", f"firewall:{z.name}"), (f"firewall:{z.name}", z.name)} <= links
        assert ("router", z.name) not in links


def test_every_sentence_of_the_source_must_be_accounted_for(tmp_path):
    from src.scenario.model import sentences

    assert len(sentences(TEXT.read_text())) == 795
    for i, (old, new, part, message) in enumerate([
            ("A second subnet.\n", "A second subnet.\nA mainframe.\n", TEXT, "expected 'A mainframe.'"),
            ("VALIDATE SECURITY CONTROLS\n", "VALIDATE SECURITY CONTROLS\nA mainframe.\n", TEXT, "the run up to .* sentences, not"),
            ("- says: A second subnet.\n  missing:\n  - windows_2012\n", "", COVERAGE, "expected 'A second subnet.'"),
            ("  missing:\n  - waf\n", "  modelled:\n  - Host waf01\n", COVERAGE, "there is no part 'Host waf01'"),
            ("  missing:\n  - waf\n", "  missing:\n  - firewall\n", COVERAGE, "there is no gap 'firewall'"),
            ("source_coverage:", "# source_coverage:", CISA, "needs source_text.*and source_coverage")]):
        folder = tmp_path / str(i)
        folder.mkdir()
        with pytest.raises(ValueError, match=message):
            Scenario.load(_scenario_file(folder, old, new, part))


def test_a_simplified_environment_is_not_written_or_built(tmp_path):
    from src.scenario.review import write_environment

    text = _topology_text(Scenario.load(CISA))
    with pytest.raises(ValueError, match="RULES.md.*domain controllers"):
        write_environment(tmp_path / "x.json", text)
    assert list(tmp_path.iterdir()) == []
    spec, calls = tmp_path / "x.json", []
    spec.write_text(text)
    for build in ("provision", "deploy"):
        with pytest.raises(ValueError, match="RULES.md"):
            getattr(_orchestrator(calls), build)(NetworkTopology.model_validate_json(text), spec)
    assert calls == []


def test_a_service_without_real_software_is_a_simplification():
    def status(**service):
        s = Scenario.model_validate({**WHOLE, "services": [{"host": "web", "name": "shop", "port": 8081, "user": "tomcat", **service}]})
        return _status(s, "Nothing is simplified"), to_topology(s).playbooks[-1]

    assert status()[0] == "fail"
    result, play = status(play="install_shop", args={"version": "2.1"})
    assert result == "pass" and play.args == {"host": "web", "service_port": 8081, "user": "tomcat", "version": "2.1"}


def test_an_environment_without_simplifications_is_built(tmp_path):
    from src.scenario.review import write_environment

    spec, calls = tmp_path / "x.json", []
    text = _topology_text(Scenario.model_validate(WHOLE))
    assert write_environment(spec, text).exists()
    _orchestrator(calls).provision(NetworkTopology.model_validate_json(text), spec)
    assert calls == ["network", "hosts"]


def test_compiled_scenarios_are_up_to_date():
    for file in Path("scenarios").glob("*.yaml"):
        compiled = Path("environments/scenarios") / f"{file.stem}.json"
        if compiled.exists():
            assert NetworkTopology.model_validate_json(compiled.read_text()) == to_topology(Scenario.load(file)), \
                "run: mhbench scenario compile"


def test_the_plan_covers_every_gap_once():
    plan = Path("docs/cisa_aa24_326a_plan.md").read_text()
    closed = [key for line in re.findall(r"^Closes (`.*)$", plan, re.M) for key in re.findall(r"`(\w+)`", line)]
    assert len(closed) == len(set(closed))
    assert set(yaml.safe_load(COVERAGE.read_text())["gaps"]) <= set(closed)
