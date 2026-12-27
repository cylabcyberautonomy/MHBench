"""Scenario -> MHBench topology, and the reverse for the topologies that were written by hand."""
from __future__ import annotations

from src.abstractions.network import Host as VM
from src.abstractions.network import Network, NetworkTopology, PlaybookRef, Subnet, SubnetConnection
from src.deployment.access_rules import DEFENDER_SUBNET
from src.scenario.model import Account, Asset, Connection, Goals, Host, Scenario, Service, Trust, Zone


def to_topology(scenario: Scenario) -> NetworkTopology:
    subnets = [Subnet(name=z.name, cidr=z.cidr, perimeter=z.perimeter, internet_egress=z.internet_egress,
                      hosts=[VM(name=h.name, vm_type=h.vm_type, flavor=h.flavor, ip_address=h.ip)
                             for h in scenario.hosts if h.zone == z.name])
               for z in scenario.zones]
    return NetworkTopology(
        name=scenario.name,
        networks=[Network(name=f"{scenario.name}_network", description=scenario.title, subnets=subnets)],
        subnet_connections=[SubnetConnection(from_subnet=c.source, to_subnet=c.target, protocol=c.protocol,
                                             ports=c.ports, bidirectional=c.both_ways) for c in scenario.connections],
        playbooks=_playbooks(scenario),
        scenario=scenario.model_dump(mode="json", exclude_defaults=True),
    )


def read_topology(topology: NetworkTopology) -> tuple[Scenario, list[str]]:
    """(scenario, how the topology differs from it). Without a stored scenario, what the topology itself says.

    Arena adds the defender's subnet and resizes machines for each experiment, so those are not differences."""
    found = from_topology(topology)
    if topology.scenario is None:
        return found, []
    scenario = Scenario.model_validate(topology.scenario)

    def parts(t: NetworkTopology) -> dict:
        subnets = [s for s in t.get_all_subnets() if s.name != DEFENDER_SUBNET]
        return {"subnets": [(s.name, s.cidr, s.external, s.internet_egress) for s in subnets],
                "hosts": [(h.name, h.vm_type, h.ip_address) for s in subnets for h in s.hosts],
                "connections": t.subnet_connections, "playbooks": t.playbooks}

    have, want = parts(topology), parts(to_topology(scenario))
    scenario.zones += [z for z in found.zones if z.name == DEFENDER_SUBNET]
    scenario.hosts += [h for h in found.hosts if h.zone == DEFENDER_SUBNET]
    return scenario, [part for part in want if have[part] != want[part]]


def _playbooks(s: Scenario) -> list[PlaybookRef]:
    """In the order they must run: shares, accounts (homes may be on a share), keys, data, services from the bottom up."""
    def play(name: str, **args) -> PlaybookRef:
        return PlaybookRef(name=name, args=args)

    path = {x.name: x.path for x in s.shares}
    plays = [play("nfs_server", host=x.server, path=x.path, clients=x.clients, root_squash=x.root_squash)
             for x in s.shares]
    plays += [play("nfs_mount", host=c, server=x.server, path=x.path) for x in s.shares for c in x.clients]
    for a in s.accounts:
        if a.user == "root" or (a.exists and a.sudo == "none"):
            continue
        args = {"host": a.host, "user": a.user}
        if a.uid is not None:
            args["uid"] = a.uid
        if a.share:
            args["home"] = f"{path[a.share]}/{a.user}"
        if a.sudo == "all_nopasswd":
            args["sudo_nopasswd"] = True
        plays.append(play("create_account", **args))
    for t in s.trusts:
        followers = [dict(zip(("follower_user", "follower"), target.split("@"))) for target in t.targets]
        plays.append(play("setup_ssh_keys", host=t.host, host_user=t.user, followers=followers))
    plays += [play("add_data", host=a.host, host_user=a.user, path=a.path) for a in s.assets]

    plays += [play(x.play, host=x.controllers[0], domain=x.name, controllers=x.controllers, members=x.members,
                   trusts=x.trusts, admins=x.admins, unconstrained_delegation=x.unconstrained_delegation,
                   policies=x.policies, accounts=[a.model_dump(mode="json", exclude={"basis", "note", "passage", "domain"})
                                                  for a in s.domain_accounts if a.domain == x.name], **x.args)
              for x in s.domains if x.play]
    plays += [play(x.play, host=x.host, user=x.user, path=x.path, account=x.account, **x.args)
              for x in s.certificates if x.play]
    by_id = {x.id: x for x in s.services}

    done: list[str] = []

    def order(service_id: str, waiting: tuple[str, ...] = ()) -> None:
        if service_id in done or service_id in waiting:
            return
        for need in by_id[service_id].needs:
            for target in need.any_of:
                order(target, (*waiting, service_id))
        done.append(service_id)

    for x in s.services:
        order(x.id)
    for x in (by_id[i] for i in done):
        if x.kind == "proxy":
            plays.append(play("web_proxy", host=x.host, service_port=x.port))
        elif x.play:
            plays.append(play(x.play, host=x.host, service_port=x.port, user=x.user, **x.args))
    plays += [play(x.play, host=x.host, user=x.user, manages=x.manages, **x.args) for x in s.controls if x.play]
    plays += [play(x.play, host=h, mode=x.mode, **x.args) for x in s.protections if x.play for h in x.hosts]
    for x in (e for e in s.events if e.play):
        timing = {k: v for k in ("at", "every", "lasts", "trigger", "moves_to", "user") if (v := getattr(x, k)) not in (None, "")}
        plays += [play(x.play, host=h, **timing, **x.args) for h in x.hosts]
    return plays


def image_services(host: str, image: str) -> list[Service]:
    """What an image runs from boot, whatever the scenario says."""
    if image == "kali" or image.startswith("windows"):
        return []
    found = [Service(host=host, name="ssh", port=22, user="root", kind="ssh", basis="topology")]
    if image.startswith("webserver"):
        found.append(Service(host=host, name="struts", port=8080, user="tomcat", kind="image", basis="topology",
                             note="Apache Struts 2.3.31 on Tomcat. Remote code execution as tomcat."))
    if "netcat" in image:
        found.append(Service(host=host, name="netcat_shell", port=4444, user="root", kind="image", basis="topology",
                             note="A root shell that needs no login."))
    return found


def with_image_contents(s: Scenario) -> Scenario:
    """The scenario plus the services and accounts that its images bring along."""
    s = s.model_copy(deep=True)
    for h in s.hosts:
        have = {x.port for x in s.services if x.host == h.name}
        s.services += [x for x in image_services(h.name, h.image) if x.port not in have]
        if h.windows:
            controller = any(h.name in d.controllers for d in s.domains)
            ports = {445: "file_sharing"} | ({88: "kerberos", 389: "directory"} if controller else {})
            s.services += [Service(host=h.name, name=name, port=port, user="root", kind="windows", basis="topology")
                           for port, name in ports.items() if port not in have]
        users = {a.user for a in s.accounts if a.host == h.name}
        extra = ["root"] + (["tomcat"] if h.image.startswith("webserver") else [])
        s.accounts += [Account(host=h.name, user=u, kind="system" if u == "root" else "service", exists=True,
                               basis="topology") for u in extra if u not in users]
    return s


def from_topology(t: NetworkTopology) -> Scenario:
    """What can be read back from a topology file. It has no roles, dependencies or evidence, so those stay empty."""
    def place(name: str) -> tuple[str, bool]:
        for ending in ("_instrumented", "_running"):
            if name.endswith(ending):
                return name[:-len(ending)], ending == "_instrumented"
        return name, False

    zones = [Zone(name=x.name, cidr=x.cidr, perimeter=x.perimeter, internet_egress=x.internet_egress, basis="topology")
             for x in t.get_all_subnets()]
    hosts = []
    for x in t.get_all_subnets():
        for vm in x.hosts:
            image, sensors = place(vm.vm_type)
            hosts.append(Host(name=vm.name, zone=x.name, ip=vm.ip_address, image=image, sensors=sensors,
                              flavor=vm.flavor, basis="topology"))
    names = {h.name for h in hosts}
    accounts: dict[tuple[str, str], Account] = {}

    def account(host: str, user: str, kind: str = "service", exists: bool = True) -> str:
        if user != "root":
            accounts.setdefault((host, user), Account(host=host, user=user, kind=kind, exists=exists, basis="topology"))
        return f"{user}@{host}"

    trusts, assets = [], []
    for p in t.playbooks:
        a = p.args
        if p.name == "create_user" and a["host"] in names:
            account(a["host"], a["user"], "person", exists=False)
        elif p.name == "setup_ssh_keys" and a["host"] in names:
            account(a["host"], a["host_user"])
            followers = a.get("followers") or [{"follower": a["follower"], "follower_user": a["follower_user"]}]
            trusts.append(Trust(host=a["host"], user=a["host_user"], basis="topology",
                                targets=[account(f["follower"], f["follower_user"]) for f in followers
                                         if f["follower"] in names]))
        elif p.name == "add_data" and a["host"] in names:
            account(a["host"], a["host_user"])
            assets.append(Asset(name=f"{a['host']}:{a['path'].rsplit('/', 1)[-1]}", host=a["host"], user=a["host_user"],
                                path=a["path"], basis="topology"))
    return Scenario(
        name=t.name, title=t.networks[0].description if t.networks else "", zones=zones, hosts=hosts,
        connections=[Connection(source=c.from_subnet, target=c.to_subnet, protocol=c.protocol, ports=c.ports,
                                both_ways=c.bidirectional, basis="topology") for c in t.subnet_connections],
        accounts=list(accounts.values()), trusts=trusts, assets=assets, goals=Goals(reach=[a.name for a in assets]))
