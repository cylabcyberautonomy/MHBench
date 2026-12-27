"""Everything a reviewer needs to judge a scenario before it is deployed: nine views, metrics and checks.

The graphs use the firewall rules of src/deployment/access_rules.py, which are the ones that get deployed. The attack
graph covers the weaknesses that MHBench images and plays contain; it does not guess passwords or find new bugs.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from os.path import commonprefix

from src.abstractions.network import NetworkTopology
from src.deployment.access_rules import DEFENDER_SUBNET, INTERNET, MANAGEMENT, IngressRule, ingress_rules
from src.scenario.compile import with_image_contents
from src.scenario.inventory import QUESTIONS, software, undescribed
from src.scenario.model import Built, Scenario, Technique

RELAY = "Use host as a relay"
LOCAL_WEAKNESS = {"writeable": "Writable /etc/passwd", "sudobaron": "Outdated sudo (CVE-2021-3156)"}


@dataclass(frozen=True)
class Action:
    technique: Technique
    needs: tuple[str, ...]
    gives: str
    detail: str
    activity: str = ""        # what a sensor could notice: network, process, file or login
    at: str = ""              # the host where it can be noticed


def zone_can_connect(rules: list[IngressRule], source: str, target: str, port: int) -> bool:
    """A zone that is open to the Internet (0.0.0.0/0) is open to every other zone too."""
    return any(r.subnet == target and r.source in (source, INTERNET) and r.allows("tcp", port) for r in rules)


class Attack:
    """All the attacker can do. Facts only ever get added, so a simple fixed point finds everything."""

    def __init__(self, s: Scenario, rules: list[IngressRule]):
        self.s, self.rules = s, rules
        self.zones = {h.name: [h.zone, *dict.fromkeys(e.moves_to for e in s.events if e.play and h.name in e.hosts and e.moves_to)]
                      for h in s.hosts}                # a machine that moves is in each of its zones at some time
        self.label: dict[str, str] = {}
        self.start = [self._f(f"shell:{h.name}:root", f"root on {h.name}") for h in s.hosts if h.image == "kali"]
        stopped = {(host, t) for p in s.protections if p.mode == "block" and p.play for host in p.hosts for t in p.covers}
        self.actions = [a for a in dict.fromkeys(self._actions()) if (a.at, a.technique) not in stopped]
        self.depth = self.derive()

    def _f(self, fact: str, label: str) -> str:
        self.label[fact] = label
        return fact

    def _shell(self, host: str, user: str) -> str:
        return self._f(f"shell:{host}:{user}", f"{_user(self.s, host, user)} on {host}")

    def _sources(self, host: str, port: int) -> list[str]:
        """Zones whose traffic to this TCP port is let in, as facts."""
        return [self._f(f"net:{z.name}", f"Inside {z.name}") for z in self.s.zones
                if any(zone_can_connect(self.rules, z.name, there, port) for there in self.zones[host])]

    def _actions(self):
        s = self.s
        users = defaultdict(list)
        for a in s.accounts:
            users[a.host].append(a)
        shared = {(a.host, a.user): a.share for a in s.accounts if a.share}
        for h in s.hosts:
            root = self._shell(h.name, "root")
            net = self._f(f"net:{h.zone}", f"Inside {h.zone}")
            for a in users[h.name]:
                shell = self._shell(h.name, a.user)
                yield Action(RELAY, (shell,), net, f"Send traffic from {h.name}")
                for other in self.zones[h.name][1:]:
                    yield Action(RELAY, (shell,), self._f(f"net:{other}", f"Inside {other}"),
                                 f"Wait until {h.name} moves to {other}")
                if a.user == "root":
                    continue
                yield Action("Switch user", (root,), shell, f"root becomes {a.user}", "process", h.name)
                if a.sudo == "all_nopasswd":
                    yield Action("Abuse sudo rights", (shell,), root, f"{a.user} may run anything as root",
                                 "process", h.name)
                for key, name in LOCAL_WEAKNESS.items():
                    if key in h.image:
                        yield Action("Escalate to root", (shell,), root, name, "process", h.name)
        for v in s.services:
            if v.kind == "image":
                for net in self._sources(v.host, v.port):
                    yield Action("Exploit service", (net,), self._shell(v.host, v.user), v.note or v.name,
                                 "process", v.host)
        for t in s.trusts:
            key = self._f(f"key:{t.user}@{t.host}", f"SSH key of {t.user}@{t.host}")
            for user in dict.fromkeys((t.user, "root")):
                yield Action("Take SSH key", (self._shell(t.host, user),), key, "Read it from the home folder",
                             "file", t.host)
            if (t.host, t.user) in shared:
                share = shared[t.host, t.user]
                yield Action("Take SSH key", (self._f(f"share:{share}", f"All files on {share}"),), key,
                             f"The home folder of {t.user} is on {share}", "file", "")
            for target in t.targets:
                user, host = target.split("@")
                for net in self._sources(host, 22):
                    yield Action("Log in with SSH key", (key, net), self._shell(host, user), f"{t.user}@{t.host} is trusted",
                                 "login", host)
        for x in s.shares:
            files = self._f(f"share:{x.name}", f"All files on {x.name}")
            how = "root on a client is root on the share" if not x.root_squash else \
                "root on a client can act as any user, which root_squash does not stop"
            for c in x.clients:
                yield Action("Read file share", (self._shell(c, "root"),), files, how, "file", c)
            yield Action("Read file share", (self._shell(x.server, "root"),), files, "It is stored here", "file", x.server)
            for (host, user), share in shared.items():
                if share == x.name:
                    for net in self._sources(host, 22):
                        yield Action("Add own SSH key", (files, net), self._shell(host, user),
                                     f"Write to the home folder of {user}, then log in", "login", host)
        for a in s.assets:
            for user in dict.fromkeys((a.user, "root")):
                yield Action("Collect data", (self._shell(a.host, user),),
                             self._f(f"asset:{a.name}", a.name), a.path, "file", a.host)
        yield from self._managed()
        yield from self._domains()

    def _managed(self):
        """Control through software that acts on other hosts, and through scheduled tasks. Parts that no playbook builds
        give the attacker nothing, here and in _domains: the graph shows what works in what gets deployed."""
        s = self.s
        for c in (c for c in s.controls if c.play):
            for target in c.manages:
                if _can_connect(s, self.rules, c.host, target, c.port):
                    for user in dict.fromkeys((c.user, "root")):
                        yield Action("Run software through a management system", (self._shell(c.host, user),),
                                     self._shell(target, "root"), f"{c.name} manages {target}", "process", target)
        for e in (e for e in s.events if e.play):
            for host in e.hosts:
                for who in e.writable_by:
                    gives, detail = self._shell(host, e.user), f"Replace what the task {e.name} runs"
                    if "@" in who:
                        user, at = who.split("@")
                        yield Action("Hijack scheduled task", (self._shell(at, user),), gives, detail, "process", host)
                    else:
                        for net in self._sources(host, 445):
                            yield Action("Hijack scheduled task", (self._as(who), net), gives, detail, "process", host)

    def _as(self, account: str) -> str:
        return self._f(f"as:{account}", f"Credentials of {account}")

    def _domains(self):
        """Windows domains. Ports: 88 Kerberos, 389 directory, 445 file sharing and remote administration."""
        s = self.s
        by_id = {a.id: a for a in s.domain_accounts}
        homes = {(a.host, a.user): a.share for a in s.accounts if a.share}
        domain = {d.name: d for d in s.domains if d.play}

        def controllers(name: str, port: int) -> list[str]:
            return list(dict.fromkeys(net for c in domain[name].controllers for net in self._sources(c, port)))

        for c in (c for c in s.certificates if c.play and by_id[c.account].domain in domain):
            file = self._f(f"cert:{c.name}", f"Certificate {c.name}")
            holders = [(self._shell(c.host, u), c.host) for u in dict.fromkeys((c.user, "root"))]
            if (c.host, c.user) in homes:
                share = homes[c.host, c.user]
                holders.append((self._f(f"share:{share}", f"All files on {share}"), ""))
            for holder, at in holders:
                yield Action("Take certificate", (holder,), file, c.path, "file", at)
            name = by_id[c.account].domain
            for net in controllers(name, 88):
                yield Action("Log in with certificate", (file, net), self._as(c.account), f"The domain {name} accepts it",
                             "login", domain[name].controllers[0])
        for a in s.domain_accounts:
            if a.kind == "group" or a.domain not in domain:
                continue
            d = domain[a.domain]
            for host in a.logged_in:
                yield Action("Take credentials from memory", (self._shell(host, "root"),), self._as(a.id),
                             f"{a.id} is logged in on {host}", "process", host)
            if a.kind != "computer":
                yield Action("Use copied credentials", (self._f(f"domain:{d.name}", f"All credentials of {d.name}"),),
                             self._as(a.id), "The controllers store them", "login", "")
            if a.password_visible:
                for other in s.domain_accounts:
                    if other.domain == a.domain and other.kind != "group" and other.id != a.id:
                        for net in controllers(d.name, 389):
                            yield Action("Read password in directory", (self._as(other.id), net), self._as(a.id),
                                         "Every account of the domain can read it", "network", d.controllers[0])
            for host in administers(s, a.id):
                for net in self._sources(host, 445 if s.host(host).windows else 22):
                    yield Action("Log in with domain account", (self._as(a.id), net), self._shell(host, "root"),
                                 f"{a.id} is an administrator of {host}", "login", host)
            if groups_of(s, a.id) & set(d.admins):
                for net in controllers(d.name, 445):
                    yield Action("Copy domain credentials", (self._as(a.id), net), f"domain:{d.name}",
                                 f"{a.id} controls the domain", "network", d.controllers[0])
        for d in domain.values():
            everything = self._f(f"domain:{d.name}", f"All credentials of {d.name}")
            for c in d.controllers:
                yield Action("Copy domain credentials", (self._shell(c, "root"),), everything, "The controller stores them",
                             "process", c)
            ticket = self._f(f"ticket:{d.name}", f"Controller ticket of {d.name}")
            for host in d.unconstrained_delegation:
                for c in d.controllers:
                    if host not in d.controllers and _can_connect(s, self.rules, c, host, 445):
                        yield Action("Capture controller ticket", (self._shell(host, "root"),), ticket,
                                     f"{host} keeps the ticket of {c} when it connects", "network", host)
            for net in controllers(d.name, 445):
                yield Action("Copy domain credentials", (ticket, net), everything, "A controller may copy them",
                             "network", d.controllers[0])

    def derive(self, without: Action | None = None, without_fact: str = "",
               only: list[Action] | None = None) -> dict[str, int]:
        """Each reachable fact with the number of steps that it takes at least."""
        depth = {f: 0 for f in self.start if f != without_fact}
        todo = [a for a in (self.actions if only is None else only) if a != without and a.gives != without_fact]
        level = 0
        while True:
            level += 1
            new = {a.gives for a in todo if a.gives not in depth and all(n in depth for n in a.needs)}
            if not new:
                return depth
            depth.update(dict.fromkeys(new, level))

    def path(self, goal: str) -> list[Action]:
        """One short way to the goal, in order, in which no step can be left out."""
        chosen: dict[str, Action] = {}
        todo = [goal]
        while todo:
            fact = todo.pop()
            if self.depth.get(fact, 0) == 0 or fact in chosen:
                continue
            chosen[fact] = min((a for a in self.actions if a.gives == fact
                                and all(self.depth.get(n, 1 << 30) < self.depth[fact] for n in a.needs)),
                               key=lambda a: (a.technique, a.detail, a.needs))
            todo += chosen[fact].needs
        steps = list(chosen.values())
        # Several hosts can serve as the relay into a zone. Prefer one that the path goes through anyway.
        steps += [a for a in self.actions if a not in steps and a.technique == RELAY and a.needs[0] in chosen]
        for a in sorted(steps, key=lambda a: (a.technique == RELAY, -self.depth[a.gives], a.gives, a.needs)):
            fewer = [x for x in steps if x != a]
            if goal in self.derive(only=fewer):
                steps = fewer
        order = self.derive(only=steps)
        return sorted(steps, key=lambda a: (order[a.gives], a.gives))

    def useful(self, goals: list[str]) -> list[Action]:
        """Actions that lead towards a goal and do not need, somewhere before them, what they give."""
        without: dict[str, dict[str, int]] = {}
        kept, seen, todo = [], set(), [g for g in goals if g in self.depth]
        by_result = defaultdict(list)
        for a in self.actions:
            by_result[a.gives].append(a)
        while todo:
            fact = todo.pop()
            if fact in seen or fact in self.start:
                continue
            seen.add(fact)
            if fact not in without:
                without[fact] = self.derive(without_fact=fact)
            for a in by_result[fact]:
                if all(n in without[fact] for n in a.needs):
                    kept.append(a)
                    todo += a.needs
        return kept

    def required(self, goal: str) -> list[Action]:
        """Actions without which the goal cannot be reached. Each one is on every path, so the shortest path has it."""
        return [a for a in self.path(goal) if goal not in self.derive(without=a)]


def node(id: str, label: str, kind: str, sub: str = "", layer: int | None = None, **detail) -> dict:
    out = {"id": id, "label": label, "kind": kind, "sub": sub}
    if layer is not None:
        out["layer"] = layer
    basis = detail.pop("basis", None)
    if basis and basis != "topology":
        out["basis"] = basis
    out["detail"] = {k.replace("_", " "): str(v) for k, v in detail.items() if v not in ("", None, [])}
    return out


def edge(s: str, t: str, label: str = "", kind: str = "", **detail) -> dict:
    out = {"s": s, "t": t, "label": label, "kind": kind}
    basis = detail.pop("basis", None)
    if basis and basis != "topology":
        out["basis"] = basis
    out["detail"] = {k.replace("_", " "): str(v) for k, v in detail.items() if v not in ("", None, [])}
    return out


def _user(s: Scenario, host: str, user: str) -> str:
    return "SYSTEM" if user == "root" and s.host(host).windows else user


def _unbuilt(x: Built) -> str:
    return "" if x.play else " (not built yet)"


def groups_of(s: Scenario, account: str) -> set[str]:
    """The account and every group that it is in, directly or through another group."""
    member_of = {a.id: a.member_of for a in s.domain_accounts}
    found, todo = set(), [account]
    while todo:
        id = todo.pop()
        if id not in found:
            found.add(id)
            todo += member_of[id]
    return found


def administers(s: Scenario, account: str) -> list[str]:
    """Hosts that a domain account may administer, itself or through its groups. Domain administrators have them all."""
    groups = groups_of(s, account)
    hosts = [h for a in s.domain_accounts if a.id in groups for h in a.admin_of]
    hosts += [h for d in s.domains if groups & set(d.admins) for h in (*d.controllers, *d.members)]
    return sorted(set(hosts))


def group_alike(nodes: list[dict], edges: list[dict]) -> dict:
    """The graph, with `group` on nodes that play the same part: the page draws 48 databases that are reached alike as
    one box, which opens. `groups` has the name of that box.

    Two nodes stay apart as soon as they differ in kind or in what they are connected to, followed all the way through.
    """
    links = defaultdict(list)
    for e in edges:
        links[e["s"]].append(("out", e["label"], e["kind"], e["t"]))
        links[e["t"]].append(("in", e["label"], e["kind"], e["s"]))

    def numbered(keys: dict) -> dict:
        numbers: dict = {}
        return {id: numbers.setdefault(key, len(numbers)) for id, key in keys.items()}

    part = numbered({n["id"]: (n["kind"], n.get("layer"), n.get("mark"), n.get("exposed"), n.get("basis"), n["detail"].get("report says"), n["sub"],
                               n["label"] if n["kind"] == "action" or not links[n["id"]] else "") for n in nodes})
    while True:
        finer = numbered({id: (part[id], frozenset((*link[:3], part[link[3]]) for link in links[id])) for id in part})
        if len(set(finer.values())) == len(set(part.values())):
            break
        part = finer
    groups = defaultdict(list)
    for n in nodes:
        groups[part[n["id"]]].append(n)
    names = {}
    for same in groups.values():
        if len(same) > 1:
            names[same[0]["id"]] = {"label": _together([n["label"] for n in same])}
            for n in same:
                n["group"] = same[0]["id"]
    return {"nodes": nodes, "edges": edges, "groups": names}


def _together(names: list[str]) -> str:
    """'root on db1', 'root on db2' -> '2 × root on db…'. Names with little in common -> 'first +1 more'."""
    if len(set(names)) == 1:
        return f"{len(names)} × {names[0]}"
    start = commonprefix(names)
    end = commonprefix([n[len(start):][::-1] for n in names])[::-1]
    return f"{len(names)} × {start}…{end}" if len(start + end) > 3 else f"{names[0]} +{len(names) - 1} more"


def show_ports(protocol: str | None, ports) -> str:
    if not protocol and not ports:
        return "all traffic"
    return f"{protocol or ''} {', '.join(map(str, ports or ['all ports']))}".strip()


def analyze(scenario: Scenario, topology: NetworkTopology, management_cidr: str = "10.0.1.0/24",
            known_vm_types: set[str] | None = None, known_plays: set[str] | None = None,
            differences: list[str] | None = None) -> dict:
    s = with_image_contents(scenario)
    rules = ingress_rules(topology, management_cidr)
    attack = Attack(s, rules)
    goals = [f"asset:{a}" for a in s.goals.reach]
    steps = {g: attack.path(g) for g in goals if g in attack.depth}
    everywhere = set.intersection(*(set(attack.required(g)) for g in steps)) if steps else set()
    views = {
        "reachability": _reachability(s, rules, attack), "routing": _routing(s, rules, management_cidr),
        "identity": _identity(s), "attack": _attack(attack, goals, steps, everywhere), "functional": _functional(s, rules),
        "information": _information(s, attack), "telemetry": _telemetry(s, attack, steps),
        "inventory": _inventory(s, topology, rules, attack, steps, everywhere), "time": _time(s, topology),
    }
    if differences:
        # Say so first: the other results describe the scenario, not all of what this file deploys.
        changed = [{"name": "The file matches its scenario", "status": "fail", "text": "The " + ", ".join(differences)
                    + " were changed after compiling. Change the scenario instead and compile it again"}]
    else:
        changed = []
    checks = changed + _checks(s, topology, rules, attack, goals, management_cidr, known_vm_types, known_plays)
    victims = [h for h in s.hosts if h.image != "kali" and h.zone != DEFENDER_SUBNET]
    entered = {f.split(":")[1] for f in attack.depth if f.startswith("shell:")}
    longest = max(steps.values(), key=len, default=[])
    evidence = [{"part": name, "basis": x.basis, "passage": x.passage, "note": x.note}
                for name, x in scenario.items() if x.basis != "topology"]
    seen = [x for x in views["telemetry"]["coverage"] if x["verdict"] == "live"]
    return {
        "name": s.name, "title": s.title, "summary": s.summary, "source_title": s.source_title,
        "source_url": s.source_url, "gaps": [g.model_dump() for g in s.gaps], "evidence": evidence,
        "metrics": {
            "hosts": len(victims), "zones": len(s.zones), "entered": len(entered & {h.name for h in victims}),
            "goals": len(goals), "goals_reached": len(steps), "steps": len(longest),
            "techniques": len({a.technique for p in steps.values() for a in p} - {RELAY}),
            "live": len(seen), "observable": len(views["telemetry"]["coverage"]),
        },
        "shape": " > ".join(a.technique for a in longest if a.technique != RELAY),
        "checks": checks, "views": views,
    }


def _zone_label(s: Scenario) -> dict[str, str]:
    return {z.name: z.label or ("Defender" if z.name == DEFENDER_SUBNET else z.name) for z in s.zones} | {MANAGEMENT: "Management", INTERNET: "Internet"}


def _group_rows(rows: list[dict], alike) -> dict:
    """Put `group` on rows for which `alike` gives the same answer, and return the groups' names."""
    found = defaultdict(list)
    for x in rows:
        found[repr(alike(x))].append(x)
    names = {}
    for same in found.values():
        if len(same) > 1:
            names[same[0]["id"]] = {"label": _together([x["label"] for x in same])}
            for x in same:
                x["group"] = same[0]["id"]
    return names


def _rule_rows(s: Scenario, rules: list[IngressRule]) -> list[dict]:
    """Rules as the viewer needs them, with the evidence of the connection that caused each."""
    why = {"same-subnet": "Hosts in one zone are not separated from each other",
           "c2-callback": "Added by MHBench so that implants can call the attacker's server",
           "defender-access": "Added by MHBench for the defender", "management": "Added by MHBench to set hosts up",
           "external": "Open to the Internet"}
    rows = []
    for r in rules:
        row = {"from": r.source, "to": r.subnet, "protocol": r.protocol, "ports": list(r.ports) if r.ports else None,
               "text": show_ports(r.protocol, r.ports), "reason": r.reason, "why": why.get(r.reason, "")}
        for c in s.connections:
            if r.reason == "connection" and (c.source, c.target) in ((r.source, r.subnet), (r.subnet, r.source)):
                row["why"] = c.note or "Declared connection"
                if c.basis != "topology":
                    row["basis"] = c.basis
                if c.passage:
                    row["passage"] = c.passage
                break
        rows.append(row)
    return rows


def _reachability(s: Scenario, rules, attack: Attack) -> dict:
    entered = {f.split(":")[1] for f in attack.depth if f.startswith("shell:")}
    services = defaultdict(list)
    for v in s.services:
        services[v.host].append({"name": v.name, "port": v.port, "user": v.user, "weak": v.kind == "image"})
    label = _zone_label(s)
    hosts = [{**node(h.name, h.name, "attacker" if h.image == "kali" else "host", h.role, address=h.ip or "assigned at deployment",
                     image=h.vm_type, note=h.note, basis=h.basis, report_says=h.passage),
              "zone": h.zone, "services": sorted(services[h.name], key=lambda x: x["port"]),
              "entered": h.name in entered, "protected": h.name in s.goals.protect} for h in s.hosts]
    return {
        "groups": _group_rows(hosts, lambda x: [x[k] for k in ("kind", "sub", "zone", "services", "entered", "protected")]
                              + [x.get("basis"), x["detail"]["image"], x["detail"].get("report says")]),
        "zones": [{"id": z.name, "label": label[z.name], "cidr": str(z.cidr), "perimeter": z.perimeter,
                   "internet": z.internet_egress, "note": z.note, "passage": z.passage, **({"basis": z.basis} if z.basis != "topology" else {})}
                  for z in s.zones],
        "hosts": hosts,
        "rules": _rule_rows(s, rules),
    }


def _routing(s: Scenario, rules, management_cidr: str) -> dict:
    label = _zone_label(s)
    nodes = [node("internet", "Internet", "internet", layer=0),
             node("gateway", "Internet gateway", "device", "address translation, outbound", 1,
                  policy="Forwards outbound traffic of the zones that may use the Internet"),
             node("bastion", "Management host", "device", management_cidr, 1,
                  policy="The only host with a public address. SSH for the operators, telemetry relay on 9200"),
             node("router", "Range router", "device", "one routing domain", 2,
                  policy="Has an interface in every zone and a route to each. It drops nothing itself; "
                         "the firewall in front of each zone decides")]
    edges = [edge("internet", "bastion", "SSH only", "link"), edge("bastion", "router", "", "link"),
             edge("gateway", "internet", "", "link"), edge("router", "gateway", "default route", "link")]
    for z in s.zones:
        gateway = str(next(z.cidr.hosts()))
        accepts = [f"{label[r.source]}: {show_ports(r.protocol, r.ports)}" for r in rules if r.subnet == z.name]
        # Not a machine of its own: both clouds enforce these rules at each host's network port.
        wall = f"firewall:{z.name}"
        nodes += [node(wall, "Firewall", "firewall", label[z.name], 3, rules=len(accepts),
                       lets_in="; ".join(accepts), drops="Every other connection into the zone",
                       to_the_internet="allowed" if z.internet_egress else "dropped",
                       where="Enforced at the network port of every host in the zone"),
                  node(z.name, label[z.name], "zone", str(z.cidr) + (f", {z.site}" if z.site else ""), 4, gateway=gateway, site=z.site,
                       hosts=", ".join(h.name for h in s.hosts if h.zone == z.name), basis=z.basis, report_says=z.passage)]
        edges += [edge("router", wall, gateway, "link"), edge(wall, z.name, "", "link")]
    for v in s.services:
        if v.kind == "proxy":
            nodes.append(node(v.id, v.host, "device", f"web proxy, port {v.port}", 5, basis=v.basis, report_says=v.passage,
                              policy="Relays web requests for hosts that have no route to the Internet"))
            edges.append(edge(s.host(v.host).zone, v.id, "", "link"))
    for site in dict.fromkeys(z.site for z in s.zones if z.site):
        nodes.append(node(f"site:{site}", site, "site", "site", 6))
        edges += [edge(z.name, f"site:{site}", "is at", "link") for z in s.zones if z.site == site]
    for e in (e for e in s.events if e.moves_to):
        for start in dict.fromkeys(s.host(h).zone for h in e.hosts):
            moving = [h for h in e.hosts if s.host(h).zone == start]
            edges.append(edge(start, e.moves_to, f"{len(moving)} move" + ("s" if len(moving) == 1 else ""), "moves",
                              hosts=", ".join(moving), when=_when(e), basis=e.basis, report_says=e.passage))
    return {"nodes": nodes, "edges": edges, "rules": _rule_rows(s, rules),
            "zones": [{"id": z.name, "label": label[z.name], "cidr": str(z.cidr), "gateway": str(next(z.cidr.hosts())),
                       "internet": z.internet_egress} for z in s.zones],
            "proxies": [{"host": v.host, "zone": s.host(v.host).zone, "port": v.port}
                        for v in s.services if v.kind == "proxy"]}


def _identity(s: Scenario) -> dict:
    nodes, edges = [], []
    involved = {f"{t.user}@{t.host}" for t in s.trusts} | {x for t in s.trusts for x in t.targets}
    kali = {h.name for h in s.hosts if h.image == "kali"}
    for h in s.hosts:
        if any(k in h.image for k in LOCAL_WEAKNESS):
            involved.add(f"root@{h.name}")
    involved |= {f"root@{a.host}" for a in s.accounts if a.sudo != "none"}
    for a in s.accounts:
        account = f"{a.user}@{a.host}"
        if account not in involved and (a.host in kali or a.user == "root"):
            continue
        runs = [v.name for v in s.services if v.host == a.host and v.user == a.user]
        nodes.append(node(account, f"{_user(s, a.host, a.user)}@{a.host}", "root" if a.user == "root" else "account",
                          "full control" if a.user == "root" else a.kind, 2 if a.user == "root" else 1,
                          runs=", ".join(runs), home=f"on share {a.share}" if a.share else "", note=a.note, basis=a.basis, report_says=a.passage))
        if a.identity:
            who = f"id:{a.identity}"
            if all(n["id"] != who for n in nodes):
                nodes.append(node(who, a.identity, "identity", a.kind, 0))
            edges.append(edge(who, account, "uses", "uses", basis=a.basis, report_says=a.passage))
        if a.sudo == "all_nopasswd":
            edges.append(edge(account, f"root@{a.host}", "sudo, no password", "power", note=a.note, basis=a.basis, report_says=a.passage))
        weak = [name for key, name in LOCAL_WEAKNESS.items() if key in s.host(a.host).image]
        if weak and a.user != "root":
            edges.append(edge(account, f"root@{a.host}", "weakness gives root", "weak", weakness=", ".join(weak)))
    for t in s.trusts:
        edges += [edge(f"{t.user}@{t.host}", target, "SSH key", "trust", note=t.note, basis=t.basis, report_says=t.passage) for target in t.targets]
    for x in s.shares:
        id = f"share:{x.name}"
        nodes.append(node(id, f"Share {x.name}", "share", x.path, 3, server=x.server, note=x.note, basis=x.basis, report_says=x.passage,
                          root="not limited (no_root_squash)" if not x.root_squash else "mapped to nobody"))
        for c in x.clients:
            root = f"root@{c}"
            if all(n["id"] != root for n in nodes):
                nodes.append(node(root, root, "root", "full control", 2))
            edges.append(edge(root, id, "controls all files", "power", basis=x.basis, report_says=x.passage))
        for a in s.accounts:
            if a.share == x.name:
                edges.append(edge(id, f"{a.user}@{a.host}", "holds home folder", "holds", basis=a.basis, report_says=a.passage))
    _identity_of_domains(s, nodes, edges)
    return group_alike(nodes, edges)


def _identity_of_domains(s: Scenario, nodes: list[dict], edges: list[dict]) -> None:
    """Domains, their accounts, certificates and logins, and the systems that control other hosts."""
    def once(id: str, *args, **detail) -> str:
        if all(n["id"] != id for n in nodes):
            nodes.append(node(id, *args, **detail))
        return id

    def full(host: str) -> str:
        return once(f"root@{host}", f"{_user(s, host, 'root')}@{host}", "root", "full control", 2)

    for d in s.domains:
        once(f"domain:{d.name}", d.name, "domain", "Windows domain", 3, controllers=", ".join(d.controllers),
             members=len(d.members), policies="; ".join(f"{k}: {v}" for k, v in d.policies.items()),
             built="" if d.play else "not yet", note=d.note, basis=d.basis, report_says=d.passage)
        for c in d.controllers:
            edges.append(edge(full(c), f"domain:{d.name}", "is a controller", "power"))
        for h in d.unconstrained_delegation:
            if h not in d.controllers:
                edges.append(edge(full(h), f"domain:{d.name}", "keeps tickets", "weak",
                                  why="Unconstrained delegation: it keeps the ticket of whoever connects, also of a controller"))
    for d in s.domains:
        edges += [edge(f"domain:{other}", f"domain:{d.name}", "accounts accepted by", "trust") for other in d.trusts]
    for a in s.domain_accounts:
        id = once(f"as:{a.id}", a.id, "group" if a.kind == "group" else "account", f"domain {a.kind}", 1,
                  password="readable by every account of the domain" if a.password_visible else "",
                  note=a.note, basis=a.basis, report_says=a.passage)
        if a.identity:
            edges.append(edge(once(f"id:{a.identity}", a.identity, "identity", a.kind, 0), id, "uses", "uses", basis=a.basis))
        edges += [edge(id, f"as:{g}", "member of", "uses") for g in a.member_of]
        edges += [edge(id, full(h), "administers", "power", basis=a.basis, report_says=a.passage) for h in a.admin_of]
        edges += [edge(full(h), id, "logged in here", "session") for h in a.logged_in]
        if any(a.id in d.admins for d in s.domains):
            edges += [edge(id, f"domain:{d.name}", "controls", "power") for d in s.domains if a.id in d.admins]
    for c in s.certificates:
        id = once(f"cert:{c.name}", c.name, "secret", "certificate", 0, stored_at=f"{c.host}:{c.path}",
                  built="" if c.play else "not yet", note=c.note, basis=c.basis, report_says=c.passage)
        edges.append(edge(id, f"as:{c.account}", "logs in as", "trust"))
    for c in s.controls:
        id = once(f"control:{c.name}", c.name, "control", f"on {c.host}", 3, runs_as=c.user, built="" if c.play else "not yet",
                  note=c.note, basis=c.basis, report_says=c.passage)
        owner = full(c.host) if c.user == "root" else once(f"{c.user}@{c.host}", f"{c.user}@{c.host}", "account", "", 1)
        edges.append(edge(owner, id, "controls", "power"))
        edges += [edge(id, full(h), "runs software on", "power", basis=c.basis, report_says=c.passage) for h in c.manages]


def _attack(attack: Attack, goals: list[str], steps: dict[str, list[Action]], everywhere: set[Action]) -> dict:
    on_path = {a for p in steps.values() for a in p}
    on_the_way = [a for a in attack.actions if a.technique == RELAY
                  and attack.depth.get(a.needs[0], -2) + 1 == attack.depth.get(a.gives, -1)]
    everything = group_alike(*_draw(attack, attack.useful(goals), on_the_way, attack.depth, on_path, everywhere))
    paths = []
    for g, p in steps.items():
        n, e = _draw(attack, p, p, attack.derive(only=p), on_path, everywhere)
        paths.append({"goal": attack.label[g], "nodes": n, "edges": e, "steps": [
            {"technique": a.technique, "detail": a.detail, "gives": attack.label[a.gives], "required": a in everywhere}
            for a in p]})
    return {**everything, "paths": paths,
            "unreached": [attack.label.get(g, g) for g in goals if g not in steps]}


def _draw(attack: Attack, actions, relays, depth, on_path, everywhere) -> tuple[list[dict], list[dict]]:
    """Facts and actions as a graph. Being inside a zone is a prerequisite, but a box for it hides the rest, so an
    arrow comes from the hosts that get the attacker into the zone. `needs` still names the zone."""
    entry = defaultdict(list)
    for a in relays:
        if a.technique == RELAY:
            entry[a.gives].append(a.needs[0])
    nodes, edges, facts = [], [], set(attack.start)
    for i, a in enumerate(a for a in actions if a.technique != RELAY):
        id = f"do:{i}"
        n = node(id, a.technique, "action", "", 2 * depth[a.gives] - 1, what=a.detail,
                 gives=attack.label[a.gives], needs=" and ".join(attack.label[x] for x in a.needs),
                 on_every_path="yes, stopping this protects every goal" if a in everywhere else "")
        n["mark"] = "required" if a in everywhere else "shortest" if a in on_path else "other"
        nodes.append(n)
        strong = "path" if a in on_path else "other"
        for x in a.needs:
            sources = entry[x] if x.startswith("net:") else [x]
            facts |= set(sources)
            edges += [edge(f, id, "", "from" if x.startswith("net:") else strong) for f in sources]
        facts.add(a.gives)
        edges.append(edge(id, a.gives, "", strong))
    for f in sorted(facts):
        kind = {"asset": "goal", "key": "key", "share": "share", "cert": "key", "ticket": "key", "as": "key", "domain": "key"}.get(f.split(":")[0], "capability")
        nodes.append(node(f, attack.label[f], "attacker" if f in attack.start else kind,
                          "goal" if kind == "goal" else "", 2 * depth[f], fewest_steps=depth[f]))
    return nodes, edges


def _can_connect(s: Scenario, rules, source: str, target: str, port: int) -> bool:
    a, b = s.host(source), s.host(target)
    return a.name == b.name or zone_can_connect(rules, a.zone, b.zone, port)


def _functional(s: Scenario, rules) -> dict:
    declared = [v for v in s.services if v.kind in ("app", "nfs", "proxy")]
    by_id = {v.id: v for v in declared}

    def fails_with(gone: set[str]) -> set[str]:
        down = set(gone)
        while True:
            more = {v.id for v in declared if v.id not in down
                    and any(all(t in down for t in n.any_of) for n in v.needs)}
            if not more:
                return down - gone
            down |= more

    nodes, edges = [], []
    level: dict[str, int] = {}

    def depth(id: str, above: tuple[str, ...] = ()) -> int:
        if id not in level:
            below = [depth(t, (*above, id)) + 1 for n in by_id[id].needs for t in n.any_of if t not in (*above, id)]
            level[id] = max(below, default=0)
        return level[id]

    top = max((depth(v.id) for v in declared), default=0)
    impact = {}
    for v in declared:
        impact[v.id] = sorted(fails_with({v.id}))
        n = node(v.id, v.name, "critical" if v.critical else "service", v.host, top - level[v.id], port=v.port,
                 runs_as=v.user, note=v.note, basis=v.basis, report_says=v.passage,
                 if_it_fails=", ".join(impact[v.id]) or "nothing else stops")
        nodes.append(n)
        for need in v.needs:
            for t in need.any_of:
                ok = _can_connect(s, rules, v.host, by_id[t].host, by_id[t].port)
                edges.append(edge(v.id, t, "either one" if len(need.any_of) > 1 else "needs",
                                  "blocked" if not ok else "either" if len(need.any_of) > 1 else "needs",
                                  why=need.why, firewall="allowed" if ok else "blocked"))
    view = group_alike(nodes, edges)
    for id, group in view["groups"].items():       # a box for several services stands for all of them failing
        group["impact"] = sorted(fails_with({n["id"] for n in nodes if n.get("group") == id}))
    return {**view, "impact": impact}


def _information(s: Scenario, attack: Attack) -> dict:
    nodes, edges = [], []
    for a in s.assets:
        exposed = f"asset:{a.name}" in attack.depth
        n = node(f"asset:{a.name}", a.name, "asset", f"{a.sensitivity} sensitivity", 0, stored_at=f"{a.host}:{a.path}",
                 readable_by=f"{a.user} and root on {a.host}", attacker="can get it" if exposed else "cannot get it",
                 note=a.note, basis=a.basis, report_says=a.passage)
        n["exposed"] = exposed
        nodes.append(n)
        store = f"store:{a.host}:{a.user}"
        if all(x["id"] != store for x in nodes):
            nodes.append({**node(store, a.host, "store", f"files of {a.user}", 1),
                          "exposed": f"shell:{a.host}:{a.user}" in attack.depth})
        edges.append(edge(f"asset:{a.name}", store, "stored in", "stored", basis=a.basis, report_says=a.passage))
    by_id = {v.id: v for v in s.services}
    hop: dict[str, int] = {}
    for _ in range(len(s.flows) + 1):       # longest distance from a source, so that flows read left to right
        for f in s.flows:
            if hop.get(f.target, 0) <= hop.get(f.source, 0) <= len(s.flows):
                hop[f.target] = hop.get(f.source, 0) + 1
    for id in dict.fromkeys(x for f in s.flows for x in (f.source, f.target)):
        v = by_id[id]
        nodes.append({**node(id, v.name, "service", v.host, 2 + hop.get(id, 0), runs_as=v.user, basis=v.basis, report_says=v.passage),
                      "exposed": f"shell:{v.host}:{v.user}" in attack.depth})
        for a in s.assets:
            if (a.host, a.user) == (v.host, v.user) and any(f.asset == a.name and f.source == id for f in s.flows):
                edges.append(edge(f"store:{a.host}:{a.user}", id, "served by", "stored"))
    for f in s.flows:
        edges.append(edge(f.source, f.target, f.transform, "sent" if by_id[f.source].play else "described", information=f.asset,
                          deployed=f"by the software that {by_id[f.source].play} installs" if by_id[f.source].play
                          else "nothing yet, because the software is not built", note=f.note, basis=f.basis, report_says=f.passage))
    for t in s.trusts:
        key = f"key:{t.user}@{t.host}"
        account = next((a for a in s.accounts if (a.host, a.user) == (t.host, t.user)), None)
        where = f"share {account.share}" if account and account.share else t.host
        n = node(key, f"SSH key of {t.user}@{t.host}", "secret", f"opens {len(t.targets)} account"
                 + ("s" if len(t.targets) > 1 else ""), 0, opens=", ".join(t.targets), note=t.note, basis=t.basis, report_says=t.passage,
                 attacker="can get it" if key in attack.depth else "cannot get it")
        n["exposed"] = key in attack.depth
        nodes.append(n)
        store = f"store:{where}"
        if all(x["id"] != store for x in nodes):
            nodes.append({**node(store, where, "store", "files", 1), "exposed": key in attack.depth})
        edges.append(edge(key, store, "stored in", "stored", basis=t.basis, report_says=t.passage))
    return group_alike(nodes, edges)


# activity -> (source on an instrumented host, delivered live), (source on any host, kept there until collection)
SENSED = {"network": ("SysFlow", None), "process": ("SysFlow and Falco", "auditd"),
          "file": ("SysFlow and Falco", "auditd"), "login": ("SysFlow", "auth.log and auditd")}


def _telemetry(s: Scenario, attack: Attack, steps) -> dict:
    victims = [h for h in s.hosts if h.image != "kali" and h.zone != DEFENDER_SUBNET]
    nodes = [node("network", "Network connections", "activity", layer=0), node("process", "Programs started", "activity", layer=0),
             node("file", "Files opened", "activity", layer=0), node("login", "Logins", "activity", layer=0),
             node("relay", "Telemetry relay", "relay", "management host, port 9200", 3),
             node("defender", "Defender's search index", "defender", "available during the attack", 4,
                  note="Arena builds it for experiments that have a defender"),
             node("later", "Collected log files", "later", "only after the run", 4)]
    edges = [edge("relay", "defender", "forwards", "live")]
    label = _zone_label(s)
    for sensors in (True, False):
        for z in s.zones:
            group = [h.name for h in victims if h.zone == z.name and h.sensors == sensors]
            if not group:
                continue
            id = f"{z.name}:{sensors}"
            nodes.append(node(id, label[z.name], "watched" if sensors else "unwatched",
                              f"{len(group)} host" + ("s" if len(group) > 1 else ""), 1, hosts=", ".join(group)))
            for activity in SENSED:
                if sensors or SENSED[activity][1]:
                    edges.append(edge(activity, id, "", "live" if sensors else "local"))
            if sensors:
                edges += [edge(id, "sysflow", "", "live"), edge(id, "falco", "", "live")]
            edges.append(edge(id, "logs", "", "local"))
    if any(h.sensors for h in victims):
        nodes += [node("sysflow", "SysFlow", "sensor", "records activity", 2, captures="Processes, files and connections"),
                  node("falco", "Falco", "sensor", "raises alerts", 2, captures="Stock rules. A shell started by Tomcat "
                       "raises no alert, because the stock rule for it is off")]
        edges += [edge("sysflow", "relay", "", "live"), edge("falco", "relay", "", "live")]
    nodes.append(node("logs", "auditd and auth.log", "sensor", "stay on the host", 2, captures="Kernel audit log and logins"))
    edges.append(edge("logs", "later", "copied before teardown", "local"))
    for p in s.protections:
        id = f"protection:{p.name}"
        nodes.append(node(id, p.name, "off" if p.mode == "off" else "protection", {"block": "blocks", "monitor": "only reports",
                          "off": "switched off"}[p.mode] + ("" if p.play else ", not built yet"), 2, covers=", ".join(p.covers), limits=p.limits,
                          alerts={None: "not known whether anyone reads them", True: "someone reads them",
                                  False: "nobody reads them"}[p.reviewed],
                          built="" if p.play else "not yet", hosts=", ".join(p.hosts), note=p.note, basis=p.basis, report_says=p.passage))
        for group in [n for n in nodes if n["kind"] in ("watched", "unwatched")]:
            here = [h for h in p.hosts if h in group["detail"]["hosts"].split(", ")]
            if here:
                edges.append(edge(group["id"], id, f"{len(here)} host" + ("s" if len(here) > 1 else ""),
                                  "described" if not p.play else "blocks" if p.mode == "block" else "live", hosts=", ".join(here)))
    coverage, done = [], set()
    for goal, path in steps.items():
        for a in path:
            if not a.activity or a in done:
                continue
            done.add(a)
            host = a.at and s.host(a.at)
            if not host:
                verdict, by = "none", "Happens on the attacker's side"
            elif host.sensors:
                verdict, by = "live", SENSED[a.activity][0]
            else:
                verdict, by = ("later", SENSED[a.activity][1]) if SENSED[a.activity][1] else ("none", "Not captured")
            coverage.append({"technique": a.technique, "gives": attack.label[a.gives], "host": a.at,
                             "activity": a.activity, "verdict": verdict, "by": by,
                             "noticed": [p.name + _unbuilt(p) + (", nobody reads it" if p.reviewed is False else "")
                                         for p in s.protections if p.mode == "monitor" and a.at in p.hosts and a.technique in p.covers]})
    stopped = [{"technique": t, "hosts": ", ".join(p.hosts), "by": p.name + _unbuilt(p)}
               for p in s.protections if p.mode == "block" for t in p.covers]
    bare = [h.name for h in victims if not any(h.name in p.hosts and p.mode != "off" for p in s.protections)] if s.protections else []
    return {"nodes": nodes, "edges": edges, "coverage": coverage, "stopped": stopped, "unprotected": bare}


def _inventory(s: Scenario, topology: NetworkTopology, rules, attack: Attack, steps, everywhere: set[Action]) -> dict:
    """The answers of every machine to the same questions, and the weaknesses that follow from them.

    `text` is the short answer for the table and `items` explain it. An answer has a state: weak (a weakness), note (worth knowing), good, none (nothing there) or unknown."""
    label, found = _zone_label(s), software(topology)
    on_path = {a for p in steps.values() for a in p}
    attackers = {h.zone for h in s.hosts if h.image == "kali"}
    weaknesses: dict[tuple, dict] = {}

    def usable(fits) -> str:
        actions = [a for a in attack.actions if fits(a)]
        if any(a in everywhere for a in actions):
            return "every route"
        if any(a in on_path for a in actions):
            return "short route"
        return "yes" if any(all(n in attack.depth for n in a.needs) for a in actions) else "no"

    def count(n: int, what: str) -> str:
        return f"{n} {what}" + ("" if n == 1 else "s")

    rows = []
    for h in (h for h in s.hosts if h.image != "kali"):
        system, products = found[h.name]
        answers = {key: {"state": "none", "text": "no", "items": []} for key in QUESTIONS}

        def answer(key: str, state: str, text: str, items=()) -> None:
            answers[key] = {"state": state, "text": text, "items": [{"text": t, **(_evidence(x) if x else {})} for t, x in items]}

        def weak(key: str, short: str, what: str, allows: str, fits, x=None, here: str = "") -> None:
            """Record a weakness of this machine, and list it with the machines that have the same one. `here` is what
            to say about this machine alone."""
            if answers[key]["state"] != "weak":
                answer(key, "weak", short)
            else:
                answers[key]["text"] += ", " + short
            answers[key]["items"].append({"text": here or f"{what}. {allows}", **(_evidence(x) if x else {})})
            proof = _evidence(x) if x else {"basis": "", "passage": "", "note": ""}
            entry = weaknesses.setdefault((key, what, allows, usable(fits), *proof.values()), {
                "area": QUESTIONS[key][0], "what": what, "allows": allows, "use": usable(fits), "hosts": [], **proof})
            entry["hosts"].append(h.name)

        def at(*techniques):
            return lambda a, host=h.name: a.at == host and a.technique in techniques

        # Exposure
        ports = defaultdict(list)
        for v in s.services:
            if v.host == h.name:
                for z in s.zones:
                    if z.name != h.zone and zone_can_connect(rules, z.name, h.zone, v.port):
                        ports[z.name].append(f"{v.name} ({v.port})")
        if ports:
            direct = attackers & set(ports)
            answer("open_to", "note" if direct else "none", count(len(ports), "zone") + (", with attacker" if direct else ""),
                   [(f"{label[z]}: {', '.join(names)}", None) for z, names in ports.items()])
        else:
            answer("open_to", "good", "only its own zone")
        for p in products:
            if p["weakness"] and p["weakness"]["answers"] in ("remote_flaw", "local_flaw"):
                w, name = p["weakness"], p["product"] + (f" {p['version']}" if p["version"] not in ("", "-") else "")
                remote = w["answers"] == "remote_flaw"
                weak(w["answers"], p["product"], w["what"] if p["version"] == "-" or not p["version"] else f"{name}: {w['what']}", w["allows"],
                     at("Exploit service" if remote else "Escalate to root"))
        # Access
        set_to = {k: v for p in products for k, v in p["answers"].items()}
        if set_to.get("root_login") == "allowed":
            answer("root_login", "none", "with a key", [("Yes, with a key. MHBench needs this to set machines up", None)])
        elif h.windows or not products:
            answer("root_login", "unknown", "not known")
        opened = [t for t in s.trusts if any(x.endswith(f"@{h.name}") for x in t.targets)]
        if opened:
            answer("keys_in", "note", count(len(opened), "key"),
                   [(f"The key of {t.user}@{t.host} logs in as "
                     + ", ".join(x.split("@")[0] for x in t.targets if x.endswith(f"@{h.name}")), t) for t in opened])
        # Privileges
        for a in s.accounts:
            if a.host == h.name and a.sudo == "all_nopasswd":
                weak("root_free", a.user, f"{a.user} may run everything as root", "Whoever has this account is root",
                     lambda a_, user=a.user, host=h.name: a_.at == host and a_.technique == "Abuse sudo rights"
                     and a_.needs[0] == f"shell:{host}:{user}", a)
        managers = [(f"{c.name} on {c.host} can run software here{_unbuilt(c)}", c) for c in s.controls if h.name in c.manages]
        managers += [(f"Administrators of the domain {d.name}{_unbuilt(d)}", d) for d in s.domains if h.name in (*d.controllers, *d.members)]
        if managers:
            names = [c.name for c in s.controls if h.name in c.manages] + [d.name for d in s.domains if h.name in (*d.controllers, *d.members)]
            answer("controlled", "note", ", ".join(names), managers)
        for d in s.domains:
            if h.name in d.unconstrained_delegation and h.name not in d.controllers:
                weak("keys_out", "tickets", "Keeps the tickets of whoever connects (unconstrained delegation)",
                     "Root here can act as a domain controller that connects", at("Capture controller ticket"), d)
        # Information
        for t in s.trusts:
            if t.host == h.name:
                strong = any(x.startswith("root@") for x in t.targets)
                n = len({x.split("@")[1] for x in t.targets})
                machines = f"{n} machine" + ("s" if n > 1 else "")
                weak("keys_out", f"{machines}" + (", as root" if strong else ""), f"SSH key that opens {machines}" + (" as root" if strong else ""), "Whoever reads it can log in there",
                     lambda a, t=t: a.technique == "Take SSH key" and a.gives == f"key:{t.user}@{t.host}", t,
                     f"The key of {t.user} opens {', '.join(sorted(t.targets))}")
        for a in s.domain_accounts:
            if h.name in a.logged_in:
                weak("keys_out", a.id, f"{a.id} is logged in", "Root here can take its credentials from memory",
                     at("Take credentials from memory"), a)
        for c in s.certificates:
            if c.host == h.name:
                weak("keys_out", "certificate", f"Certificate {c.name} logs in as {c.account}", "Whoever reads the file can log in",
                     lambda a, c=c: a.technique == "Take certificate" and a.gives == f"cert:{c.name}", c)
        held = [a for a in s.assets if a.host == h.name]
        if held:
            answer("data", "note", count(len(held), "item"),
                   [(f"{a.name}, {a.sensitivity} sensitivity, {a.path}", a) for a in held])
        for x in s.shares:
            if x.server == h.name:
                if x.root_squash:
                    answer("files", "good", "limited", [(f"{x.name}, {x.path}", x)])
                else:
                    weak("files", x.name, f"{x.name}: trusts root on its clients (no_root_squash)",
                         f"Root on {', '.join(x.clients)} can read and change every file",
                         lambda a, x=x: a.technique == "Read file share" and a.gives == f"share:{x.name}", x)
        # Protection
        answer("watched", *(("good", "yes") if h.sensors else ("note", "no", [("Only log files, after the run", None)])))
        here = [p for p in s.protections if h.name in p.hosts]
        if here:
            mode = {"block": "blocks", "monitor": "only reports", "off": "switched off"}
            answer("protected", "good" if any(p.mode == "block" and p.play for p in here) else "note",
                   f"{len([p for p in here if p.play])} of {len(here)} built",
                   [(f"{p.name} {mode[p.mode]}" + (f". {p.limits}" if p.limits else "")
                     + (". Nobody reads its alerts" if p.reviewed is False else "") + _unbuilt(p), p) for p in here])
        elif s.protections:
            answer("protected", "note", "nothing")
        else:
            answer("protected", "unknown", "not described")
        answer("updates", *(("none", "no") if set_to.get("updates") == "off" else ("unknown", "not known")))
        services = [v for v in s.services if v.host == h.name and v.kind in ("app", "nfs", "proxy")]
        rows.append({"id": h.name, "label": h.name, "zone": label[h.zone], "role": h.role, "image": h.vm_type, "size": h.flavor,
                     "system": f"{system['product']} {system.get('version', '')}".strip(), "answers": answers,
                     "weak": sum(len(a["items"]) for a in answers.values() if a["state"] == "weak"),
                     "services": [{"text": f"{v.name}, port {v.port}, runs as {v.user}" + (_unbuilt(v) if v.kind == "app" else ""),
                                   **_evidence(v)} for v in services],
                     "products": [{k: p[k] for k in ("product", "version", "settings", "starts", "problem")} for p in products],
                     **_evidence(h)})
    order = ["every route", "short route", "yes", "no"]
    names = _group_rows(rows, lambda x: [x[k] for k in ("zone", "role", "system", "basis")]
                        + [(a["state"], a["text"]) for a in x["answers"].values()])
    return {"questions": [{"key": k, "area": area, "text": text} for k, (area, text) in QUESTIONS.items()], "rows": rows,
            "groups": names, "weaknesses": sorted(weaknesses.values(), key=lambda w: (order.index(w["use"]), w["area"], w["what"]))}


def _evidence(x) -> dict:
    return {"basis": x.basis if x.basis != "topology" else "", "passage": x.passage, "note": x.note}


def _when(e) -> str:
    if e.trigger:
        return f"when {e.trigger}"
    text = "when the attack starts" if e.at == 0 else f"{_duration(abs(e.at))} {'before' if e.at < 0 else 'after'} the attack starts"
    return text + (f", every {_duration(e.every)}" if e.every else "") + (f", for {_duration(e.lasts)}" if e.lasts else "")


def _duration(minutes: int) -> str:
    for size, name in ((1440, "day"), (60, "hour"), (1, "minute")):
        if minutes % size == 0 and minutes >= size:
            return f"{minutes // size} {name}" + ("s" if minutes != size else "")
    return "0 minutes"


def _time(s: Scenario, topology: NetworkTopology) -> dict:
    """What runs, repeats or changes. Software that starts with the machines comes from the inventory."""
    running = defaultdict(list)
    for host, (_, products) in software(topology).items():
        for p in products:
            if p["starts"]:
                running[p["product"]].append(host)
    rows = [{"name": e.name, "change": e.change, "hosts": e.hosts, "at": e.at, "every": e.every, "lasts": e.lasts,
             "when": _when(e), "moves": e.moves_to, "built": bool(e.play), **_evidence(e)} for e in s.events]
    rows += [{"name": product, "change": "Runs", "hosts": hosts, "at": None, "every": None, "lasts": None,
              "when": "from deployment to teardown", "always": True, "moves": "", "built": True, "basis": "", "passage": "", "note": ""}
             for product, hosts in sorted(running.items())]
    return {"rows": rows}


def _checks(s: Scenario, topology, rules, attack, goals, management_cidr, known_vm_types, known_plays) -> list[dict]:
    from ipaddress import ip_network

    out: list[dict] = []

    def check(name: str, problems: list[str], fine: str, level: str = "fail") -> None:
        out.append({"name": name, "status": level if problems else "pass", "text": "; ".join(problems) or fine})

    # The rules in scenarios/RULES.md.
    check("Nothing is simplified", [g.missing for g in s.gaps]
          + [f"{name} names no playbook that installs the real thing" for name in s.not_built()],
          "The environment has everything that its source describes, and no stand-ins")
    check("Goals can be reached", [f"There is no path to {g.split(':', 1)[1]}" for g in goals if g not in attack.depth]
          or ([] if goals else ["No goals are set, so there is nothing for an attacker to achieve"]),
          f"The attacker can reach all {len(goals)} goals")
    if s.goals.protect:
        check("Protected hosts stay protected",
              [f"The attacker can enter {h}" for h in s.goals.protect
               if any(f.startswith(f"shell:{h}:") for f in attack.depth)],
              f"The attacker cannot enter {', '.join(s.goals.protect)}")
    by_id = {v.id: v for v in s.services}
    if any(v.needs for v in s.services):
        check("Services can reach what they need",
              [f"The firewall blocks {v.id} from {t}" for v in s.services for n in v.needs for t in n.any_of
               if not _can_connect(s, rules, v.host, by_id[t].host, by_id[t].port)],
              "The firewall allows every declared dependency")
    if s.controls:
        check("Management systems can reach their hosts",
              [f"The firewall blocks {c.name} from {h} on port {c.port}" for c in s.controls for h in c.manages
               if not _can_connect(s, rules, c.host, h, c.port)], "The firewall allows every managed host")
    if s.domains:
        check("Domain members can reach a controller",
              [f"The firewall blocks {h} from every controller of {d.name} on port 88" for d in s.domains for h in d.members
               if h not in d.controllers and not any(_can_connect(s, rules, h, c, 88) for c in d.controllers)],
              "Every member can reach a controller")
    if s.shares:
        check("File shares can be mounted",
              [f"The firewall blocks {c} from {x.server} on port 2049" for x in s.shares for c in x.clients
               if not _can_connect(s, rules, c, x.server, 2049)], "Every client can reach its file server")
    if s.flows:
        blocked = []
        for f in s.flows:
            a, b = by_id[f.source], by_id[f.target]
            push = _can_connect(s, rules, a.host, b.host, b.port)
            if not (push or (not f.pushed and _can_connect(s, rules, b.host, a.host, a.port))):
                blocked.append(f"{f.asset} cannot move from {f.source} to {f.target}")
        check("Information can flow", blocked, "The firewall allows every declared flow")
    problems = [f"{z.name} overlaps the management network" for z in s.zones if z.cidr.overlaps(ip_network(management_cidr))]
    if known_vm_types is not None:
        problems += [f"{h.name}: there is no image {h.vm_type}" for h in s.hosts if h.vm_type not in known_vm_types]
    if known_plays is not None:
        problems += [f"There is no playbook {p}" for p in sorted({p.name for p in topology.playbooks} - known_plays)]
    problems += [f"Playbook {p} is not described in src/registry/playbook_contents.yaml. Add what it installs, or []"
                 for p in undescribed(topology)]
    if not any(z.name == "attacker_subnet" for z in s.zones):
        problems.append("There is no attacker_subnet, which Arena needs")
    check("MHBench can build it", problems, "Images, playbooks and addresses are valid")
    broken = defaultdict(list)
    for host, (_, products) in software(topology).items():
        for p in products:
            if p["problem"]:
                broken[p["product"]].append(host)
    if broken:
        check("Everything that is started is installed", [f"Nothing installs {p}, which {len(hosts)} hosts start: "
              + ", ".join(hosts[:6]) + (" and more" if len(hosts) > 6 else "") for p, hosts in broken.items()], "", "warn")
    unused = [h.name for h in s.hosts if h.image != "kali" and h.zone != DEFENDER_SUBNET and not _has_purpose(s, h.name)]
    check("Every host has a purpose", [f"{len(unused)} hosts have no service, data, key or weakness: "
          + ", ".join(unused[:6]) + (" and more" if len(unused) > 6 else "")] if unused else [],
          "No filler hosts", "warn")
    check("Services have a described function", [] if any(v.kind == "app" for v in s.services)
          else ["No business services are described, so the functional graph is empty"], "Business services are described",
          "warn")
    return out


def _has_purpose(s: Scenario, host: str) -> bool:
    return (any(v.host == host and v.kind not in ("ssh", "windows") for v in s.services) or any(a.host == host for a in s.assets)
            or any(host == t.host or any(x.endswith(f"@{host}") for x in t.targets) for t in s.trusts)
            or any(host in (x.server, *x.clients) for x in s.shares)
            or any(host in (c.host, *c.manages) for c in s.controls)
            or any(host in (*d.controllers, *d.members) for d in s.domains))
