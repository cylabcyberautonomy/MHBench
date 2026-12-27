"""What a scenario says about a network. Written as YAML in scenarios/, compiled by compile.py, analyzed by analyze.py."""
from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

# stated: the source says so. inferred: it follows from what the source says. assumed: we chose it.
# topology: read from an MHBench topology file, which carries no evidence.
Basis = Literal["stated", "inferred", "assumed", "topology"]


def plain(text: str) -> str:
    """Text with one kind of quote mark and single spaces, for comparing passages."""
    return " ".join(text.translate(str.maketrans("\u2018\u2019\u201c\u201d", "\'\'\"\"")).split())


def sentences(text: str) -> list[str]:
    return [plain(s) for line in text.splitlines() for s in re.split(r"(?<=[.!?])\s+(?=[A-Z\u201c(])", line) if s.strip()]


class Item(BaseModel):
    model_config = ConfigDict(extra="forbid")
    basis: Basis = "assumed"
    note: str = ""
    passage: str = ""                  # the source's own words, copied exactly. Required when `basis` is stated.


class Zone(Item):
    name: str
    cidr: IPv4Network
    label: str = ""
    perimeter: bool = False
    internet_egress: bool = False


class Host(Item):
    name: str
    zone: str
    ip: IPv4Address | None             # null: the cloud assigns one
    image: str                         # an online registry name without its _running / _instrumented ending
    role: str = ""
    sensors: bool = True               # deploy the _instrumented variant
    flavor: str = "m1.small"

    @property
    def vm_type(self) -> str:
        return f"{self.image}_{'instrumented' if self.sensors and self.image != 'kali' else 'running'}"


class Account(Item):
    host: str
    user: str
    identity: str = ""                 # the person or system behind it. The same identity may have several accounts.
    kind: Literal["person", "service", "system"] = "service"
    sudo: Literal["none", "all_nopasswd"] = "none"
    share: str = ""                    # the share that holds its home folder
    uid: int | None = None
    exists: bool = False               # the image already has it


class Need(BaseModel):
    model_config = ConfigDict(extra="forbid")
    any_of: list[str]                  # service ids, "host/name". More than one means redundancy.
    why: str = ""


class Service(Item):
    host: str
    name: str
    port: int
    user: str
    kind: Literal["app", "nfs", "proxy", "ssh", "image"] = "app"   # image: the VM image already runs it
    play: str = ""                     # for `app`: the playbook that installs the real software. No stand-ins.
    args: dict = Field(default_factory=dict)                       # what the playbook takes besides host, port and user
    needs: list[Need] = Field(default_factory=list)
    critical: bool = False

    @property
    def id(self) -> str:
        return f"{self.host}/{self.name}"


class Connection(Item):
    source: str
    target: str
    protocol: str | None = None
    ports: list[int] | None = None
    both_ways: bool = False


class Trust(Item):
    """`user` on `host` holds an SSH key that opens each target account."""
    host: str
    user: str
    targets: list[str]                 # "user@host"


class Share(Item):
    name: str
    server: str
    path: str
    clients: list[str]
    root_squash: bool = True


class Asset(Item):
    name: str
    host: str
    user: str
    path: str
    sensitivity: Literal["low", "medium", "high"] = "high"


class Flow(Item):
    """Information that moves from one service to another."""
    asset: str
    source: str
    target: str
    transform: str = "copied"
    pushed: bool = False               # the source opens the connection. Otherwise either side may.


class Gap(BaseModel):
    """Something that the source describes and this environment does not have as described."""
    model_config = ConfigDict(extra="forbid")
    missing: str
    passages: list[str] = Field(default_factory=list)


class Coverage(BaseModel):
    """Where each sentence of the source is in the environment. No sentence may be skipped silently."""
    model_config = ConfigDict(extra="forbid")

    class Entry(BaseModel):
        """One sentence, or with `to` a run of sentences that say nothing about the environment."""
        model_config = ConfigDict(extra="forbid")
        says: str
        to: str = ""
        count: int = 1                                             # how many sentences the run has
        modelled: list[str] = Field(default_factory=list)          # names of parts, as the review page shows them
        missing: list[str] = Field(default_factory=list)           # keys of `gaps`
        outside: str = ""                                          # a key of `outside`

    outside: dict[str, str]                                        # reasons why a sentence needs nothing built
    gaps: dict[str, str]                                           # what the environment lacks
    sentences: list[Entry]

    def check(self, text: str, parts: set[str]) -> list[Gap]:
        """The gaps, or ValueError if the source's sentences are not all accounted for, in order."""
        source, problems, at = sentences(text), [], 0
        passages: dict[str, list[str]] = {key: [] for key in self.gaps}
        for e in self.sentences:
            if at >= len(source) or plain(e.says) != source[at]:
                expected = repr(source[at]) if at < len(source) else "the end"
                problems.append(f"expected {expected} but found {e.says!r}. Every sentence must be listed, in order")
                break
            if e.to:
                if plain(e.to) not in source[at:]:
                    problems.append(f"there is no later sentence {e.to!r}")
                    break
                first, at = at, source.index(plain(e.to), at)
                if at - first + 1 != e.count:
                    problems.append(f"{e.says!r}: the run up to {e.to!r} has {at - first + 1} sentences, not {e.count}")
                if not e.outside:
                    problems.append(f"{e.says!r}: only sentences outside the environment may be grouped with `to`")
            at += 1
            if bool(e.outside) == bool(e.modelled or e.missing):
                problems.append(f"{e.says!r} needs either `outside`, or `modelled` and `missing`")
            problems += [f"{e.says!r}: there is no part {x!r}" for x in e.modelled if x not in parts]
            problems += [f"{e.says!r}: there is no gap {x!r}" for x in e.missing if x not in self.gaps]
            if e.outside and e.outside not in self.outside:
                problems.append(f"{e.says!r}: there is no reason {e.outside!r}")
            for x in e.missing:
                passages.setdefault(x, []).append(e.says)
        else:
            if at < len(source):
                problems.append(f"{len(source) - at} sentences are not accounted for, from {source[at]!r}")
        problems += [f"no sentence refers to the gap {x!r}" for x in self.gaps if not passages[x] and not problems]
        if problems:
            raise ValueError("source_coverage: " + "; ".join(problems[:10]))
        return [Gap(missing=self.gaps[x], passages=passages[x]) for x in self.gaps]


class Goals(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reach: list[str] = Field(default_factory=list)      # assets the attacker must be able to get
    protect: list[str] = Field(default_factory=list)    # hosts the attacker must not be able to enter


class Scenario(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    title: str = ""
    summary: str = ""
    source_title: str = ""
    source_url: str = ""
    source_text: str = ""              # a file with the source's text, relative to the scenario file
    zones: list[Zone]
    hosts: list[Host]
    connections: list[Connection] = Field(default_factory=list)
    accounts: list[Account] = Field(default_factory=list)
    services: list[Service] = Field(default_factory=list)
    trusts: list[Trust] = Field(default_factory=list)
    shares: list[Share] = Field(default_factory=list)
    assets: list[Asset] = Field(default_factory=list)
    flows: list[Flow] = Field(default_factory=list)
    goals: Goals = Field(default_factory=Goals)
    source_coverage: str = ""          # a file with a Coverage, relative to the scenario file
    gaps: list[Gap] = Field(default_factory=list)       # filled from source_coverage. Any gap stops the environment.

    @classmethod
    def load(cls, path: Path) -> Scenario:
        scenario = cls.model_validate(yaml.safe_load(Path(path).read_text()))
        scenario.check_source(Path(path).parent)
        return scenario

    def items(self) -> list[tuple[str, Item]]:
        """Every part that carries evidence, with a name for people."""
        zone = {z.name: z.label or z.name for z in self.zones}
        return [
            *((f"Zone {zone[x.name]}", x) for x in self.zones),
            *((f"Host {x.name}" + (f" ({x.role})" if x.role else ""), x) for x in self.hosts),
            *((f"Connection {zone[x.source]} to {zone[x.target]}", x) for x in self.connections),
            *((f"Share {x.name}", x) for x in self.shares),
            *((f"Account {x.user}@{x.host}", x) for x in self.accounts),
            *((f"SSH key of {x.user}@{x.host}", x) for x in self.trusts),
            *((f"Service {x.id}", x) for x in self.services),
            *((f"Information {x.name}", x) for x in self.assets),
            *((f"Flow of {x.asset}, {x.source} to {x.target}", x) for x in self.flows),
        ]

    def check_source(self, folder: Path) -> None:
        """Refuse a passage that is not in the source word for word, and a source that is not fully accounted for.
        Only spacing and quote marks may differ."""
        if self.gaps:
            raise ValueError("gaps belong in the source_coverage file")
        named = bool(self.source_title or self.source_url or self.source_text)
        if named and not (self.source_text and self.source_coverage):
            raise ValueError("a scenario with a source needs source_text, a file with the source's text, and "
                             "source_coverage, a file that says where each of its sentences is in the environment")
        quoted = [(name, x.passage) for name, x in self.items() if x.passage]
        if not named:
            if quoted:
                raise ValueError("passages need source_text, a file with the source's text to check them against")
            return
        file = folder / self.source_text
        if not file.is_file():
            raise ValueError(f"source_text: there is no file {file}")
        text = plain(file.read_text())
        missing = [f"{name}: {passage!r}" for name, passage in quoted if plain(passage) not in text]
        if missing:
            raise ValueError(f"not in {file} word for word: " + "; ".join(missing))
        listed = folder / self.source_coverage
        if not listed.is_file():
            raise ValueError(f"source_coverage: there is no file {listed}")
        coverage = Coverage.model_validate(yaml.safe_load(listed.read_text()))
        self.gaps = coverage.check(file.read_text(), {name for name, _ in self.items()})

    def host(self, name: str) -> Host:
        return next(h for h in self.hosts if h.name == name)

    @model_validator(mode="after")
    def _references_exist(self) -> Scenario:
        """Every name that one part uses must be defined by another."""
        problems: list[str] = []

        def unique(what: str, names: list) -> set:
            for name in sorted({str(n) for n in names if names.count(n) > 1}):
                problems.append(f"two {what} are called {name!r}")
            return set(names)

        def known(what: str, value, names: set, where: str) -> None:
            if value not in names:
                problems.append(f"{where}: there is no {what} {value!r}")

        zones = unique("zones", [z.name for z in self.zones])
        hosts = unique("hosts", [h.name for h in self.hosts])
        unique("hosts with the address", [h.ip for h in self.hosts if h.ip])
        accounts = unique("accounts", [f"{a.user}@{a.host}" for a in self.accounts]) | {f"root@{h}" for h in hosts}
        services = unique("services", [s.id for s in self.services])
        shares = unique("shares", [s.name for s in self.shares])
        assets = unique("assets", [a.name for a in self.assets])
        cidr = {z.name: z.cidr for z in self.zones}
        for h in self.hosts:
            known("zone", h.zone, zones, f"host {h.name}")
            if h.ip and h.zone in cidr and h.ip not in cidr[h.zone]:
                problems.append(f"host {h.name}: {h.ip} is outside {h.zone} ({cidr[h.zone]})")
        for i, a in enumerate(self.zones):
            problems += [f"zones {a.name} and {b.name} overlap" for b in self.zones[i + 1:] if a.cidr.overlaps(b.cidr)]
        for c in self.connections:
            known("zone", c.source, zones, "connection")
            known("zone", c.target, zones, "connection")
        for a in self.accounts:
            known("host", a.host, hosts, f"account {a.user}")
            if a.share:
                known("share", a.share, shares, f"account {a.user}@{a.host}")
                if a.uid is None:
                    problems.append(f"account {a.user}@{a.host}: a home on a share needs a uid, the same on every host")
        for s in self.services:
            known("host", s.host, hosts, f"service {s.name}")
            known("account", f"{s.user}@{s.host}", accounts, f"service {s.id}")
            for n in s.needs:
                for target in n.any_of:
                    known("service", target, services, f"service {s.id} needs")
        for t in self.trusts:
            for account in [f"{t.user}@{t.host}", *t.targets]:
                known("account", account, accounts, "trust")
        for s in self.shares:
            for h in [s.server, *s.clients]:
                known("host", h, hosts, f"share {s.name}")
        for a in self.assets:
            known("account", f"{a.user}@{a.host}", accounts, f"asset {a.name}")
        for f in self.flows:
            known("asset", f.asset, assets, "flow")
            known("service", f.source, services, "flow")
            known("service", f.target, services, "flow")
        for name in self.goals.reach:
            known("asset", name, assets, "goals.reach")
        for name in self.goals.protect:
            known("host", name, hosts, "goals.protect")
        problems += [f"{name} is marked stated but has no passage; copy the source's words into `passage`, or mark it "
                     "inferred or assumed" for name, x in (self.items() if not problems else [])
                     if x.basis == "stated" and len(plain(x.passage).split()) < 4]
        if problems:
            raise ValueError("; ".join(problems))
        return self
