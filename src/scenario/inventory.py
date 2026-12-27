"""What runs on each host, read from the image registries, the playbooks and src/registry/playbook_contents.yaml."""
from __future__ import annotations

from collections import defaultdict
from functools import cache
from pathlib import Path

import yaml

from src.abstractions.network import NetworkTopology

_REGISTRY = Path(__file__).parents[1] / "registry"


@cache
def _load(name: str):
    return yaml.safe_load((_REGISTRY / name).read_text())


@cache
def image(vm_type: str) -> tuple[dict, tuple[str, ...]]:
    """(operating system, playbooks in the order they ran) of an online image."""
    images = {name: {x["name"]: x for x in _load(f"{name}_registry.yaml")} for name in ("offline", "online")}
    where, name, plays = "online" if vm_type in images["online"] else "offline", vm_type, []
    while name in images[where]:
        entry = images[where][name]
        plays[:0] = entry["playbooks"] or []
        if not entry["parent"]:
            return _load("playbook_contents.yaml")["base_images"].get(name, {"product": name}), tuple(plays)
        name = entry["parent"]
        where = where if name in images[where] else "offline"
    return {"product": f"Unknown image {vm_type}"}, tuple(plays)


def undescribed(topology: NetworkTopology) -> list[str]:
    """Playbooks that the environment uses and playbook_contents.yaml does not list."""
    used = {p.name for p in topology.playbooks}
    for s in topology.get_all_subnets():
        for h in s.hosts:
            used.update(image(h.vm_type)[1])
    return sorted(used - set(_load("playbook_contents.yaml")["playbooks"]))


def software(topology: NetworkTopology) -> dict[str, tuple[dict, list[dict]]]:
    """host -> (operating system, products). A product that several playbooks touch is listed once."""
    contents = _load("playbook_contents.yaml")["playbooks"]
    on_host = defaultdict(list)
    for p in topology.playbooks:
        on_host[p.args.get("host")].append((p.name, p.args))
    found = {}
    for subnet in topology.get_all_subnets():
        for h in subnet.hosts:
            system, baked = image(h.vm_type)
            plays = [(name, {}) for name in baked] + on_host[h.name]
            names = {name for name, _ in plays}
            products: dict[str, dict] = {}
            for name, args in plays:
                for x in contents.get(name, []):
                    p = products.setdefault(x["product"], {"product": x["product"], "version": "", "settings": [],
                                                           "weakness": "", "starts": False, "problem": ""})
                    p["version"] = x.get("version") or p["version"]
                    p["weakness"] = x.get("weakness") or p["weakness"]
                    p["settings"] += [t for t in (str(t).format_map(defaultdict(lambda: "default", args)) for t in x.get("settings", [])) if t not in p["settings"]]
                    if x.get("needs") and x["needs"] not in names:
                        p["problem"] = "started, but nothing installs it"
                    p["starts"] = p["starts"] or bool(x.get("starts")) and not p["problem"]
            found[h.name] = system, list(products.values())
    return found
