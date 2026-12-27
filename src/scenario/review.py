"""The review page of an environment. The same file always gives the same page, byte for byte."""
from __future__ import annotations

from pathlib import Path

import yaml

from src.abstractions.network import NetworkTopology
from src.scenario.analyze import analyze
from src.scenario.compile import read_topology, to_topology
from src.scenario.model import Scenario
from src.scenario.viewer import render

_REGISTRY = Path(__file__).parents[1] / "registry"


def _registry(name: str):
    return yaml.safe_load((_REGISTRY / f"{name}_registry.yaml").read_text())


def review(path: Path, management_cidr: str = "10.0.1.0/24", text: str | None = None) -> tuple[dict, NetworkTopology]:
    """(analysis, topology) of a scenario (.yaml) or a topology (.json). `text` is the content of a topology file that
    is not written yet."""
    if path.suffix == ".json":
        topology = NetworkTopology.model_validate_json(path.read_text() if text is None else text)
        scenario, differences = read_topology(topology)
        group = f"MHBench {path.resolve().parent.name}" if topology.scenario is None else "Scenarios"
    else:
        scenario, differences, group = Scenario.load(path), [], "Scenarios"
        topology = to_topology(scenario)
    result = analyze(scenario, topology, management_cidr, {x["name"] for x in _registry("online") + _registry("offline")},
                     set(_registry("playbook")), differences)
    return {**result, "name": path.stem if topology.scenario is None else scenario.name, "group": group}, topology


def page_for(path: Path) -> Path:
    return path.with_suffix(".html")


def page_html(result: dict) -> str:
    """The page of one environment. The group names the file's folder and only matters on a page with several, so it is
    left out: a copy of the file in another folder gives the same page."""
    return render([{**result, "group": ""}])


def refuse_failed(result: dict, topology: NetworkTopology) -> None:
    """Stop a scenario that breaks a rule. Topologies written by hand have no scenario to hold them to."""
    failed = [f"{c['name']}: {c['text']}" for c in result["checks"] if c["status"] == "fail"]
    if topology.scenario is not None and failed:
        raise ValueError("this environment breaks the rules in scenarios/RULES.md. " + "; ".join(failed))


def write_environment(path: Path, text: str) -> Path:
    """Write a topology file and its review page, and return where the page is. Code that creates environments must use
    this. A topology that breaks a rule or cannot be shown is not written."""
    result, topology = review(path, text=text)
    refuse_failed(result, topology)
    html = page_html(result)
    path.parent.mkdir(parents=True, exist_ok=True)
    page_for(path).write_text(html)
    path.write_text(text)
    return page_for(path)


def write_page(path: Path, management_cidr: str = "10.0.1.0/24") -> Path:
    """Write the page next to the environment's file and return where it is. ValueError if it must not be deployed."""
    result, topology = review(path, management_cidr)
    page = page_for(path)
    page.write_text(page_html(result))
    refuse_failed(result, topology)
    return page
