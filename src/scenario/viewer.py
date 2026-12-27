"""One self-contained HTML page to review environments. It loads nothing from the network."""
from __future__ import annotations

import json
from pathlib import Path


def render(environments: list[dict]) -> str:
    # "</" would end the script element early.
    data = json.dumps(environments, separators=(",", ":")).replace("</", "<\\/")
    return (Path(__file__).parent / "viewer.html").read_text().replace("/*ENVIRONMENTS*/[]", data)
