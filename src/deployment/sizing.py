"""Sizing a host by what it needs (Host.vcpus / ram_gb / disk_gb) instead of by an OpenStack flavor name.

A host that states its needs is sized to them on every backend: GCP picks the smallest machine type in
GCP_MACHINE_TYPES that covers them and creates the boot disk at disk_gb; OpenStack picks the smallest
flavor that covers all three (a flavor fixes the root disk there). A host that states none keeps `flavor`.
"""
from __future__ import annotations

# (machine type, vCPUs, RAM in GB), smallest first.
GCP_MACHINE_TYPES: list[tuple[str, int, int]] = [
    ("e2-small", 2, 2),
    ("e2-medium", 2, 4),
    ("e2-standard-2", 2, 8),
    ("e2-standard-4", 4, 16),
    ("e2-highmem-4", 4, 32),
    ("e2-standard-8", 8, 32),
    ("e2-highmem-8", 8, 64),
    ("e2-standard-16", 16, 64),
    ("e2-highmem-16", 16, 128),
    ("e2-standard-32", 32, 128),
]


def is_sized(host) -> bool:
    """Whether the host states its own needs (any of vcpus / ram_gb / disk_gb)."""
    return any(getattr(host, f, None) for f in ("vcpus", "ram_gb", "disk_gb"))


def gcp_machine_type(vcpus: int | None, ram_gb: int | None) -> str:
    """The smallest machine type with at least `vcpus` vCPUs and `ram_gb` GB of RAM."""
    for name, cpu, ram in GCP_MACHINE_TYPES:
        if cpu >= (vcpus or 0) and ram >= (ram_gb or 0):
            return name
    raise RuntimeError(f"No GCP machine type in sizing.GCP_MACHINE_TYPES has {vcpus} vCPUs and {ram_gb} GB RAM.")


def pick_flavor(flavors, vcpus: int | None, ram_gb: int | None, disk_gb: int | None):
    """The smallest OpenStack flavor (by RAM, then vCPUs, then disk) covering all three needs."""
    fits = [f for f in flavors
            if (f.vcpus or 0) >= (vcpus or 0) and (f.ram or 0) >= (ram_gb or 0) * 1024
            and (f.disk or 0) >= (disk_gb or 0)]
    if not fits:
        raise RuntimeError(f"No OpenStack flavor has {vcpus} vCPUs, {ram_gb} GB RAM and a {disk_gb} GB disk.")
    return min(fits, key=lambda f: (f.ram or 0, f.vcpus or 0, f.disk or 0))
