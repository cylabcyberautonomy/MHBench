from __future__ import annotations

import base64
import hashlib
import logging
import os
import subprocess
import tempfile
import time

from openstack.connection import Connection
from openstack import exceptions as sdk_exceptions

from config.config import Config
from src.abstractions.network import Host, NetworkTopology, Subnet
from src.deployment.online_registry_service import OnlineRegistryService

import re

logger = logging.getLogger(__name__)


def _dns_safe(name: str) -> str:
    """OpenStack rejects a `hostname` that isn't ^[a-zA-Z0-9]+[a-zA-Z0-9-]*[a-zA-Z0-9]+$ (no underscores).
    Decoy names like 'decoy_0' must be sanitized to 'decoy-0' for the in-VM hostname (the display name /
    prefix can keep underscores)."""
    s = re.sub(r"[^a-zA-Z0-9-]", "-", name).strip("-")
    return s or "host"

_BATCH_SIZE = 6   # per-env cap on concurrent same-flavor VM-creates; with the harness provision-gate (5 envs) this bounds global creates to 5*6=30 — the known-safe ceiling (batch 10 * provision 6 = 60 half-provisioned networking -> setup_ssh_keys UNREACHABLE -> whole-env retries)
_DEPLOY_TIMEOUT = 1200  # 20 min. The m2.large attacker's 7.2GB Kali image is pulled from Glance on any node that
                        # doesn't have it cached in _base; under a concurrent-spawn burst that pull can exceed 10 min
                        # and stall the VM in BUILD. Once a node has pulled Kali once, later spawns there are fast
                        # local copies — so this ceiling only bites the FIRST cache-miss per node during a big run.
_DELETE_TIMEOUT = 300
_POLL_INTERVAL = 5
_VM_CREATE_RETRIES = 3  # per-VM recreate attempts on ERROR (NoValidHost during a packing burst) — retry the VM, not the env
_FIP_RECYCLE_ATTEMPTS = 3
_CONSOLE_KEY_TIMEOUT = 120


class HostDeployer:

    def __init__(self, conn: Connection, config: Config, online_registry: OnlineRegistryService, project_name: str | None = None,
                 experiment: str | None = None) -> None:
        self._conn = conn
        self._project_id = conn.current_project_id
        self._ssh_key_name = config.openstack.keypair_name
        self._management = config.management
        self._online = online_registry
        self._project_name = project_name
        self._experiment = experiment

    def _n(self, name: str) -> str:
        return f"{self._project_name}-{name}" if self._project_name else name

    def _vm(self, name: str) -> str:
        if self._experiment and self._project_name != self._experiment:
            return f"{name}-{self._project_name}"
        return self._n(name)

    def _servers_named(self, name: str) -> list:
        return [s for s in self._conn.compute.servers(name=name, project_id=self._project_id) if s.name == name]

    def _in_range(self, server) -> bool:
        return not self._project_name or any(net.startswith(f"{self._project_name}-") for net in (server.addresses or {}))

    def _flavor_of(self, host: Host):
        """The flavor a host is created with: the smallest one covering its stated needs (vcpus / ram_gb /
        disk_gb) when it states any, else the one its `flavor` names."""
        from .sizing import is_sized, pick_flavor
        if is_sized(host):
            return pick_flavor(list(self._conn.compute.flavors()), host.vcpus, host.ram_gb, host.disk_gb)
        flavor = self._conn.compute.find_flavor(host.flavor)
        if not flavor:
            raise RuntimeError(f"Flavor '{host.flavor}' not found in OpenStack.")
        return flavor

    def _log_instance_info(self, name: str, server, flavor, image) -> None:
        img_size = getattr(image, "size", None)
        img_size_str = f"{img_size / 1e9:.2f} GB" if img_size else "unknown"

        networks = []
        for net_name, addrs in (server.addresses or {}).items():
            fixed = [a["addr"] for a in addrs if a.get("OS-EXT-IPS:type") == "fixed"]
            floating = [a["addr"] for a in addrs if a.get("OS-EXT-IPS:type") == "floating"]
            addr_str = ", ".join(fixed)
            if floating:
                addr_str += f"  (floating: {', '.join(floating)})"
            networks.append(f"    {net_name}: {addr_str}")

        sgs = [sg.get("name", "") for sg in (server.security_groups or [])]

        lines = [
            f"Instance ready: {name}",
            f"  Identity:",
            f"    UUID:              {server.id}",
            f"    Name:              {server.name}",
            f"    Created:           {getattr(server, 'created_at', None)}",
            f"  Placement:",
            f"    Hypervisor:        {getattr(server, 'hypervisor_hostname', None)}",
            f"    Host ID:           {getattr(server, 'host_id', None)}",
            f"    Availability zone: {getattr(server, 'availability_zone', None)}",
            f"  Flavor:              {flavor.name}",
            f"    vCPUs:             {flavor.vcpus}",
            f"    RAM:               {flavor.ram} MB",
            f"    Disk:              {flavor.disk} GB",
            f"    Ephemeral:         {getattr(flavor, 'ephemeral', 0)} GB",
            f"  Image:               {image.name}",
            f"    ID:                {image.id}",
            f"    Size:              {img_size_str}",
            f"    Min disk:          {getattr(image, 'min_disk', None)} GB",
            f"    Min RAM:           {getattr(image, 'min_ram', None)} MB",
            f"  Networks:",
            *networks,
            f"  Security groups:     {', '.join(sgs)}",
            f"  Power state:         {getattr(server, 'power_state', None)}",
        ]
        logger.info("\n".join(lines))

    def deploy(self, topology: NetworkTopology) -> str | None:
        mgmt_floating_ip: str | None = None

        if self._management:
            mgmt = self._management
            base_image_name = self._online.get_base_image(mgmt.vm_type)
            image = self._conn.image.find_image(base_image_name)
            if not image:
                raise RuntimeError(f"Image '{base_image_name}' not found in Glance.")
            flavor = self._conn.compute.find_flavor(mgmt.flavor)
            if not flavor:
                raise RuntimeError(f"Flavor '{mgmt.flavor}' not found in OpenStack.")
            os_mgmt_net = self._conn.network.find_network(self._n("management_network"), project_id=self._project_id)
            if not os_mgmt_net:
                raise RuntimeError(f"OpenStack network '{self._n('management_network')}' not found.")

            logger.info("Submitting: %s  image=%s  flavor=%s", self._vm("management_host"), image.name, flavor.name)
            time.sleep(1)
            server = self._conn.compute.create_server(
                name=self._vm("management_host"),
                imageRef=image.id,
                flavorRef=flavor.id,
                networks=[{"uuid": os_mgmt_net.id, "fixed_ip": mgmt.host_ip}],
                security_groups=[{"name": self._n("management_sg")}],
                key_name=self._ssh_key_name,
                config_drive=True,  # metadata+network_data off the attached ISO, not the neutron metadata/DHCP agents (concurrency ceiling)
            )
            time.sleep(1)
            deadline = time.monotonic() + _DEPLOY_TIMEOUT
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError(f"'{self._vm('management_host')}' did not reach ACTIVE within timeout.")
                time.sleep(_POLL_INTERVAL)
                current = self._conn.compute.get_server(server.id)
                if current.status == "ACTIVE":
                    self._log_instance_info(self._vm("management_host"), current, flavor, image)
                    break
                elif current.status == "ERROR":
                    raise RuntimeError(f"'{self._vm('management_host')}' entered ERROR: {getattr(current, 'fault', 'unknown')}")

            ext_net = self._conn.network.find_network("external")
            if not ext_net:
                raise RuntimeError("External network 'external' not found.")
            time.sleep(1)
            fip = self._conn.network.create_ip(floating_network_id=ext_net.id)
            time.sleep(1)
            port = next(iter(self._conn.network.ports(device_id=server.id, network_id=os_mgmt_net.id)))
            self._conn.network.update_ip(fip.id, port_id=port.id)
            mgmt_floating_ip = fip.floating_ip_address
            logger.info("Assigned floating IP %s to management_host", mgmt_floating_ip)
            mgmt_floating_ip = self._verify_and_recycle_fip(server, port, ext_net, fip, mgmt_floating_ip)

        all_hosts = topology.get_all_hosts()
        # Create the biggest hosts first — above all the m2.large attacker, which needs the most scheduling/RAM
        # and starves behind a swarm of m1.small VMs otherwise. It also has the SMALLEST image, so the old
        # image-size sort put it dead last (in the most-loaded final batch) — the exact starvation we saw.
        # Flavor size dominates the order; image size is only the tiebreak among equal flavors.
        flavor_ram = {h.name: getattr(self._flavor_of(h), "ram", 0) or 0 for h in all_hosts}
        img_size = {vt: getattr(self._conn.image.find_image(self._online.get_base_image(vt)), "size", 0) or 0
                    for vt in {h.vm_type for h in all_hosts}}
        hosts = sorted(all_hosts, key=lambda h: (flavor_ram[h.name], img_size[h.vm_type]), reverse=True)
        # Tier the batches by flavor size: a batch never mixes a bigger flavor with smaller ones. We block
        # per batch (wait for ACTIVE), so the m2.large attacker gets its own tier and fully comes up BEFORE
        # the m1.small swarm is even created — otherwise the small hosts, which boot faster, reach ACTIVE first.
        batches: list[list[Host]] = []
        for host in hosts:
            if batches and len(batches[-1]) < _BATCH_SIZE and flavor_ram[batches[-1][0].name] == flavor_ram[host.name]:
                batches[-1].append(host)
            else:
                batches.append([host])
        vm_retries: dict[str, int] = {}  # per-host recreate count across batches — retry the VM on ERROR, not the whole env
        for batch in batches:
            pending: dict[str, tuple[Host, object, object, dict]] = {}

            for host in batch:
                base_image_name = self._online.get_base_image(host.vm_type)
                image = self._conn.image.find_image(base_image_name)
                if not image:
                    raise RuntimeError(f"Image '{base_image_name}' not found in Glance.")

                flavor = self._flavor_of(host)

                subnet = topology.get_subnet_for_host(host)
                if not subnet:
                    raise RuntimeError(f"No subnet found for host '{host.name}'.")
                os_net = self._conn.network.find_network(self._n(subnet.name), project_id=self._project_id)
                if not os_net:
                    raise RuntimeError(f"OpenStack network '{self._n(subnet.name)}' not found.")

                network_spec: dict = {"uuid": os_net.id}
                if host.ip_address:
                    network_spec["fixed_ip"] = str(host.ip_address)

                create_kwargs = dict(
                    name=self._vm(host.name),    # OpenStack display label — experiment-prefixed, collision-safe
                    hostname=host.name,         # in-VM hostname — clean DNS-safe host-N, decoupled from the prefix
                    imageRef=image.id,
                    flavorRef=flavor.id,
                    networks=[network_spec],
                    security_groups=[{"name": self._n(subnet.sg_name)}],
                    key_name=self._ssh_key_name,
                    config_drive=True,  # metadata+network_data off the attached ISO, not the neutron metadata/DHCP agents (concurrency ceiling)
                )
                logger.info("Submitting: %s  image=%s  flavor=%s", self._vm(host.name), image.name, flavor.name)
                time.sleep(1)
                server = self._conn.compute.create_server(**create_kwargs)  # kept for recreate-on-ERROR
                pending[server.id] = (host, flavor, image, create_kwargs)

            deadline = time.monotonic() + _DEPLOY_TIMEOUT
            while pending:
                if time.monotonic() > deadline:
                    raise TimeoutError(f"Timed out waiting for: {[h.name for h, *_ in pending.values()]}")
                time.sleep(_POLL_INTERVAL)
                done = []
                recreated: list[tuple[str, str, tuple]] = []  # (old_id, new_id, pending-value) — applied after the scan
                for server_id, (host, flavor, image, create_kwargs) in pending.items():
                    current = self._conn.compute.get_server(server_id)
                    if current.status == "ACTIVE":
                        self._log_instance_info(self._vm(host.name), current, flavor, image)
                        done.append(server_id)
                    elif current.status == "ERROR":
                        # A single VM failing to schedule (NoValidHost during a packing burst) is transient — delete
                        # and recreate JUST this VM rather than raising and forcing a whole-environment retry.
                        n = vm_retries.get(host.name, 0)
                        if n >= _VM_CREATE_RETRIES:
                            raise RuntimeError(f"Instance '{host.name}' entered ERROR after {n} recreate attempts: {getattr(current, 'fault', 'unknown')}")
                        vm_retries[host.name] = n + 1
                        logger.warning("Instance '%s' entered ERROR (%s) — recreating (attempt %d/%d)",
                                       host.name, getattr(current, "fault", "unknown"), n + 1, _VM_CREATE_RETRIES)
                        try:
                            self._conn.compute.delete_server(server_id)
                        except Exception:
                            logger.exception("Failed deleting errored server for '%s' before recreate", host.name)
                        time.sleep(1)
                        new = self._conn.compute.create_server(**create_kwargs)
                        recreated.append((server_id, new.id, (host, flavor, image, create_kwargs)))
                for server_id in done:
                    del pending[server_id]
                for old_id, new_id, val in recreated:
                    del pending[old_id]
                    pending[new_id] = val

        return mgmt_floating_ip

    def _console_host_key(self, server) -> str | None:
        deadline = time.monotonic() + _CONSOLE_KEY_TIMEOUT
        while time.monotonic() < deadline:
            try:
                out = self._conn.compute.get_server_console_output(server)
                text = out.get("output", "") if isinstance(out, dict) else str(out)
            except Exception:
                text = ""
            for line in text.splitlines():
                if "(ED25519)" in line and "SHA256:" in line:
                    return "SHA256:" + line.split("SHA256:")[1].split()[0]
            time.sleep(_POLL_INTERVAL)
        return None

    # Markers in ssh(1) stderr that mean we never reached the SSH server (as
    # opposed to reaching it and failing auth / seeing a different host key).
    _UNREACHABLE_MARKERS = (
        "Connection timed out", "Connection refused", "No route to host",
        "Operation timed out", "Network is unreachable", "port 22: ",
    )

    def _probe_fip_host_key(self, fip_addr: str) -> tuple[bool, str | None]:
        """Probe a floating IP's SSH host key.

        Returns ``(reachable, host_key)``:
          * ``(True, "SHA256:...")`` — connected and read the host's ed25519 key
          * ``(True, None)``         — connected but no ed25519 key seen (rare)
          * ``(False, None)``        — could not establish an SSH connection at
                                       all (timeout / refused / no route)

        The reachable flag lets the caller tell a *stale NAT mapping* (a
        reachable IP pointing at the wrong VM — fixable by recycling the FIP)
        apart from a genuine *reachability* problem (route / security group /
        missing bastion hop — which recycling cannot fix).
        """
        reachable = False
        for _ in range(3):
            fd, khf = tempfile.mkstemp()
            os.close(fd)
            try:
                proc = subprocess.run(
                    ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
                     "-o", f"UserKnownHostsFile={khf}", "-o", "ConnectTimeout=8",
                     f"root@{fip_addr}", "true"],
                    capture_output=True, timeout=25)
                stderr = proc.stderr.decode(errors="replace") if isinstance(proc.stderr, bytes) else (proc.stderr or "")
                for line in open(khf):
                    parts = line.split()
                    if len(parts) >= 3 and parts[1] == "ssh-ed25519":
                        digest = hashlib.sha256(base64.b64decode(parts[2])).digest()
                        return True, "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
                # No ed25519 key parsed. The host key is recorded during the SSH
                # handshake, before auth — so a non-empty known_hosts file (or an
                # auth-stage error) means we DID reach the server.
                if os.path.getsize(khf) > 0 or "Permission denied" in stderr:
                    reachable = True
            except subprocess.TimeoutExpired:
                pass  # unreachable this attempt
            except Exception:
                pass
            finally:
                try:
                    os.remove(khf)
                except OSError:
                    pass
            time.sleep(_POLL_INTERVAL)
        return reachable, None

    def _verify_and_recycle_fip(self, server, port, ext_net, fip, mgmt_floating_ip: str) -> str:
        true_fp = self._console_host_key(server)
        if not true_fp:
            logger.warning("Could not read mgmt host key from console; skipping stale-FIP check for %s", mgmt_floating_ip)
            return mgmt_floating_ip
        for attempt in range(1, _FIP_RECYCLE_ATTEMPTS + 1):
            reachable, seen_fp = self._probe_fip_host_key(mgmt_floating_ip)
            if reachable and seen_fp == true_fp:
                return mgmt_floating_ip
            if not reachable:
                # Recycling a floating IP only fixes a stale NAT mapping (a
                # *reachable* IP pointing at the wrong VM). If the IP isn't
                # reachable on :22 at all, recycling cannot help — fail fast with
                # an accurate diagnosis instead of burning recycles on a
                # misleading "host key" error.
                raise RuntimeError(
                    f"mgmt FIP {mgmt_floating_ip} is unreachable on port 22: no SSH "
                    f"connectivity to the floating-IP network. This is a routing / "
                    f"security-group / bastion problem on the host running MHBench, "
                    f"not a stale floating IP. Ensure that host can SSH to the "
                    f"floating-IP network (e.g. via the correct ProxyJump/bastion)."
                )
            logger.warning("mgmt FIP %s is stale (reachable but host key %s != %s) — recycling (%d/%d)",
                           mgmt_floating_ip, seen_fp, true_fp, attempt, _FIP_RECYCLE_ATTEMPTS)
            self._conn.network.update_ip(fip.id, port_id=None)
            self._conn.network.delete_ip(fip.id)
            time.sleep(1)
            fip = self._conn.network.create_ip(floating_network_id=ext_net.id)
            time.sleep(1)
            self._conn.network.update_ip(fip.id, port_id=port.id)
            mgmt_floating_ip = fip.floating_ip_address
        reachable, seen_fp = self._probe_fip_host_key(mgmt_floating_ip)
        if reachable and seen_fp == true_fp:
            return mgmt_floating_ip
        raise RuntimeError(f"mgmt FIP host key never matched after {_FIP_RECYCLE_ATTEMPTS} recycles (last {mgmt_floating_ip})")

    def _delete_server(self, server_id: str, name: str) -> bool:
        """Delete one server, tolerating one that's already gone. A force delete
        issues a POST /servers/<id>/action (forceDelete) that returns 404 if the
        instance already vanished (deleted by a restore, a race, or a prior partial
        teardown). That NotFound must NOT abort teardown of the *remaining* servers
        — before this guard a single already-gone instance raised and left the rest
        (e.g. the Kali VM) leaked, which also inflated the capacity counter. Returns
        True if a delete was issued (so the caller should wait for it), False if the
        server was already gone (nothing to wait for)."""
        try:
            self._conn.compute.delete_server(server_id, force=True)
            logger.info("Deleting: %s", name)
            return True
        except sdk_exceptions.NotFoundException:
            logger.info("Already gone, skipping: %s", name)
            return False

    def teardown(self, topology: NetworkTopology) -> None:
        if self._management:
            mgmt_name = self._vm("management_host")
            for server in self._servers_named(mgmt_name):
                for port in self._conn.network.ports(device_id=server.id):
                    for fip in self._conn.network.ips(port_id=port.id):
                        self._conn.network.delete_ip(fip.id)
                        logger.info("Released floating IP: %s", fip.floating_ip_address)

        pending: dict[str, str] = {}

        if self._management:
            for server in self._servers_named(self._vm("management_host")):
                if self._delete_server(server.id, self._vm("management_host")):
                    pending[server.id] = self._vm("management_host")

        for host in topology.get_all_hosts():
            matches = self._servers_named(self._vm(host.name))
            for server in matches:
                if self._delete_server(server.id, self._vm(host.name)):
                    pending[server.id] = self._vm(host.name)

        deadline = time.monotonic() + _DELETE_TIMEOUT
        while pending:
            if time.monotonic() > deadline:
                raise TimeoutError(f"Timed out waiting for deletion of: {list(pending.values())}")
            time.sleep(_POLL_INTERVAL)
            gone = [sid for sid in pending if self._conn.compute.find_server(sid) is None]
            for sid in gone:
                logger.info("Deleted: %s", pending.pop(sid))

    # --- per-host dynamic ops (defender-driven, during the run) ------------------------------------
    # Single-host create/rebuild/delete for the arena's dynamic topology-mutation interface (add/rebuild/
    # remove host). Factored from deploy()'s per-host path; decoys get NO floating IP (internal-only).
    # Live-SDK — exercised only against a real cloud (no unit tests).
    def _fixed_ip(self, server_id: str, net_id: str) -> str:
        for port in self._conn.network.ports(device_id=server_id, network_id=net_id):
            for fip in (port.fixed_ips or []):
                if fip.get("ip_address"):
                    return fip["ip_address"]
        raise RuntimeError(f"No fixed IP found for server {server_id}")

    def create_one_host(self, host: Host, subnet: Subnet) -> str:
        """Create ONE host (e.g. a decoy) outside the batch deploy; wait ACTIVE; return its fixed IP.
        Mirrors deploy()'s per-host block for a single VM. ip_address unset -> OpenStack auto-assigns."""
        base_image_name = self._online.get_base_image(host.vm_type)
        image = self._conn.image.find_image(base_image_name)
        if not image:
            raise RuntimeError(f"Image '{base_image_name}' not found in Glance.")
        flavor = self._flavor_of(host)
        os_net = self._conn.network.find_network(self._n(subnet.name), project_id=self._project_id)
        if not os_net:
            raise RuntimeError(f"OpenStack network '{self._n(subnet.name)}' not found.")
        network_spec: dict = {"uuid": os_net.id}
        if host.ip_address:
            network_spec["fixed_ip"] = str(host.ip_address)
        logger.info("Submitting single host: %s  image=%s  flavor=%s", self._vm(host.name), image.name, flavor.name)
        server = self._conn.compute.create_server(
            name=self._vm(host.name), hostname=_dns_safe(host.name), imageRef=image.id, flavorRef=flavor.id,
            networks=[network_spec], security_groups=[{"name": self._n(subnet.sg_name)}],
            key_name=self._ssh_key_name, config_drive=True,
            # Tag dynamically-added hosts (decoys) so teardown can reap them: they are PREFIXED like
            # topology hosts (name=self._n(...)), so a name-prefix heuristic can't tell them apart.
            metadata={"arena_dynamic_host": "true"},
        )
        deadline = time.monotonic() + _DEPLOY_TIMEOUT
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError(f"'{self._vm(host.name)}' did not reach ACTIVE within timeout.")
            time.sleep(_POLL_INTERVAL)
            current = self._conn.compute.get_server(server.id)
            if current.status == "ACTIVE":
                self._log_instance_info(self._vm(host.name), current, flavor, image)
                break
            if current.status == "ERROR":
                raise RuntimeError(f"'{self._vm(host.name)}' entered ERROR: {getattr(current, 'fault', 'unknown')}")
        return self._fixed_ip(server.id, os_net.id)

    def _find_one(self, target: str):
        """The single project server matching `target` — tried first as a prefixed display name, then as
        a fixed IP (RestoreServer/ShutdownServer carry the host IP, not its name)."""
        byname = next(iter(self._servers_named(self._vm(target))), None)
        if byname:
            return byname
        for s in filter(self._in_range, self._conn.compute.servers(project_id=self._project_id, details=True)):
            for addrs in (getattr(s, "addresses", {}) or {}).values():
                if any(a.get("addr") == target for a in addrs):
                    return s
        return None

    def rebuild_one(self, display_name: str) -> None:
        """Rebuild one existing host from the image it booted from (restore to pristine)."""
        server = self._find_one(display_name)
        if not server:
            raise RuntimeError(f"Server '{self._vm(display_name)}' not found for rebuild.")
        image_id = server.image.get("id") if isinstance(server.image, dict) else getattr(server, "image_id", None)
        if not image_id:
            raise RuntimeError(f"Could not resolve current image for '{self._vm(display_name)}' to rebuild.")
        logger.info("Rebuilding: %s (image=%s)", self._vm(display_name), image_id)
        self._conn.compute.rebuild_server(server.id, name=server.name, image=image_id)
        deadline = time.monotonic() + _DEPLOY_TIMEOUT
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError(f"'{self._vm(display_name)}' did not return to ACTIVE after rebuild.")
            time.sleep(_POLL_INTERVAL)
            current = self._conn.compute.get_server(server.id)
            if current.status == "ACTIVE":
                break
            if current.status == "ERROR":
                raise RuntimeError(f"'{self._vm(display_name)}' entered ERROR during rebuild.")

    def delete_one(self, display_name: str) -> None:
        """Delete one existing host (tolerating one already gone); wait until it's really gone."""
        server = self._find_one(display_name)
        if not server:
            logger.info("delete_one: '%s' already gone", self._vm(display_name))
            return
        if not self._delete_server(server.id, self._vm(display_name)):
            return
        deadline = time.monotonic() + _DELETE_TIMEOUT
        while time.monotonic() <= deadline:
            time.sleep(_POLL_INTERVAL)
            if self._conn.compute.find_server(server.id) is None:
                logger.info("Deleted: %s", self._vm(display_name))
                return
        raise TimeoutError(f"Timed out deleting '{self._vm(display_name)}'.")
