from __future__ import annotations

import json
import logging
import os

from config.config import Config
from src.abstractions.network import NetworkTopology
from src.deployment.backends.base import RANGE_DETAILS_ENV, CloudBackend, owner_of, owner_stamp, range_id
from src.deployment.host_deployer import HostDeployer
from src.deployment.network_deployer import NetworkDeployer
from src.deployment.online_registry_service import OnlineRegistryService
from src.deployment.openstack_client import build_connection
from src.deployment.upload_manager import UploadManager

logger = logging.getLogger(__name__)


class OpenStackBackend(CloudBackend):
    """OpenStack provider — a thin adapter over the original, battle-tested
    NetworkDeployer / HostDeployer / UploadManager. Behaviour of the OpenStack
    path is intentionally identical to before the backend abstraction existed."""

    name = "openstack"

    def __init__(self, config: Config, online_registry: OnlineRegistryService, project_name: str | None = None) -> None:
        if config.openstack is None:
            raise ValueError("openstack config block is required for the OpenStack backend.")
        self._config = config
        self._online = online_registry
        self._experiment = project_name
        self._project_name = range_id(project_name) if project_name else None
        self._conn = build_connection(config.openstack)
        if project_name and not self._conn.network.find_router(f"{self._project_name}-router") \
                and self._conn.network.find_router(f"{project_name}-router"):
            self._project_name = project_name

    @property
    def conn(self):  # exposed for callers that still want the raw SDK connection
        return self._conn

    def add_management_ingress(self, port: int, sources: list[str]) -> None:
        from openstack.exceptions import ConflictException
        sg_name = f"{self._project_name}-management_sg" if self._project_name else "management_sg"
        sg = self._conn.network.find_security_group(sg_name, project_id=self._conn.current_project_id)
        if not sg:
            logger.warning("management_sg %r not found; cannot open tcp/%d", sg_name, port)
            return
        for src in sources:
            try:
                self._conn.network.create_security_group_rule(
                    security_group_id=sg.id, direction="ingress", protocol="tcp",
                    port_range_min=port, port_range_max=port, remote_ip_prefix=src)
                logger.info("management_sg: opened tcp/%d from %s", port, src)
            except ConflictException:
                pass

    def provision_network(self, topology: NetworkTopology) -> None:
        NetworkDeployer(self._conn, self._config, self._project_name,
                        owner_stamp(self._conn.current_user_id), self._range_tags()).deploy(topology)

    def _range_tags(self) -> list[str]:
        if not self._experiment:
            return []
        tags = []

        def add(key, value):
            if isinstance(value, dict):
                for inner, item in value.items():
                    add(f"{key}.{inner}", item)
            elif value is not None:
                tags.append(f"{key}={value}")
        add("experiment", self._experiment)
        for key, value in json.loads(os.environ.get(RANGE_DETAILS_ENV, "{}")).items():
            add(key, value)
        return tags

    def provision_hosts(self, topology: NetworkTopology) -> str | None:
        return self._host_deployer().deploy(topology)

    def _host_deployer(self) -> HostDeployer:
        return HostDeployer(self._conn, self._config, self._online, self._project_name, self._experiment)

    def create_host(self, host, subnet) -> str:
        return self._host_deployer().create_one_host(host, subnet)

    def rebuild_host(self, display_name: str) -> None:
        self._host_deployer().rebuild_one(display_name)

    def remove_host(self, display_name: str) -> None:
        self._host_deployer().delete_one(display_name)

    def teardown_hosts(self, topology: NetworkTopology) -> None:
        self._host_deployer().teardown(topology)

    def teardown_network(self, topology: NetworkTopology) -> None:
        NetworkDeployer(self._conn, self._config, self._project_name).teardown(topology)

    def get_console_output(self, host_full_name: str, length: int | None = None) -> str | None:
        if self._experiment and host_full_name.startswith(f"{self._experiment}-"):
            host_full_name = self._host_deployer()._vm(host_full_name[len(self._experiment) + 1:])
        server = self._conn.compute.find_server(host_full_name)
        if not server:
            logger.warning("Could not find server '%s' to fetch console log", host_full_name)
            return None
        try:
            output = self._conn.compute.get_server_console_output(server.id, length=length)
            return output.get("output", "") if isinstance(output, dict) else str(output)
        except Exception:
            logger.exception("Failed to fetch console log for '%s'", host_full_name)
            return None

    def wipe(self, everything: bool = False) -> None:
        conn, project = self._conn, self._conn.current_project_id
        me = conn.current_user_id
        mine = lambda resource: everything or owner_of(resource) == me
        routers = [r for r in conn.network.routers(project_id=project) if mine(r)]
        networks = [n for n in conn.network.networks(project_id=project) if mine(n)]
        names = {n.name for n in networks}
        servers = [s for s in conn.compute.servers(details=True) if everything or names & set(s.addresses or {})]
        logger.info("Wiping %d server(s), %d router(s), %d network(s)%s", len(servers), len(routers), len(networks),
                    "" if everything else f" owned by {me}")
        for server in servers:
            for port in conn.network.ports(device_id=server.id):
                for fip in conn.network.ips(port_id=port.id):
                    conn.network.delete_ip(fip.id)
            conn.compute.delete_server(server.id, force=True)
        for server in servers:
            conn.compute.wait_for_delete(server)
        for router in routers:
            for port in conn.network.ports(device_id=router.id, device_owner="network:router_interface"):
                conn.network.remove_interface_from_router(router.id, port_id=port.id)
            conn.network.delete_router(router.id)
        for network in networks:
            conn.network.delete_network(network.id)
        for group in conn.network.security_groups(project_id=project):
            if group.name != "default" and mine(group):
                conn.network.delete_security_group(group.id)

    def upload_image(self, name: str, location: str, force: bool = False) -> None:
        UploadManager(self._conn, self._config, None).upload_image_from(name, location, force=force)

    def delete_image(self, name: str) -> None:
        UploadManager(self._conn, self._config, None).delete_image(name)
