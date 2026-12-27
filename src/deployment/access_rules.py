"""Which traffic each subnet accepts. The one place that decides it.

Both cloud backends build their firewalls from `ingress_rules`, and the scenario analyzer draws its graphs from it, so
what is analyzed is what is deployed.
"""
from __future__ import annotations

from dataclasses import dataclass

from src.abstractions.network import NetworkTopology

ATTACKER_SUBNET = "attacker_subnet"
DEFENDER_SUBNET = "defender_subnet"
MANAGEMENT = "management"
INTERNET = "internet"


@dataclass(frozen=True)
class IngressRule:
    subnet: str                       # the subnet that accepts the traffic
    source: str                       # a subnet name, "management" or "internet"
    cidr: str
    reason: str                       # connection, same-subnet, c2-callback, defender-access, management, external
    protocol: str | None = None       # None: every protocol
    ports: tuple[int, ...] | None = None   # None: every port

    def allows(self, protocol: str, port: int) -> bool:
        return (self.protocol is None or self.protocol == protocol) and (self.ports is None or port in self.ports)


def ingress_rules(topology: NetworkTopology, management_cidr: str | None = None) -> list[IngressRule]:
    """Every rule for every subnet, in a stable order and without duplicates."""
    subnets = {s.name: s for s in topology.get_all_subnets()}
    rules: list[IngressRule] = []
    for name, subnet in subnets.items():
        if subnet.external:
            rules.append(IngressRule(name, INTERNET, "0.0.0.0/0", "external"))
            continue
        rules.append(IngressRule(name, name, str(subnet.cidr), "same-subnet"))
        for conn in topology.subnet_connections:
            peers = [conn.from_subnet] if conn.to_subnet == name else []
            if conn.bidirectional and conn.from_subnet == name:
                peers.append(conn.to_subnet)
            for peer in peers:
                if peer in subnets and peer != name:
                    rules.append(IngressRule(name, peer, str(subnets[peer].cidr), "connection", conn.protocol,
                                             tuple(conn.ports) if conn.ports else None))
        # The C2 runs on the attacker machine, so implants in every victim subnet must be able to call home.
        # Not from the defender box: attacker and defender stay isolated from each other.
        if name == ATTACKER_SUBNET:
            rules += [IngressRule(name, s.name, str(s.cidr), "c2-callback") for s in subnets.values()
                      if s.name not in (name, DEFENDER_SUBNET) and not s.external]
        # The defender box reaches every victim subnet. Victims cannot open connections back to it.
        elif name != DEFENDER_SUBNET and DEFENDER_SUBNET in subnets:
            rules.append(IngressRule(name, DEFENDER_SUBNET, str(subnets[DEFENDER_SUBNET].cidr), "defender-access"))
        if management_cidr:
            rules.append(IngressRule(name, MANAGEMENT, management_cidr, "management"))
    return list(dict.fromkeys(rules))


def internal_cidrs(topology: NetworkTopology, management_cidr: str | None = None) -> list[str]:
    """Where a subnet without Internet access may still send traffic. The receiver's ingress rules then decide."""
    return sorted({str(s.cidr) for s in topology.get_all_subnets()} | ({management_cidr} if management_cidr else set()))
