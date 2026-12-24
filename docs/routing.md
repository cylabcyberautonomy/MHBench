# Routed environments

An optional `routing` section describes IPv4 unicast routing through one router per AS. Omitting it retains the provider’s existing networking behavior. BGP environments use the OpenStack backend and require the management host.

## Interfaces and gateways

Keep every host's primary `ip_address` on a control subnet. Declare data NICs in `extra_interfaces`, using existing subnet names and static `ip_address` values. A router's extra interfaces connect its data LANs and peering links. An end host has one data interface and a gateway on that LAN.

Data subnets have no primary hosts and explicitly set `external: false` and `internet_egress: false`. Use distinct, non-overlapping control and data subnets. The routers and hosts retain their primary control identities for management and Arena access.

## Routing fields

| Field | Meaning |
| --- | --- |
| `routers` | Nonempty list of `host`, `asn`, `router_id`, and optional `advertised_prefixes`. The host names an existing VM with an image derived from `frr_router`. Initial advertisements are its connected data LAN prefixes. |
| `peerings` | Each entry names a `subnet` and exactly two `endpoints`. Each endpoint names a `router` host and explicit `import_policy` and `export_policy`. The data link contains only those router interfaces. |
| `policies` | Named ordered prefix-filter rules with an explicit `default_action: "deny"`. Policies contain no router CLI commands. |
| `host_gateways` | Entries with `host`, `subnet`, and `gateway`, identifying an end host's data interface and the router interface used as its default gateway. |
| `control_routes` | Optional additional IPv4 destination prefixes for control services outside the known control networks. They cannot include a default route or overlap any data subnet. |

Each prefix rule has `prefix`, `action` (`permit` or `deny`), optional `min_prefix_length`/`max_prefix_length`, and optional `local_preference` on a permitted import. Without length bounds, a rule matches the exact prefix. With only a maximum length, a rule includes the base prefix and its subprefixes through that length. A minimum without a maximum extends through /32.

This example permits a /23 and its /24 subprefixes at import preference 200.

```json
{
  "name": "customer_in",
  "rules": [{
    "prefix": "198.19.0.0/23",
    "action": "permit",
    "max_prefix_length": 24,
    "local_preference": 200
  }],
  "default_action": "deny"
}
```

Permit rules are confined to declared data LAN prefixes. Peering networks, control networks, and default routes are excluded. Only import policies can set local preference. The topology author specifies peering relationships and prefix ownership through these policies.

Routing policies govern route exchange. For routed environments, `subnet_connections` controls which subnets can initiate connections. Each entry permits traffic from `from_subnet` to `to_subnet` and allows the reverse direction by default. Set `bidirectional` to `false` for one-way initiation. Use `protocol` and `ports` to limit traffic to a protocol and specific destination ports. Replies are stateful.

End hosts use their AS router as their sole default gateway. Control routes preserve management access through the control network. Routed environments require a static set of hosts.

## Deployment

Build and upload `frr_router` through the [normal image workflow](../README.md#compile-images) before deploying a routed environment. The profile contains FRR, and the environment supplies its configuration. Set `openstack.external_network` to the site's external network name. The default is `external`.

Provisioning creates separate Neutron networks for the data LANs and peering links, with no DHCP, Neutron gateway, router attachment, or floating IP. Configuration reads each port's MAC and the actual control gateway, applies persistent MAC-matched Netplan settings, enables Linux forwarding on routers, and starts FRR. It then waits for declared BGP sessions and initial origin routes. Use the existing `deploy` command, or `provision` followed by `configure`, including the management IP.

Control services also require permission under the control subnet’s connectivity policy. Routers retain a control default route and reject forwarding to or from their control interface.

Router data ports have port security disabled to carry transit packets with other hosts' source addresses. Control ports and end-host data ports retain security groups and port security. Data LAN groups enforce explicit application connections without management or role-based exceptions. Router guest rules restrict SSH and BGP access on data interfaces.
