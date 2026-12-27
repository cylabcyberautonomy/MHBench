# Where the review page gets its information

Nothing on the page is drawn or written by hand. It is computed from the files that MHBench deploys, so the same files
always give the same page.

```
scenarios/x.yaml ──────────┐
playbook_contents.yaml ────┼─> src/scenario/analyze.py ──> viewer.html ──> x.html
image registries ──────────┤
access_rules.py (firewall) ┘
```

| File | What it does |
|---|---|
| `scenarios/*.yaml` | Describes an environment. `src/scenario/model.py` defines every field |
| `src/scenario/compile.py` | Turns the description into the topology that gets deployed |
| `src/registry/playbook_contents.yaml` | Says which products, versions, settings and weaknesses each playbook installs |
| `src/scenario/inventory.py` | Follows each machine's image and playbooks to list what it runs |
| `src/deployment/access_rules.py` | The firewall rules, the same ones that both clouds create |
| `src/scenario/analyze.py` | Computes the nine views and the checks |
| `src/scenario/viewer.html` | Draws them |

## What each view reads

| View | Parts of the scenario | Also uses |
|---|---|---|
| Network reachability | `zones`, `hosts`, `connections`, `services` | Firewall rules |
| Routing | `zones` (with `site`), `connections`, `events` with `moves_to` | Firewall rules |
| Identity and authority | `accounts`, `trusts`, `shares`, `domains`, `domain_accounts`, `certificates`, `controls` | |
| Attack | Everything above, `assets`, `goals`, `protections` that block, `events` with `writable_by` | Firewall rules, weaknesses in images |
| Functional dependencies | `services` and their `needs` | Firewall rules |
| Assets and information | `assets`, `flows`, `trusts` | Attack graph |
| Telemetry and protection | `hosts` (with `sensors`), `protections` | Attack graph |
| Systems inventory | `hosts`, `accounts`, `trusts`, `shares`, `assets`, `domains`, `certificates`, `controls`, `protections` | Images and playbooks, firewall rules, attack graph |
| Behaviour over time | `events` | Images and playbooks, for what runs from the start |

Older topologies in `environments/` have no scenario. Their views are read back from the topology, so they have no roles,
business services, protections or events.

## The systems inventory

Every machine answers the same questions, in five areas: exposure, access, privileges, information and protection. The
questions are in `QUESTIONS` in `src/scenario/inventory.py`. An answer that no file gives reads "not known", never "no".

An answer that is a weakness is also in the table of weaknesses, which says what it allows and whether the attacker can
use it: on every route to every goal, on a short route, in some other way, or not at all.

## How a part is written

```yaml
protections:
  - name: Web application firewall
    hosts: [web01]
    mode: monitor                 # block, monitor or off
    covers: [Exploit service]     # the attack steps that it stops or notices
    basis: stated                 # stated, inferred or assumed
    passage: "they configured the WAF to be only in monitoring mode"    # checked against the report, word for word
    play: ""                      # the playbook that installs it. Empty: shown as "not built yet", and nothing deploys
```

- `mode: block` removes the covered steps on those hosts from the attack graph. `monitor` only lists the protection as
  a reporter in the telemetry view.
- An event has a time, `at` (minutes from the start of the attack), or a cause, `trigger`.
- Parts that are not built yet are shown as such, but they do not open or block a route in the attack graph.
- Machines and nodes that play the same part are drawn as one box, which opens.

## Limits

- The views show what the files say. Nothing is measured on a running network.
- `covers` is what the author says a protection does. The code does not test the product.
- `playbook_contents.yaml` is written by hand. A playbook that is not listed fails a check, but the code cannot tell
  whether its entry is right.
- No Windows image exists yet, so the Windows parts can be described and drawn but not deployed.
