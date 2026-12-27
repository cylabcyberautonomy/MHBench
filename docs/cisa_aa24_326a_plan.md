# Plan: the CISA AA24-326A environment without simplifications

Status on 2026-12-26: planned, not started. The environment cannot be deployed until everything here is built.

- Scenario: [scenarios/cisa_aa24_326a.yaml](../scenarios/cisa_aa24_326a.yaml)
- Rules: [scenarios/RULES.md](../scenarios/RULES.md)
- What each sentence of the report needs: [scenarios/coverage/cisa_aa24_326a.yaml](../scenarios/coverage/cisa_aa24_326a.yaml)
- Report: <https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-326a>

## Where we are

The report has 795 sentences, and 167 of them describe the network. The environment has 12 of those in full and 15 in
part. The rest come down to 27 gaps. Each gap has a key, such as `tower`, which this plan uses.

What exists: the scenario format, the nine review views, the checks, firewall rules for both clouds, and playbooks for
accounts, a file share and a web proxy. **None of it has run on a cloud yet**: the new images are not built and the new
playbooks have only passed a syntax check.

## Decisions needed first

| # | Question | Why it matters | Recommendation |
|---|---|---|---|
| 1 | Which cloud, and how large may one environment be? | See [Size](#size). About 280 machines at once. | Decide after phase 1, with a measured cost |
| 2 | What number is "hundreds" of servers and users? | The report gives no figure. | 200 of each, marked `assumed` |
| 3 | Can we get Windows Server, Windows 10 or 11, SQL Server and SCCM, with licences that allow this use? | Phases 4 to 6 depend on it. We have to supply Windows Server 2012 R2 ourselves: it left support in October 2023. | Ask the university about its Microsoft agreement now, since this may take longest |
| 4 | Can we get Ansible Tower 3.8 and a Red Hat subscription? | The report names Ansible Tower. Tower 3.8 needs a subscription, and its support ended in September 2023. AWX, the open source version, is a different product, so it would break the rule. | Ask Red Hat about academic access |
| 5 | Which endpoint protection products? | The report has two on workstations, and does not name any. They need licences, and vendors may restrict testing. | Two products that allow research use |
| 6 | How do we treat what cannot be real in a virtual network? | See below. | See below |

### Things that need a ruling under "no simplifications"

These cannot be fully real in a virtual network, so the rule needs an answer for each:

- **Microsoft 365** (`email`). It is Microsoft's own service. Either we use a real test tenant, which puts part of the
  environment outside the range, or this stays a gap. A local copy would be a stand-in.
- **People** (`users`, and the user activity in `workstations`, `hmi` and `email`). **Tabled on 2026-12-26.** No
  decision has been made on simulated users, so these gaps stay open. What they would have to do is written down in
  [Simulated users](#simulated-users-tabled).
- **OT devices** (`ot_devices`). Either physical controllers connected to the range, or vendor software that runs the
  real controller program. The report never says what the devices are.
- **Three months of history** (`monitoring`). The defenders compared activity with past behaviour. Either the
  environment runs for some time before each experiment, or generated history is allowed.

## Choices the report leaves to us

The report names Ansible Tower, SCCM, Windows Server 2012 R2 and Microsoft 365. Those must be exactly that. It does not
name the products below, so any real one that fits the description is allowed. Each is marked `assumed`.

| Part | What the report requires of it |
|---|---|
| Web product | Outdated, known XML External Entity flaw with public exploit code, an endpoint that should not be public, runs on Linux |
| Web application firewall | Set to monitor only |
| Linux distribution | Red Hat family. `ifup-post` and `nfsnobody` point to version 7 or older, so CentOS 7 or RHEL 7 |
| Web proxy | Open to internal hosts, carries HTTPS, limits large uploads. Squid fits |
| Six business systems | Root access over SSH from the Ansible Tower server, one in each of six address ranges |
| OT database | Runs on or behind a Windows Server 2012 R2 host, feeds dashboards |
| Operator interface | "System Status and Alarm Monitoring", served over HTTP with a login |

## Phases

A phase is finished when its "Done when" is true **on a running network**, and its keys are removed from `gaps`.

### Phase 1: prove what we have, and close the extra openings

Build the existing images, deploy a small scenario, and compare the graphs with the running network.

- Add `mhbench scenario verify`: from each host, try every connection, share, key and login that the graphs show, and
  the ones that they show as blocked. Every later phase uses it.
- Record deploy time and cost per machine, for decision 1.
- Close the openings that MHBench adds itself. See [Extra openings](#extra-openings-to-close).
- **Done when** `verify` finds no difference between the graphs and the network, no connection works that the scenario
  does not describe or the list of exceptions does not name, and teardown leaves nothing behind.
- Closes no gaps. Needs: a cloud account, and changes in Arena for the attackers.

### Extra openings to close

MHBench opens connections that no scenario asks for. Some contradict the report, so under "no simplifications" they have
to go. Only what the scenario describes may be open, plus a short list of exceptions that an experiment cannot do without.

| Opening today | Why it is wrong | Change |
|---|---|---|
| Every zone, also operational technology, may open any connection to the attacker (`c2-callback`) | The report says that most Linux systems could not reach the Internet directly, and that the red team had to go through an internal proxy. The attacker's zone stands in for the Internet | Remove it. A zone reaches the attacker only if it has `internet_egress`, and otherwise only through the web proxy |
| Hosts in one zone may use every port of each other (`same-subnet`) | Nobody stated or assumed this, so the page cannot show evidence for it | Add a field to each zone: open, closed, or a list of ports, with `basis` and `passage` like any other part. No silent default |
| The management host may use every port of every host (`management`) | More than setup needs | Allow SSH only. For Windows, allow the port that Ansible uses |
| The defender's machine may use every port of every host except the attacker's (`defender-access`) | More than most defenders need. It exists only in experiments with a defender | Allow SSH, and further ports only when the defender asks for them |
| On Google Cloud, the management host accepts every connection from the whole Internet and from the attacker | OpenStack allows SSH from anywhere and telemetry from the victims only. An attacker could send false telemetry to the relay. The routing view says "SSH only", which is not true there | Use the OpenStack rules on both clouds, and add the management host to `ingress_rules` so that the page shows it |

**Exceptions that remain.** SSH from the management host, telemetry from the victims to the relay (port 9200), and the
defender's access. They belong to the experiment and not to the organization. The page must show them separately, and the
attacker must not be able to use them.

How to do it:

1. Change `ingress_rules` in `src/deployment/access_rules.py`. Both clouds and the graphs use it, so they change together.
   The management host's own rules are in the two backends and have to move there first.
2. Limit outbound traffic in the same way. A zone may now send to every address inside the range, and only the receiving
   firewall stops it.
3. Make it a rule in code: a check fails if any opening is neither described in the scenario nor on the list of
   exceptions. Add the rule to `scenarios/RULES.md`.
4. Change Arena's attackers **before** removing the callbacks. Their implants connect straight to the attacker's machine,
   so without support for the web proxy those experiments stop working. This is a change in the Arena repository.
5. Leave the older topologies in `environments/` as they are (decided on 2026-12-26), because closing them would change
   results that people may already compare with. The stricter rules apply only to topologies compiled from a scenario, so
   `ingress_rules` has to tell the two apart. The management host on Google Cloud is fixed for all of them: that opening
   is a difference between the clouds, not part of any topology.

**Done when** no route in the network view exists without a described connection or a named exception, `verify` confirms
it on both clouds, and an implant on an internal server reaches the attacker through the proxy but not directly.

### Phase 2: Linux servers and users

Closes `red_hat`, `homes`, `secrets`, `sudo_wildcard`, `scripts`, `legacy`, `servers`.

- Red Hat family images. The image builder and all current playbooks assume Ubuntu (`apt-get`, SSH configuration paths).
- Groups in the scenario format ("200 servers like this"), so that a scenario stays readable. The compiler expands
  them the same way every time.
- Hundreds of users with home folders on the share, mounted at login. Exactly 61 SSH private keys without passwords,
  certificates, command histories and cleartext password files. All are generated at deployment, so that no secret is
  in the repository.
- The sudo rule with wildcard paths, existing cron, boot and `ifup-post` scripts, and legacy hosts without endpoint protection.
- **Done when** the web account becomes root only through the wildcard rule, root there reads every home folder, 61 keys
  are found, and two of the accounts have root on all the servers.
- Needs: phase 1, decisions 1 and 2.

### Phase 3: Linux systems

Closes `web_product`, `waf`, `tower`, `business`, `proxy_limit`.

- The web product with its flaw, and the earlier tester's web shell already in place. It replaces Apache Struts.
- The firewall in front of it, in monitoring mode, with its log reaching the defenders.
- Ansible Tower with inventories, stored credentials and scheduled jobs that the business systems rely on.
- Six real business applications in six address ranges.
- **Done when** the way in works both through the flaw and through the web shell, the firewall logs it without blocking,
  the root key on the Tower server opens all six systems, a 1 GB upload is blocked and 100 MB uploads pass, and stopping
  Tower affects the services that the functional graph says it does.
- Needs: phase 2, decision 4.

### Phase 4: Windows support in MHBench

Closes no gaps. Today MHBench can only build and configure Linux.

| Part | What has to change |
|---|---|
| Image builder | It adds SSH keys to a Linux disk and logs in as root. Windows needs an unattended installation, drivers for both clouds, and Sysprep so that each copy gets its own identity |
| Ansible connection | Every host is reached as `root` over SSH in Python. Windows needs its own user, connection type and shell |
| Ansible version | Version 2.17 is installed. Support for Windows Server 2012 R2 ended in 2.16, so those hosts need an older version alongside. Check the same for Red Hat 7, because of its old Python |
| Scoped keys | Issued with Linux shell commands. Arena's separate attacker and defender access must hold on Windows too |
| Telemetry | SysFlow, Falco and auditd are for Linux. Windows needs event logs and Sysmon sent to the same relay |
| Host names and DNS | A domain needs its own DNS, and one subnet must have no reverse names |
| Views | The review page can already show domains, certificates, delegation, management systems, protections and events ([how](review_views.md)). Once Windows images exist, list what they contain in `playbook_contents.yaml` |

- **Done when** a scenario with one Windows Server and one workstation deploys on the chosen cloud, passes `verify`,
  sends telemetry and is torn down cleanly.
- Needs: phase 1, decision 3. Can run at the same time as phases 2 and 3.

### Phase 5: the Windows domain

Closes `domain`, `domain_accounts`, `delegation`, `domain_tasks`.

- Domain controllers, a forest with trusts, and a certificate authority that accepts certificate logon. LDAPS, SMB and
  Kerberos are open from the Linux servers.
- 115 service accounts with strong passwords, separate administrator accounts, passwords in some account descriptions,
  lockout that reopens within minutes, and a policy that removes new local administrators.
- Exactly 42 hosts with unconstrained delegation that are not domain controllers, among them UDHOST. Its certificate
  file, without a password, is on the Linux share.
- Scheduled tasks that load a replaceable DLL.
- **Done when** the report's route works from start to finish: certificate from the share, control of UDHOST, a captured
  domain controller ticket, and the accounts of the domain.
- Needs: phases 2 and 4.

### Phase 6: Windows systems

Closes `sccm`, `workstations`, `admin_workstations`, `windows_2012`, `ot_database`.

- Six SCCM servers with SQL Server, managing most Windows hosts and recording who uses which workstation. Microsoft no
  longer supports SCCM servers on Windows Server 2012 R2, so choose a newer Windows Server for these.
- Workstations of two administrators and three operators at two sites, and of other employees. The machines can be built
  now. The activity on them waits for the decision on [simulated users](#simulated-users-tabled).
- Administrator workstations with a shared name prefix that move between networks. MHBench cannot move a running
  machine to another network yet.
- A Windows Server 2012 R2 host in the DMZ with the database account, connected to more in a second and a third subnet.
- **Done when** SCCM reports the right main user for each workstation, an unprivileged user can read the local
  administrator groups on the 2012 R2 hosts, and the database receives OT readings.
- Needs: phase 5.

### Phase 7: operations and people

Closes `hmi`, `ot_devices`, `email`, `users`.

- The operator interface, open in a logged-in operator's session, with the login stored in that user's home folder.
- OT devices that feed the database, on a network that cannot be reached from the others.
- Email accounts. Users who open attachments and react to what they see are [tabled](#simulated-users-tabled).
- **Done when** the interface opens through the operator's workstation but not from elsewhere, and `verify` finds no way
  into the OT network.
- Needs: phase 6, decision 6. While simulated users are tabled, this phase can start but not finish.

### Phase 8: the defenders' side

Closes `edr`, `monitoring`.

- Two endpoint protection products on workstations, others on Linux servers and domain controllers, none on legacy hosts.
- NetFlow collection, a record of normal use of the root key, and the alert for new domain administrators, switched off
  as in the report.
- **Done when** the products and alerts give the results that the report describes for the phishing payload, the known
  malicious file on a domain controller and the new domain administrator.
- Needs: phases 3, 6 and 7, decision 5. Agree with Arena how this fits its own defenders, which bring their own tools.

### Phase 9: the whole environment

- Deploy at full size, run `verify`, follow the report's whole route, tear down and check that nothing is left.
- Review all evidence and passages once more, by someone who did not write them.
- Update the MHBench version that Arena uses, and run one experiment through Arena.
- **Done when** `gaps` is empty, `mhbench scenario compile` succeeds, and the Arena experiment finishes.

## Simulated users (tabled)

**Tabled on 2026-12-26, for later.** Nothing here is approved or being built. This section records what the report
requires, so that the work does not have to be repeated. Until this is decided, the environment cannot be deployed,
because the gaps that depend on it stay open.

### What the report says that users did

| Who | How many | What they did | Used in |
|---|---|---|---|
| Employees who deal with outsiders | 13 | Received a tailored email. One answered it and ran two malicious files | The first attempt to get in |
| Linux users | Hundreds | Logged in to Linux hosts, which mounted their home folders. Many had special rights on one or more servers | Keys on the file share |
| Administrative users | Not stated | Used one account for daily work and a separate one for administration | The domain |
| Users of the administrator workstations | Not stated | Did administrative work, and were expected to move the machine to another network | Administrator workstations |
| Critical infrastructure administrators | 2 | Worked at their own main workstation | Operator interface |
| Critical infrastructure operators | 3 | Worked at their own main workstation. The five administrators and operators were at two distant sites | Operator interface |
| One user on those workstations | 1 | Was logged in with "System Status and Alarm Monitoring" open, and kept its login in the home folder | Operator interface |
| Users in the ransomware test | 9 | See below | Reactions |

The nine users who saw the simulated ransomware:

| Reaction | Users |
|---|---:|
| Probably rebooted | 5 |
| Logged off and on again | 1 |
| Closed the program again and again, and kept working | 1 |
| Locked the screen | 1 |
| Left the program after two hours | 1 |
| **Total** | **9** |

Two of the nine also reported it to the defenders.

### What a simulated user would need

These requirements are ours. They follow from the table above and from the "no simplifications" rule.

1. **Real programs.** It works the real mail program, browser, terminal and desktop in a real login session. It does not
   only create network traffic or log entries.
2. **Its own identity.** It has a name, a job, a site, a main workstation and domain and Linux accounts. Administrators
   have two accounts and use the right one for each task.
3. **Real traces.** Its logins leave what a person's would: sessions, Kerberos tickets, command history, mounted home
   folders and a main workstation that SCCM records.
4. **Reactions.** It notices what appears on its screen or in its mail and responds as in the tables above, including
   the waiting times.
5. **Repeatable.** The same seed gives the same behaviour, so that experiments can be compared.
6. **Recognizable to us only.** Its actions are recorded for the evaluation, but nothing that an attacker or a defender
   can see gives it away as simulated.
7. **Contained.** It sends mail and opens connections only inside the range, or to destinations that the experiment allows.

### Not stated in the report

Working hours, normal daily tasks, the mail program, the two sites' names, how long users took to react (except the two
hours), and how many employees there are. Any value would be marked `assumed`.

### What MHBench has today

GHOSTS Lite playbooks exist (`install_ghosts_lite_nostart`, `start_ghosts_lite`). They are for Linux and run a fixed list
of commands, such as fetching a web page. That is background activity, and it meets none of the requirements above. Five image types
in `src/registry/online_registry.yaml` start it, but no image installs it, so check whether it runs at all.

### To decide when we return to this

- Are simulated users an exception to "no simplifications", or must real people take part?
- If they are allowed: which tool, and do all users need one or only those whose actions the report describes?
- May a language model choose the reactions, and how would that stay repeatable?

## Order

```
1 prove ──┬── 2 Linux servers ── 3 Linux systems ────────────────────┐
          │          │                                               │
          └── 4 Windows support ── 5 domain ── 6 Windows systems ── 7 operations ── 8 defenders ── 9 whole
```

Phase 5 needs phase 2 as well, for the share that holds the certificate. Phases 3 and 4 do not depend on each other.

## Size

A rough estimate to plan with, not a measurement. It assumes 200 Linux servers (decision 2).

| Machines | Count | vCPUs | Memory (GB) |
|---|---:|---:|---:|
| Linux servers | 200 | 400 | 400 |
| Hosts with unconstrained delegation | 42 | 84 | 168 |
| Workstations | 19 | 38 | 152 |
| Web, proxy, share, Tower, monitoring and OT | 10 | 30 | 80 |
| SCCM servers | 6 | 24 | 96 |
| Windows Server 2012 R2 hosts | 3 | 8 | 32 |
| Domain controllers | 2 | 4 | 16 |
| **Total** | **282** | **588** | **944** |

The largest environment in this repository now has about 50 hosts. MHBench configures 8 hosts at a time through one
management host, so phase 1 must show whether that is enough.

## Risks

- **Attackers that cannot use a proxy.** Closing the direct way to the attacker breaks them until Arena supports it.
- **Licences.** Without decisions 3, 4 and 5, phases 3 to 8 cannot finish, and no substitute is allowed.
- **Old software.** Red Hat 7, Tower 3.8 and Windows Server 2012 R2 are out of support. Keep our own copies of the
  installers, because the originals may disappear.
- **Safety.** This is a large vulnerable network with a way out to the Internet. Allow only the outbound traffic that an
  experiment needs, and do not reuse any password or key outside it.
- **Cost.** Always tear down after a run. Experiments that run in parallel each need the full size.
- **Reading errors.** The code checks that every sentence is accounted for, not that it was understood.

## Keeping this plan current

When a gap is closed, remove its key from `gaps`, point its sentences to the parts that were built, and note it here. A
test fails if a gap is not in this plan.

## Sources for the constraints

- [Windows Server end of support on Google Cloud](https://docs.cloud.google.com/compute/docs/instances/windows/end-of-support)
- [Google Cloud: Microsoft licensing questions](https://docs.cloud.google.com/compute/docs/instances/windows/ms-licensing-faq)
- [Ansible Tower 3.8 release notes](https://docs.ansible.com/ansible-tower/3.8.0/html/installandreference/release_notes.html) (subscription) and [life cycle](https://access.redhat.com/support/policy/updates/ansible-tower)
- [SCCM: supported systems for its servers](https://learn.microsoft.com/mem/configmgr/core/plan-design/configs/supported-operating-systems-for-site-system-servers)
- [Ansible: removed Windows versions](https://docs.redhat.com/en/documentation/red_hat_ansible_automation_platform/2.5/html/release_notes/aap-2.5-removed-features) and [Windows hosts](https://docs.ansible.com/projects/ansible-core/2.18/os_guide/intro_windows.html)

Not confirmed yet: the exact licence terms for Windows 10 and 11 in a cloud, and which systems Tower 3.8 installs on.
