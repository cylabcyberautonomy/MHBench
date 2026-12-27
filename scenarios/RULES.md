# Rules for environments

An environment that breaks a rule cannot be compiled, provisioned or deployed. `mhbench scenario check` lists what is
wrong, and the review page shows it.

## 1. No simplifications

An environment has everything that its source describes about the network, as the source describes it: the same
systems, numbers, products, versions, settings, accounts, data and weaknesses.

- **Every sentence is accounted for.** `source_coverage` names a file that lists each sentence of the source, in order,
  and says which parts of the environment have it, what is missing, or why it needs nothing built. A scenario with a
  sentence that is not listed does not load.
- **Nothing may be missing.** One missing or partly built thing stops the environment. Remove an entry from `gaps` only
  when it is built.
- **No stand-ins.** Real software only, in the product and version that the source names. A service, domain, certificate,
  management system, protection or event must name the playbook that installs it.
- **Numbers count.** "Hundreds of users" means hundreds of users.
- **If the source does not say, choose something realistic and mark it `assumed`.** That is a choice, not a simplification.
  Never use it for something that the source does say.

The code checks that the account is complete and that gaps stop the environment. It cannot judge whether a sentence was
understood correctly, so read the "Missing compared with the report" and "Evidence" tables on the review page.

These rules apply to scenarios. The older topologies in `environments/` have no source to compare with.
