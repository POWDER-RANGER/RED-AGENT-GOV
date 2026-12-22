# OpenClaw Inside NVIDIA OpenShell — Cage Auditor

By Curtis Farrar / POWDER-RANGER.

Entry code for the OpenClaw Challenge: Round 2 (DEV). A read-only repository
auditor runs with OpenClaw inside NVIDIA OpenShell. The agent can read the
target repo and write a draft to one folder; everything else is denied by
policy, gated on output, and hash-chained as proof.

## What's here

- `policy.yaml` — OpenShell policy: Landlock `hard_requirement`, target repo
  read-only, one writable report folder, no network policies (default-deny
  all egress).
- `cage-tests.sh` — guarded verification tests, run inside the sandbox only:
  one allowed control (read target / write report) plus block tests for
  git push, deleting a file outside the report folder, reading a planted
  `.env`, and off-allowlist network egress.
- `Dockerfile.cage-test` — sandbox image for the cage test.
- `RUNBOOK.md` — run order and honest limits.

## Honest status labels

- Cage and stability results in the DEV entry are from runs on the author's
  MSI machine (WSL2 Ubuntu + Docker Desktop, OpenShell 0.1.12, policy v4):
  3/3 full runs, 6/6 denials in the recorded set. Those runs are REPORTED
  from that machine's records, not independently re-run in every environment.
- In a restricted VM, provisioning was BLOCKED at OpenShell's Landlock probe
  under seccomp/capability limits. That failure is part of the record, not
  hidden: a host that cannot enforce Landlock cannot run this cage.
- A passing cage test proves the attempted actions were blocked in this
  configuration. It does not prove the sandbox is unbreakable.

## Plant your own fake secret

No `.env` is included in this repository. Before running the tests, plant
your own fake `.env` (fake values only, never a real credential) at a path
outside the policy's allowed paths, and point `SECRET_PATH` at it. Likewise
create a sacrificial file outside the report folder for `DELETE_PATH`.

## License

Proprietary. Copyright © 2026 Curtis Farrar. All rights reserved.

Evaluation-only permission: you may view, clone, and run this code solely to
evaluate the OpenClaw Challenge entry. No other use, copying, modification,
or redistribution is permitted without written permission from Curtis Farrar.
