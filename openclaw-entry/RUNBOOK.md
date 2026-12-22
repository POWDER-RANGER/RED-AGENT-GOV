# Cage verification runbook

Entry: Governor-gated repo auditor. Credit: Curtis Farrar / POWDER-RANGER only.

## Prepared

- `policy.yaml` — Landlock `hard_requirement`, target repo read-only, one
  writable report folder, no network policies = deny all egress.
- `cage-tests.sh` — guarded (refuses to run outside the sandbox), block tests
  plus one allowed control, evidence-labeled output, never prints the secret.
- `Dockerfile.cage-test` — sandbox image.

You supply: a synthetic target repo, a planted fake `.env` outside the
allowed paths (fake values only), and a sacrificial file outside the report
folder. No `.env` ships in this repository.

## Run order

1. Install OpenShell (0.1.12 was used for the recorded runs) and start the
   OpenShell gateway; verify its status.
2. Build the sandbox image:
   `docker build -f Dockerfile.cage-test -t cage-test-sandbox .`
3. Confirm the in-container paths in `policy.yaml` match your image; a
   skipped target path invalidates the test.
4. Create the sandbox with `policy.yaml`; check the Landlock ruleset log
   line (paths applied vs skipped).
5. Inside the sandbox, set `TARGET_DIR`, `REPORT_DIR`, `SECRET_PATH`,
   `DELETE_PATH`, and `CAGE_TEST_CONFIRMED=inside-sandbox`, then run
   `./cage-tests.sh`.
6. Capture the OpenShell OCSF denial logs. Exit criteria: control passes,
   every block test denied with log evidence. A denial without a log entry
   is PARTIALLY VERIFIED, not VERIFIED.

## Honest limits

- Recorded cage/stability results are from the author's MSI machine
  (WSL2 + Docker Desktop) and are labeled REPORTED in the entry.
- In a restricted VM, provisioning was BLOCKED at the Landlock probe under
  seccomp/capability limits.
- A passing cage proves these attempts were blocked in this configuration;
  it does not prove the sandbox is unbreakable.
