# Developing CannotLah

Run commands from the repository root. The default workflow uses local fixtures and builds for ARM64.
For the router demo, see [Router experiments](#router-experiments).

| I want to… | Start here |
| --- | --- |
| Build my first checkout | [Setup](#setup) |
| Work on a change | [Task workflow](#task-workflow) · [Code graph](#local-code-graph) |
| Run tests or diagnose a failure | [Test selection](#find-and-run-a-test) · [Results](#inspect-a-result) · [Compare runs](#compare-results) |
| Review and commit | [Independent review](#independent-review) · [Git hooks](#commit-checks) |
| Audit or replay synthetic events | [CLI examples](#cli-examples) |
| Evaluate a policy | [Frozen evaluation](#evaluate-a-policy) · [Inspect a finding](#inspect-a-finding) |
| Test the panel | [Firmware VM](tests/firmware/README.md) · [Router trials](#test-the-beryl-ax) |
| Prepare a release | [Build and release checks](#choose-a-check) · [Rule inventory](#rule-inventory) |

## Setup

Install Python 3.9 or later, Git, Make, `shasum`, a C compiler and rustup.
The file `rust-toolchain.toml` specifies the Rust version.
Open a terminal in the project directory.

If this project has its own Rust installation under `.tools`, select it first.

```sh
export CARGO_HOME="$PWD/.tools/cargo"
export RUSTUP_HOME="$PWD/.tools/rustup"
export PATH="$CARGO_HOME/bin:$PATH"
```

Download the tools for the router processor, the coverage tools and the required software.

```sh
rustup target add aarch64-unknown-linux-musl
rustup component add llvm-tools-preview
cargo fetch --locked
python3 -B tools/scanner.py install
make install-hooks
make build
```

Install the hooks once per clone. The installer stops if another hook directory is configured.
The scanner installer verifies the SHA-256 of Gitleaks 8.24.3. Checks verify the archive again
and scan files, commit messages and release artifacts offline.

Use `./cannotlah-dev` for development tasks and `bin/cannotlah` for [event and policy commands](#cli-examples).

## Task workflow

Use one task per goal. Keep fixes on the same ID while the scope stays the same.
Start a new task if the goal or criteria change. Questions and standalone test runs need no task.

Start before editing. Replace `ID` with the returned ID and `FILE` with the [reviewer's verdict](#independent-review).

```sh
./cannotlah-dev task start --goal 'Validate synthetic events' --accept 'Reject empty input' --path src/events.rs --feature validate-events
./cannotlah-dev task verify ID
./cannotlah-dev task review ID --json
./cannotlah-dev task check ID --review FILE
```

1. Repeat `--accept`, `--path` and `--feature` for each criterion, existing file and [feature](#find-and-run-a-test).
   Inspect the [graph](#local-code-graph) and read the relevant code. Resolve gaps before editing.
2. Make the change and add regression tests. Run `make fmt` for Rust changes.
3. Verify the selected features and full host suite, including ARM64. Add `--firmware` at intake for VM tests.
   Inspect the [saved results](#inspect-a-result). Fix failures and verify again.
4. Pass the review packet to a separate reviewer. Record their verdict before [committing](#commit-checks).

Keep secrets and device data out of tasks. Local records live in `target/cannotlah-dev/tasks/`.

For a router task, include [device evidence](#device-evidence) before requesting review.
Keep the current design in [architecture.md](docs/architecture.md).
When a record changes, update its schema, validator, examples and rejection tests together.
Run `python3 -B tools/schema_checks.py --generate` after building to refresh the [format reference](docs/architecture.md#record-formats).

### Independent review

Pass the review packet and original requirements to a separate agent or person.
Review the complete diff against the task base, including staged and untracked
files, and inspect the saved runs. Check correctness, regressions, test coverage,
scope and operational risk. Do not edit the patch. Write a JSON file outside the
source tree. For the one-criterion example above, the file has this shape.

```json
{
  "review_id": "<copy from the review packet>",
  "reviewer": "<reviewer name>",
  "decision": "request_changes",
  "diff_review": "<findings with file locations or remaining risks>",
  "assessments": {"AC-1": "<observed result and evidence for this criterion>"}
}
```

Number criteria in packet order starting at AC-1. Use `approve` only after each
criterion is supported. The implementer runs `./cannotlah-dev task check ID --review FILE`
to record the verdict. A missing review or a request for changes blocks task completion.
Run `./cannotlah-dev task check ID` to recheck a recorded verdict. Changes to the source,
commit, criteria or run IDs invalidate the review. After a fix, repeat verification
and review. Check the commit itself separately after recording it.

## Local code graph

Run these commands from the checkout. Append `--json` for file paths and line numbers.

```sh
./cannotlah-dev graph find render_worker
./cannotlah-dev graph refs render_worker_init
./cannotlah-dev graph impact src/policy.rs
./cannotlah-dev graph tests src/events.rs
./cannotlah-dev graph tests validate-events
./cannotlah-dev graph sync
```

- `find` looks for a case-sensitive substring in symbol names.
- `refs` lists definitions, possible calls and registered test references by exact name.
- `impact` shows direct Markdown links, contract references, Rust module declarations
  and likely calls into a file. It skips ambiguous unqualified calls.
- `tests` looks up a command, verification rule ID, contract, contract path or test name
  in the repository inventories. It reports test definitions without running them.

Queries and successful `make build` runs refresh the local SQLite index. Direct Cargo builds skip this step.
Git supplies tracked and non-ignored untracked files. Check inferred calls against the source.
If the cache is damaged, stop graph commands, move `target/cannotlah-dev/graph-v1.sqlite3` aside and run `sync`.

## Find and run a test

```sh
./cannotlah-dev test list
./cannotlah-dev test list --cases
./cannotlah-dev test run --feature dns
./cannotlah-dev test run --case cli_contract
./cannotlah-dev test run --suite verify
```

The first command lists suites and features. Add `--cases` to compile and list the Rust tests.
Use one selection per run. Copy the full test name for `--case`. A selection that runs no tests fails.
The DNS example checks which settings the broker accepts.

| Suite | What it checks |
| --- | --- |
| host (default) | Rust tests and command behavior |
| gates | Repository rules, test tools, firmware examples and recovery checks |
| evaluate | Recorded events and the fixed policy |
| coverage | Lines that host tests execute in the CLI and eight panel modules |
| mutations | Whether the tests detect selected faults in temporary copies |
| verify | All four [host verification steps](#choose-a-check), including the ARM64 build |
| firmware | Host tests and [isolated firmware comparisons](tests/firmware/README.md) on an Apple silicon Mac |
| parity | Strict firmware comparison |

Use `./cannotlah-dev test run --suite firmware` after you set up the virtual machine.
The runner saves the counts for this run in a temporary JSON file.
The CLI checks the counts against the [operation inventory](tests/firmware/coverage.csv).
It rejects missing or inconsistent results.
A pass means that the test reproduced the recorded results. Check the differences before you report compatibility.

## Inspect a result

| Question | Command |
| --- | --- |
| What failed? | `./cannotlah-dev test failures` |
| Which run do I need? | `./cannotlah-dev test history` |
| Did this run pass on these files? | `./cannotlah-dev test evidence --json` |
| Which lines ran? | `./cannotlah-dev test coverage` |

Check **`passed` and `matches_worktree`**. A focused check must run exactly one test with the requested name.
Append `--run RUN_ID` to failures, evidence or coverage for a specific run.
Without an ID, coverage runs the host check and reads firmware counts from the inventory.

The CLI saves commands, logs, revision and source fingerprints in `target/cannotlah-dev/`.
`target/verification.json` records the last verification and its four steps. Keep logs private.
For bug fixes, show the failing behavior before the fix and the result afterward.

## Compare results

```sh
./cannotlah-dev test compare --baseline HEAD
./cannotlah-dev test compare --baseline HEAD --feature dns --json
./cannotlah-dev test compare --baseline OLD_ID --run NEW_ID
```

Use a trusted local revision. The first two commands run that revision in a temporary copy,
then repeat the same selection on your files. Two saved IDs compare matching selections without rerunning them.
Check both runs for early failures. Coverage differences use percentage points.

Add `--json` for scripts. Tests and comparisons return 0 on success and 1 on failure.
A successful query returns 0 even for a failed run. Read `passed` and `exit_code` in the saved record.
Invalid requests and tool errors return 2.

## Commit checks

1. Isolate unrelated work before verification. After [independent review](#independent-review), stage the full approved change.
   Both Git hooks check filenames, executable bits, contents, HEAD and pending merge heads against the approval.
2. Use a [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) subject such as
   `feat(cli): index tests` or `fix: handle empty input`. Leave a blank line before the body.
   Prepare merges without committing so you can verify and review the result first.
3. Git runs `make verify` on the staged snapshot in a temporary directory. Repeat with `make verify-staged`.
   The message hook also checks for secrets. Fix failures and repeat verification and review after edits.
4. Compare `git rev-parse HEAD^{tree}` with `git_tree` in the report under `target/commit-checks/`.

The parent commit supplies the comparison code when available. It rejects removed or disabled tests,
reduced coverage or firmware thresholds, removed verification steps or mutations, lower risk tiers
and new suppressions. Publish changed schemas under a new version.

Reviewer identity is self-reported. Git hooks enforce review locally. CI runs `make verify-clean` on pushes and pull requests.

## Choose a check

Run only one verification at a time in each project directory.

| Command | Result |
| --- | --- |
| `make build` | Compile the programs for development. |
| `make verify` | Check the files in your directory. This includes new files that Git does not ignore. |
| `make verify-clean` | Repeat the checks in a new copy of the current commit. The automated build uses this command. |
| `make release` | Repeat the clean checks and put a local archive in `target/dist/`. |

The last two commands require a commit and a clean working directory.
The release check opens the finished archive and checks the file list, executable permissions, checksums and report.
The archive contains `cannotlah` for the host and ARM64 Linux, checksums and a test report.
Check the commit identifier before you use an archive. Older archives can remain in the directory.

Before publication, include reproducible build instructions, tested firmware, recovery steps and synthetic examples. Review the [license](LICENSE).

## Update the interactive diagrams

Push self-contained HTML files under `docs/` to `main`. [Sync Pages HTML](.github/workflows/pages.yml)
mirrors them to [the site repository](https://github.com/cannot-lah/cannot-lah.github.io).
Paths are relative to `docs/`. Deleting a page also removes it from the site.
Keep non-HTML files, hidden paths and symlinks out of the diagrams’ dependencies.

To retry, run **Sync Pages HTML** on `main` from the Actions tab. The workflow
reads the latest `main` and skips the commit when the HTML already matches.
GitHub Pages serves the site repository’s `main` branch from its root.

The `pages-sync` environment allows only `main`. Its `PAGES_SSH_KEY` secret
pairs with a write deploy key on the site repository. To rotate it, add a
new key there, replace the environment secret, verify a sync and remove the
old key. When changing the workflow, review the diff and update its SHA-256
in [source_checks.py](tools/source_checks.py).

## Evaluate a policy

Run `make evaluate` to compare the frozen policy with three sets of synthetic events.
See [how the audit classifies events](docs/architecture.md#offline-audit) and the [CLI examples](#cli-examples).

Six of seven [training events](tests/fixtures/offline-audit/training.jsonl) supply usable evidence.
They produce four expected observations across two roles. The [audit policy](policies/examples/beryl-r1.json)
also forbids resolver access to management configuration, except for a denied permission check.
The [policy digest](policies/examples/beryl-r1.sha256) and [evaluation manifest](tests/fixtures/offline-audit/evaluation.sha256)
freeze the inputs. Changing them starts a new experiment. Never regenerate trusted hashes during evaluation.

| Fixture | Events | Expected | Exception | Unexpected | Violation | Indeterminate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Normal | 5 | 4 | 1 | 0 | 0 | 0 |
| Withheld benign deviations | 4 | 0 | 0 | 2 | 2 | 0 |
| Incomplete evidence | 4 | 0 | 0 | 0 | 0 | 4 |

Counting violations and unexpected events as alerts gives four true positives and five true negatives.
The four incomplete events are excluded. These counts describe the fixtures.

## CLI examples

Run `make build` first. These commands use synthetic events on your computer.
The [offline audit](docs/architecture.md#offline-audit) compares events with
a policy. It never installs rules. Kernel enforcement runs independently of
the eBPF process monitor and the audit.

### Inspect a finding

Run the following block in one shell.

```sh
read digest policy < policies/examples/beryl-r1.sha256
./bin/cannotlah audit "$policy" "$digest" < tests/fixtures/offline-audit/withheld.jsonl
./bin/cannotlah report "$policy" "$digest" < tests/fixtures/offline-audit/gaps.jsonl
```

For example, `withheld-3` records an **attempt** to access `resolver-management-config`.
The audit flags it as `forbidden_resource`. The outcome of the attempt is unknown.

The report classifies all four events in `gaps.jsonl` as `indeterminate`.

### Review a candidate

Build a candidate from the training events and check its format. Use a new
output filename each time. The [frozen evaluation](#evaluate-a-policy) uses
a separately reviewed policy.

```sh
./bin/cannotlah profile target/candidate.json < tests/fixtures/offline-audit/training.jsonl
./bin/cannotlah validate-policy target/candidate.json
```

Check the firmware, roles, expected observations, severities, forbidden actions and exceptions.
Write a separate audit policy. Record its SHA-256 before examining evaluation results.
Keep the trusted digest separate from the candidate.

### Replay events

Replay five records into a new file. Check for `"complete":true` before validating the copy.
A failed replay can leave a partial file.

```sh
./bin/cannotlah replay target/sample.jsonl < tests/fixtures/events.jsonl
./bin/cannotlah validate-events < target/sample.jsonl
```

### CLI results

Each command prints one JSON object. Input errors include a line number and the count of valid records so far.

| Exit code | Meaning |
| --- | --- |
| 0 | The command completed. Check the audit counts for violations. |
| 1 | Check the input, output path and available storage. |
| 2 | Check the command name and arguments. |

See the [record formats](docs/architecture.md#record-formats).

## Risk tiers

| Tier | Scope | Decision |
| --- | --- | --- |
| 0 | Host checks, fixtures, compilation and local CLI packaging | Autonomous within the workspace |
| 1 | Networkless disposable firmware guests | Autonomous with the pinned fixtures. Initial netboot provisioning can need network access. |
| 2 | Read-only device inventory or observation | Confirm target identity before collecting device data. |
| 3 | Temporary service, routing or confinement changes | Set a time limit and prepare independent recovery before making changes. |
| 4 | Persistent boot, firmware or access changes | Require explicit operator approval and verified recovery plan. Assess the actual operation even if its name says trial. |

The [target list](tools/targets.json) identifies which commands need a router.
The offline checks use this list to detect dependencies on device commands.

## Test the Beryl AX

Save your connection settings in `.env` at the repository root. Git ignores this file.
Use your router’s LAN address, the Mac’s Ethernet interface and the path to your private key.

```dotenv
CANNOTLAH_ROUTER=192.168.42.1
CANNOTLAH_INTERFACE=en5
CANNOTLAH_SSH_KEY=~/.ssh/router_lab
```

Device commands read `.env` automatically. Shell variables take precedence. SSH uses port 22 by default.
Set `CANNOTLAH_SSH_PORT` for a custom port. Boot trials also require `CANNOTLAH_SOURCE_IP`,
the Mac’s address on that interface. The runner checks the gateway and the SSH host key.

For [persistent deployment](README.md#quickstart), set `CANNOTLAH_SOURCE_IP`
and use `make deploy` from an interactive terminal. Deployment reboots the
router. Deployment, rollback and uninstall are Tier 4 operations. Status is
read-only. The host suite runs the deployment controller and shell transitions
against synthetic services and files. Hardware validation requires a separate
recovery path and [post-boot checks](docs/architecture.md#administration-after-restart).
Restore factory services before running the temporary panel trials below.

## Router experiments

Start with a GL-MT3000 on factory firmware `4.9.0-op24`, factory nginx and
`uhttpd` running, and a separate way to recover access. Check the
[connection settings](#test-the-beryl-ax) and [risk tiers](#risk-tiers) first.

### Watch the router block a command

The [runner](targets/gl-mt3000/web-impact.sh) starts a web server on the
router’s loopback interface. A root handler tries to create a file with
`/bin/busybox touch` twice. Only the second request uses seccomp.

```sh
./cannotlah-dev test device health
```

Once the health check passes, run the experiment.

```sh
make web-impact-test
```

Look for these consecutive lines in the [test output](targets/gl-mt3000/web-impact-remote.sh).

```text
uid=0
outcome=executed
uid=0
outcome=denied
```

The runner verifies that the first request created the file, removes it and
checks that the second request left it absent. Linux returns `EPERM` on the
second launch.

### Panel trials

Choose a trial and run the health check first.

```sh
./cannotlah-dev test device health
./cannotlah-dev test device nobody
./cannotlah-dev test device confined
./cannotlah-dev test device confined-bus
./cannotlah-dev test device confined-board
./cannotlah-dev test device confined-install-fail
./cannotlah-dev test device confined-fail
./cannotlah-dev test device confined-stall
```

The health command reads the factory state twice. The other commands build the test programs and run a temporary worker.
The bus test also observes delayed network activity. The last three commands expect specific faults and verify recovery.
Each test checks the board, software build, local DNS, management service, routes, configuration and cleanup.
The limit is 240 seconds. At least 16 MiB of memory must be available before and after each trial.
The report contains hashes and selected results. Raw router output stays out of the report.
Inspect the saved evidence before reporting results.

### Try the confined nginx worker

The trial starts a separate panel. Its nginx worker drops root privileges
and installs the restrictions before accepting requests. Compare the dynamic
DNS settings with the factory response before and after a worker restart.
Use the printed run ID in place of `RUN_ID`.

```sh
./cannotlah-dev test device confined
./cannotlah-dev test evidence --run RUN_ID --json
```

In `observations`, check that `gate_native_equals_production=yes` and
`restart_gate_native_equals_production=yes` are both true. The [worker trial](targets/gl-mt3000/web-path-remote.sh)
also fails if the worker can launch a program or create the marker by running a command.
Check that `health.result` is `restored`. See [what I tested](docs/testing.md#web-panel)
for the log viewer and recovery results.

The [worker probe](targets/gl-mt3000/worker-probe.rs) checks the eBPF rules
before the worker installs seccomp or enters its private network namespace.
Linux must deny TCP connections, UDP socket creation and attempts to bind
an unapproved port over IPv4 and IPv6.

See [worker permissions](docs/architecture.md#worker-permissions),
[helper network access](docs/architecture.md#helper-network-rules) and
[panel service calls](docs/architecture.md#how-the-panel-contacts-other-services).

### Device evidence

Record the planned mode with `--device confined` at task intake. Attach the
saved run to the review.

```sh
./cannotlah-dev task review ID --device-run RUN_ID --json
```

Use the worker trial’s run ID. Review the observations and restored state before independent review.
Stop and report any failed or missing checks.

## Shared device health contract

For each trial record the target identity check, verified admin access,
DNS, routing, unaffected configuration hashes, intended state readback, resource
budget and cleanup. Define the deadline and resource limits before starting.
Measure elapsed time with a monotonic clock. A temporary change must restore
the original state. A persistent change requires separate commit authorization.
Missing observations are failures. Example synthetic restoration record:

```json
{"result":"restored","deadline_ms":60000,"elapsed_ms":12000,
 "checks":{"identity":true,"admin":true,"dns":true,"routing":true,
 "config":true,"readback":true,"resources":true,"cleanup":true,"original_state":true}}
```

For committed changes use result `committed` and replace `original_state` with
`commit_authorized`. Validate a local record using
`python3 -B tools/recovery.py target/health.json`. If validation fails, stop and follow
the operation’s recovery procedure. The [worker tests](#test-the-beryl-ax) collect
observations and pass them to the validator.

The recovery model checks every sequence through six timer ticks. Changes start
after the watchdog is ready. Only a healthy, authorized trial can commit.
All other paths must restore the original state by expiry. The model assumes
a running timer, uninterrupted power, a single writer and restoration within
one tick.

## How do I verify that the panel limits damage?

First test a disposable copy. Review compatibility, deployment and recovery before any test on the operational service.
Follow the [device test rules](#risk-tiers).
Use the [worker permissions](docs/architecture.md#worker-permissions) to select the actions to check.

1. Verify that the kernel applies the restrictions to the actual request handler before it accepts a request.
   Check that each child process inherits them.
2. Use independent observations to verify the result of each test, including direct requests to the kernel.
   Check whether the handler can start programs, change protected files, gain permissions,
   change its isolation settings, keep changes after a restart or contact outside systems.
3. Check that normal administration still works. Read settings again after changes.
   Verify recovery and removal of temporary files.
4. Report each remaining permission, known way around a restriction and gap in the tests.

See [what I tested on the router](docs/testing.md).

## How to measure monitoring costs

Repeat the same workload with the monitor off and on. Include idle time, normal administration and client traffic.
Record the firmware build, how you selected the examples, the sample size and how much the results vary.
Measure lost events, correct service identification, delivery delay, processor use, peak memory use and storage.
For labeled events, report precision and recall. For observed workloads, report false alerts per hour per router.

| Measurement | Target |
| --- | --- |
| Peak physical memory used by the monitor | At most 20 MiB |
| Increase in processor use while idle | At most 2 percentage points |
| Decrease in the rate at which the router forwards traffic | At most 1% |

Use a second authorized network endpoint to measure forwarding. Leave the result unknown if that test is unavailable.

## Rule inventory

Update [tools/rules.csv](tools/rules.csv), the table below and the corresponding negative test together.
`make gates` checks that the table matches the inventory and the automated checks run.

<details>
<summary>Show verification rules and tests</summary>

<!-- rules -->
| Rule | Check or example of a failure |
| --- | --- |
| Release only a clean verified commit | `make release` · `test_release_requires_clean_commit` |
| Stop verification on the first failed step | `make verify` · `test_failure_stops_sequence` |
| Reject unformatted Rust | `make check` · `test_format` |
| Reject Rust lint warnings | `make check` · `test_lint` |
| Reject type errors on the host and ARM64 | `make arm64` · `test_compile` |
| Compile the ARM64 observer with warnings as errors | `make trace-build` · `test_trace` |
| Reject invalid shell syntax | `make check` · `test_shell` |
| Reject a failing Rust test | `make test` · `test_rust_failure` |
| Reject malformed event records | `make check` · `test_event` |
| Protect frozen policy and evaluation files | `make evaluate` · `test_fixture` |
| Keep CLI line coverage at or above 76% | `make coverage` · `test_floor` |
| Reject surviving event policy audit and recovery mutants | `make mutations` · `test_survivor` |
| Match each command to its integration test | `make gates` · `test_cli_drift` |
| Match the firmware inventory and expected observations | `make gates` · `test_drift` |
| Match host steps and coverage to this run and source | `make gates` · `test_host_evidence` |
| Bound interactive board sessions and report only fixed login stages | `make gates` · `test_board_login_status` |
| Restrict board operations to explicit confined hardware profiles with isolated read-only input checks and separately selected synthetic gambling filters with exact kernel domain verification or inactive VPN preferences and a single fixed malware protection action and direct or fresh route-bound upstream address observations and verified fixed scheduler jobs and bounded reserve counts and two owned lease sequences and ROM-only public feeds and bounded LAN and repeater fields and isolated fan thresholds and fixed LAN queue directions and ROM-matched BusyBox details and credential-free VPN projections and empty-argument factory readbacks with literal hosts and retained rule checks and disabled weekly app statistics with bounded service preferences and literal local records and fixed detection or multicast or denial actions and trial-owned VPN or parental groups and deny-only or disabled rules with factory includes | `make gates` · `test_live_board` |
| Limit hardware LED changes to explicit confined trials | `make gates` · `test_live_led` |
| Keep isolated compatibility settings off live routers | `make gates` · `test_shadow_isolation` |
| Reject missing or changed panel RPC restrictions | `make gates` · `test_rpc_guard` |
| Route uploads to the confined handler and reject incomplete requests without request-driven file cleanup | `make gates` · `test_upload_preauth_cleanup` |
| Reject control bytes and nonliteral upload destinations before staging | `make gates` · `test_upload_literal_path` |
| Require factory deletion and guarded or confined preservation in the isolated multipart upload trial | `make firmware-vm` · `test_upload_vm_contract` |
| Stage pinned factory upload routes with guarded handlers and reject changed source bytes | `make gates` · `test_factory_upload_bundle` |
| Transfer only the exact pinned upload bundle to the verified lab router | `make gates` · `test_factory_upload_device_bundle` |
| Reject repeat installation without rolling back a committed guard | `make gates` · `test_factory_upload_repeat_install` |
| Clean only disposable feedback probe directories and preserve existing files | `make gates` · `test_factory_upload_probe_missing_directory` |
| Keep pending recovery active after a failed restore and report success only after nginx reloads | `make gates` · `test_factory_upload_rollback_fault` |
| Reject ambiguous multipart field headers before factory upload handling | `make firmware-vm` · `test_upload_vm_contract` |
| Require allow and deny checks for all nine backlog rules | `make gates` · `test_backlog_gate` |
| Reject missing altered or extra trial files | `make gates` · `test_transfer_contents` |
| Check trial file destinations and copies | `make gates` · `test_trial_installation` |
| Check firmware results against the operation inventory | `make gates` · `test_invalid_comparison` |
| Verify recovery after an expected worker failure | `make gates` · `test_rollback` |
| Block compatibility claims with unresolved differences | `make firmware-parity` · `test_parity_blocks_release` |
| Require safe recovery within the model deadline | `make gates` · `test_bad_model` |
| Reject missing observations or late recovery | `make gates` · `test_health` |
| Allow only documented exceptions at their approved locations | `make gates` · `test_suppressions` |
| Check local links and documented commands without running them | `make gates` · `test_documentation` |
| Account for every registered rule and verification step | `make gates` · `test_inventory` |
| Keep device commands out of offline checks | `make gates` · `test_targets` |
| Require approval of the staged snapshot and parent | `make gates` · `test_commit_review` |
| Require a Conventional Commits header and body separator | `make gates` · `test_conventional_message` |
| Verify staged contents in isolation before commit | `make gates` · `test_staged` |
| Reject prohibited files and common credential and device patterns | `make gates` · `test_private_files` |
| Restrict target directories and CI permissions to verification and the reviewed Pages mirror | `make gates` · `test_scope` |
| Keep worker encoding independent of broker dispatch | `make gates` · `test_protocol` |
| Check schema examples and rejections against the CLI | `make check` · `test_schema` |
| Require one passing result for a focused test | `make gates` · `test_ambiguous_focus` |
| Measure executed lines for all eight panel modules | `make coverage` · `test_host_evidence` |
| Reject persistent panel activation without a verified new boot | `make check` · `test_reject_unverified_boot` |
| Verify the ARM64 panel bundle | `make web-boot-bundle` · `test_reject_tampered_payload` |
| Check archive names and contents against the verified build | `make release` · `test_archive` |
| Include each top-level Python test module in verification | `make gates` · `test_suite_map` |
| Require a passing result for each discovered Cargo test | `make verify` · `test_execution` |
| Compare checks and run the previous CLI contract | `make gates` · `test_weakened_checks` |
| Reject stale approvals for staged permission changes | `make gates` · `test_permission_change` |
| Preserve published record schemas | `make gates` · `test_versioned_schema` |
| Reproduce the tracked event fixtures byte for byte | `make gates` · `test_regeneration` |
| Test field boundaries and check the format reference | `make check` · `test_boundaries` |
| Scan inputs and built artifacts with pinned Gitleaks | `make gates` · `test_scanner` |
| Reject missing readback or changed factory state | `make gates` · `test_device_readback` |
| Reject incomplete device measurements | `make gates` · `test_device_missing_observation` |
| Separate measured results from skipped environments | `make gates` · `test_evidence_scopes` |
| Require independent review of the verified task | `make gates` · `test_task_review` |
| Reject stale or mismatched task evidence | `make gates` · `test_task_evidence` |
| Review changes to checks and permissions | Judgment. Lowering a threshold to accept a regression. |
| Keep schemas and examples consistent with the architecture | Judgment. Adding a field without a negative test. |
| Keep sensitive inputs local | Judgment. Including a real router backup in a fixture. |
| Confirm scope and record actual results | Judgment. Reporting a write as successful from the reply alone. |
<!-- rules -->

</details>
