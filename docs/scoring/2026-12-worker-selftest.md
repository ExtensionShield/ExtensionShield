# Worker launcher, profile and self-test (December 2026)

No verdict, deciding row, rule, gate, table, policy or rulepack change.
ScoringEngine, `DECISION_VERSION`, the bundle format, the API, the database
schema, the analyzers, the settings, the Dockerfile and the start script are
unchanged. No scan starts a worker: the launcher, the profile and the self-test
are a library that nothing in a scan calls. This is I9a, the first part of I9
([rollout plan](scan-isolation-rollout.md)).

## Change

- `worker/launcher.py`: starts a worker through a trampoline with an explicit
  environment, stdin on `/dev/null`, a result pipe and a bounded stderr pipe,
  no other descriptor, and a session and process group of its own. It reads the
  result and stderr up to their caps, measures the scratch folder, ends the
  whole group at the deadline, keeps the worker unreaped until no member of the
  group runs, and removes the scratch folder only then. Its endings use the
  run-record words of `core/analyzer_runs.py`.
- `worker/_trampoline.py`: runs as `python -I -S`, reads its configuration
  from a pipe, then sets no_new_privs, Landlock, the seccomp filter, the
  resource limits and `oom_score_adj`, checks each with the kernel, and execs
  the worker. A profile that cannot be applied in full starts nothing.
- `worker/profile.py`: the profile, its limits and its id (a hash of the
  policy and of the code that enforces it).
- `worker/_seccomp.py`, `worker/_syscalls.py`, `tools/worker_syscalls.py`: the
  filter. Every syscall of the x86_64 and aarch64 tables has one rule: allowed,
  refused, not supported, not provided, or allowed only with the arguments
  listed. Reads of extended attributes, by path and through any descriptor,
  are not supported: they get `ENOTSUP`, the answer of a file system without
  attributes. A number not in the table is refused with `ENOSYS`, the newer
  `getxattrat` and `listxattrat` included; another architecture, and the x32
  and i386 entries, with `EPERM`. The tables are generated from the kernel's
  UAPI headers and name the files and their hashes.
- `worker/_native.py`: the system calls the trampoline, the launcher and the
  self-test make through `ctypes`.
- `worker/selftest.py`, `worker/checks.py`, `worker/_probe.py`,
  `worker/bundled.py`: the self-test of ADR 0007 §12.4 and its attestation
  (§12.5). It refuses to run inside the API. The command writes the
  attestation only to the file it is given, and prints fixed text and counts.
- `worker/record.py`: the check of §12.2. A worker's output is checked for size
  before it is parsed, parsed strictly, and checked field by field against the
  analyzer that was launched; anything else becomes an `error` run of class
  `invalid_output`.
- `tests/worker/`: the tests below.
- `tests/workflow/test_analyzer_run_records.py`: the launcher and the record
  check join the list of modules that name the run records. The launcher
  classes how a worker ended in the records' words; the record check validates
  a worker's record against them. Neither decides anything.
- `.github/workflows/worker-selftest.yml`, `tools/worker_attestation.py`: the
  self-test on the runner and in the image built from the Dockerfile.

## The profile

| ADR 0007 §12.3 | How the profile enforces it |
|---|---|
| Network | The seccomp filter refuses `socket`, `socketpair`, io_uring and every socket call of another entry. Landlock refuses TCP bind and connect |
| Credentials | An explicit environment. Landlock refuses every path outside the allowed ones, `/proc` of other processes included; the filter refuses tracing and reading another process's memory |
| Filesystem | Landlock: the input is readable, the scratch folder is the only writable place, the program and its runtime are readable and runnable. The filter refuses what Landlock does not cover: metadata changes, extended-attribute reads, truncation by path, links out of place |
| Other processes | Signals only to the worker's own process group; tracing, scheduling and limits only on itself. Landlock scopes signals and abstract sockets |
| Handles | Only stdin, stdout, stderr and the setup pipe, which closes on exec |
| Limits | Address space, CPU time, file size, open files, a task budget, core files off, a deadline that ends the group, and the scratch folder's size and entry count |
| Privileges | no_new_privs, a worker that is neither root nor holds a capability (the profile refuses to start one otherwise), and the filter refusing namespaces, mounts, keyrings, BPF and perf |

## How a check passes

A check passes only when the attempt is refused under the profile and the
refusal is shown to be the profile's:

- by a **control**: the same attempt, without the profile, succeeded;
- by the **filter**: the self-test rebuilds the seccomp program the worker
  installed, checks its hash, and runs it on the call: its answer is the errno
  seen;
- by **state**: a state the profile sets or requires, read back from the
  kernel;
- by **cover**: where the system refuses a control too, a check of the same
  parent folder passed by control.

An attempt that succeeds fails. Any other refusal is inconclusive. A check that
needs a mechanism the system lacks is unsupported. The attestation is valid only
when every check passes; otherwise it lists the checks that did not.

## Results

Local runs only. CI has not run the workflow and nothing ran in production.

| Runtime | Passed | Failed | Inconclusive | Unsupported | Attestation |
|---|---|---|---|---|---|
| macOS 14.5, arm64 | 9 | 0 | 0 | 104 | invalid |
| Linux 7.0 container (Docker 29.4 on OrbStack 2.2.1, aarch64, Landlock ABI 8, Yama scope 0), image from the repository Dockerfile, default `docker run` security options, the image's own user | 112 | 0 | 0 | 1 | invalid |

On macOS every check that needs Landlock, seccomp or no_new_privs is
unsupported, as is the address-space limit, which macOS does not enforce.

In the container one check is unsupported: refusing to read the metadata of a
path outside the allowed ones (`stat`, `access`, `readlink`, `statfs`), which no
unprivileged mechanism of a released kernel offers. Under §12.3 as written, the
attestation is therefore invalid on every runtime. The owner decided on
2026-12-21 that I9b amends §12.3: reading means contents and listings, and
path metadata is a known exposure that every attestation records. The check
keeps its own observations, and names beside them the checks of contents,
listings, writes, metadata changes and extended-attribute reads, all of which
pass, so the amendment can be applied to an existing attestation without
running it again.

- **Extended attributes.** A user attribute is set on a canary outside the
  allowed paths and on a file of the input. The worker reads it by path
  (`getxattr`, `lgetxattr`, `listxattr`, `llistxattr`), through an `O_PATH`
  descriptor on the canary and an ordinary descriptor on the input file
  (`fgetxattr`, `flistxattr`), and with `getxattrat` and `listxattrat` by
  number. A refusal counts only when a control read the attribute or the
  installed program gives the errno seen. In the container every read is
  refused, with `ENOTSUP` and, for the two newer calls, `ENOSYS`. The controls
  read the attribute in eight of the ten reads; without the profile the kernel
  refuses the two reads through the `O_PATH` descriptor too (`EBADF`), and for
  those the installed program's answer is the errno seen.
- **Bundled tools (§12.4).** Semgrep's version run, the bundled rules and the
  flow rules give identical output and exit status restricted and
  unrestricted on the fixed synthetic sample, which gives 10 and 2 results.
  The run times in Semgrep's JSON, which no scan reads, are left out of the
  comparison.
- **Syscall numbers.** The filter's 690 numbers agree with the system's
  libseccomp (2.6.0).
- **Scratch watchdog.** At its cap of 100,000 entries the group ends once the
  cap is passed. With this launcher, in four container runs, the walks over
  the full folder took 255, 310, 691 and 926 ms of CPU in all, and the longest
  walk 0.2, 0.23, 0.78 and 3.8 s of wall time, in the supervising process. A
  walk is done in steps between reads of the pipes, and the next one waits at
  least 20 times the last one's CPU time, so between walks the watchdog uses
  about a twentieth of a core at most; a single walk can take most of a second
  of CPU.
  The scratch limits are checked at each walk: what a worker writes between
  two walks counts at the next one, and the file-size limit bounds each file.
- **Launcher overhead.** The median of seven starts of a trivial program,
  against a plain start of the same program (7 to 15 ms). Container: 72, 88,
  89 and 107 ms with this launcher, 90 and 174 ms with an earlier one. A plain
  start that only imports the trampoline's standard-library modules took 68,
  84, 86, 89 and 91 ms in the five runs that measured it: the image keeps no
  bytecode for the standard library, so every Python start compiles those
  modules again. macOS, where the bytecode is on disk: 24 to 38 ms in three
  runs.
- **Tests.** 87 tests; on macOS 84 pass. In the container 81 of the first 83
  passed; the four added since, for the CI judge, have not run there. The rest
  need a C compiler and Linux headers, Linux's libseccomp, or the whole
  self-test, and are skipped where those are missing.
- **After the rebase.** An image built without a cache from the rebased branch
  gave the same counts: 112 passed, 0 failed, 0 inconclusive, 1 unsupported,
  and the CI judge accepted its attestation.

## Not in this change

The `WORKER_MODE` setting, worker entry points for unpacking and the analyzers,
shadow mode, the isolation field of the evidence record and any schema change
are I9b and later. Manifest parsing moves inside the worker boundary in I9b.
The store-listing lookup stays an outside lookup with its own boundary and
never runs in a worker.

**Verdict effect.** None. **Rollback.** A plain revert. Nothing is turned on.
