# Semgrep is started with a fixed environment (December 2026)

No verdict, rule, gate, table or coverage change. ScoringEngine stays `2.4.20`,
the decision version stays `2.3.0` and the bundle format stays `1`.

## Before

Semgrep was started without an environment of its own, so it inherited every
variable of the API process.

## Change

- Semgrep is started with a fixed list and nothing else
  (`semgrep_environment` in `core/analyzers/sast.py`). Both places that start
  it use the list: the version check and the scan.
- An account without a usable home gets a private folder under the temp
  folder, made once for the process and removed when it exits.

| Variable | Value |
|---|---|
| `PATH` | the API's, or the system default when the API has none |
| `HOME` | the API's when it is a folder the account can write to, else the private folder |
| `TMPDIR`, `TMP`, `TEMP` | the API's, when set |
| `LANG`, `LC_ALL`, `LC_CTYPE` | the API's, when set |
| `SEMGREP_SEND_METRICS` | always `off` |
| `SEMGREP_ENABLE_VERSION_CHECK` | always `false` |

On Windows the list also passes what a program needs to start there:
`SYSTEMROOT`, `SYSTEMDRIVE`, `USERPROFILE`, `PATHEXT` and `COMSPEC`.

`SEMGREP_BIN` still chooses which executable is started. It is read by the
API and is not passed on.

## Verification

The frozen sets are the 96 saved packages and the 60 benign ones. One of the 60
has no decision to replay, which leaves 155 cases.

| Check | Result |
|---|---|
| A marker and made-up keys set in the API's environment | none of them reaches the program started as Semgrep, for the version check, a batch scan and a single-file scan |
| The same check inside the API image | the started program sees 6 variables where it saw all of the API's before |
| The real Semgrep on a sample file, with a usable home, a missing home and no home | the same findings each time, on the host and inside the API image |
| The 156 packages scanned with the new code and the real Semgrep, against the same scan with the old code | the same verdict for all 156, and identical findings in every file both scans finished: 6,242 files in 144 packages, and 2,769 files in the other 12 and one rechecked package, which were scanned again one run at a time |
| 20 of the packages scanned inside the API image, new code against old code | the same verdict, deciding row and status for all 20, and identical findings in all 1,019 files both scans finished |
| Replay of the 155 frozen cases | every verdict the same: 127 NEEDS_REVIEW, 13 ALLOW, 15 BLOCK |
| Test suite | 2,612 pass, 11 of them new; no test reaches a host it did not reach before |

Two scans of the same package do not always finish the same files inside
Semgrep's per-file time limit, with or without this change, so findings are
compared file by file over the files both scans finished. In the first scan of
the 156, one package's deciding row differed (same verdict) because one file
was not finished in that run. Scanned again with the old code, the new code and
the old code once more, its three results are the same.

The image checks used a local build of the repository's Dockerfile with this
change's source mounted over the image's.

## Not in this change

- This change is about the environment only. Running the scanner in a
  process of its own with tighter limits is separate work.
- The rules, the targets and the arguments Semgrep is given are unchanged.
- The image is unchanged. It already gives its account a home.
