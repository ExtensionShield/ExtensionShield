# A scan reads at most as many files at once as it has cores (December 2026)

No scoring, rule, gate or table change. ScoringEngine stays `2.4.20`, the
decision version stays `2.9.0` and the inventory version stays `7`.

## Before

A scan with more than four scripts starts four Semgrep runs side by side, for
the bundled rules and then for the data-flow rules. How many files a run reads
at the same time was left to Semgrep, which counts the cores for each run. Four
runs on eight cores read up to 28 files at once.

## Change

- All runs of a scan share the cores. On eight cores, four runs read two files
  each at the same time. On four to seven cores they read one file each. On two
  cores, two runs read one file each, and the others wait.
- `scanning.semgrep_jobs` in `config/sast_config.json` is the number of files
  a scan reads at the same time at most. `0`, the default, takes the cores the
  scan may use.
- `utils/cores.py` counts them: the cores the process may run on, or fewer when
  its container has a limit. It reads the limits of version 1 and version 2
  control groups and takes the smallest, rounded down, at least one.
- The start script of the API prints the number of cores it counted.

The files a run is given, the rules, and the time a rule and a run may take stay
the same.

## After

One live run over 139 saved packages, the old and the new code in turns, on a
computer with eight cores and without a network. The saved scans were then
decided with the answers of this run. The run was made before the modules of a
bundle counted as separate files. Reading them takes about 0.2 seconds for a
package at most.

| | Before | After |
|---|---:|---:|
| Scan time, all packages | 1,398 s | 1,562 s |
| Scan time, middle package | 5.1 s | 5.0 s |
| Longest scan | 102 s | 112 s |

- **Files newly finished.** 446 times a run finished a file that had run out of
  time before, and 8 times it was the other way round.
- **Time.** Packages without such a file take as long as before. The others take
  longer, because more of their code is read.
- **Verdicts.** All 264 saved scans keep theirs. The 63 crafted test packages,
  scanned with both, keep theirs.
- **Levels.** Security goes up in 10 scans and down in 1. Governance goes down
  in 2. Two runs of the old code differ in 15 scans.
- **Containers.** With a limit of four cores, on a computer that reports eight,
  the scan counts four.

## Limits

- The count is for one scan. The API can run several scans at the same time, and
  each of them counts all cores.
- Where no limit can be read, the scan takes the number of cores that the system
  reports. `semgrep_jobs` sets another number.
