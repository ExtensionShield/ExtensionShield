# A file that a rule ran out of time on is read a second time (December 2026)

No scoring, rule, gate or table change. ScoringEngine stays `2.4.20`, the
decision version stays `2.10.0` and the inventory version stays `7`.

## Change

- After each of the two Semgrep runs of a scan, first for the code rules and then
  for the data-flow rules, every file that a rule ran out of time on is read once
  more, in a Semgrep run of its own.
- The second try gives each rule 30 seconds, and it goes on when rules run out of
  time. It has a memory limit of 1,000 MB. A file that needs more adds nothing.
- What it finds is added to the report. The file still counts as not finished, so
  the coverage of a scan stays as it was.
- All second tries of a scan together may add 30 seconds to it. Two files are read
  at the same time, the smallest first. `scanning.second_try_seconds` in
  `config/sast_config.json` sets another number, and `0` turns them off.
- A second try that fails, or that is still running when the time is up, adds
  nothing.
- `rule_timeouts` records how many files had a second try, and how many of these
  were read to the end.

## After

One live run over 139 saved packages, on a computer with eight cores and without a
network. Each scan was timed without and with its second tries. The saved scans
were then decided with the answers of this run. The run was made before the second
tries had a memory limit, which can only end them earlier.

| | Without second tries | With second tries |
|---|---:|---:|
| Scan time, all packages | 1,907 s | 2,913 s |
| Scan time, middle package | 4.8 s | 4.8 s |
| Longest scan | 145 s | 175 s |

- **Time.** 47 packages have a second try, and their scans take up to 31 seconds
  longer. The other 92 take as long as before.
- **Verdicts.** All 264 saved scans keep theirs. The 63 crafted test packages,
  scanned with both, keep theirs.
- **Levels.** A level goes up in 16 scans and down in none. Two live runs of the
  same code differ in 9 scans.

## Limits

- The time limit is for one scan. The API can run several scans at the same time,
  and each of them has its own.
- A file that a second try read to the end still counts as not finished.
