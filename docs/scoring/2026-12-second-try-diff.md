# A file that a rule ran out of time on is read a second time (December 2026)

No scoring, rule, gate or table change. ScoringEngine stays `2.4.20`, the
decision version stays `2.10.0` and the inventory version stays `7`.

## Change

- After each of the two Semgrep runs of a scan, first for the code rules and then
  for the data-flow rules, every file that a rule ran out of time on is read once
  more, in a Semgrep run of its own.
- The second try gives each rule 30 seconds, and it goes on when rules run out of
  time. It has a memory limit of 3,000 MB, which `scanning.second_try_memory_mb` in
  `config/sast_config.json` sets. A file that needs more adds nothing.
- What it finds is added to the report. The file still counts as not finished, so
  the coverage of a scan stays as it was.
- All second tries of a scan together may add 30 seconds to it. Two files are read
  at the same time, the smallest first. `scanning.second_try_seconds` sets another
  number, and `0` turns them off.
- A second try that fails, or that is still running when the time is up, adds
  nothing.
- `rule_timeouts` records how many files had a second try, and how many of these
  were read to the end.

## After

One live run over 139 saved packages, on a computer with eight cores and without a
network. Each scan was timed without and with its second tries. The saved scans
were then decided with the answers of this run.

| | Without second tries | With second tries |
|---|---:|---:|
| Scan time, all packages | 1,608 s | 2,511 s |
| Scan time, middle package | 5.3 s | 5.3 s |
| Longest scan | 138 s | 168 s |

- **Time.** 41 packages have a second try, and their scans take up to 30 seconds
  longer. The other 98 take as long as before.
- **Memory.** The memory limit stopped no second try. The largest one that ended
  needed 1,700 MB.
- **Verdicts.** All 264 saved scans keep theirs. The 63 crafted test packages,
  scanned with both, keep theirs.
- **Levels.** A level goes up in 13 scans and down in none. Two live runs differ in
  10 scans without second tries and in 3 with them.

## Limits

- The time limit is for one scan. The API can run several scans at the same time,
  and each of them has its own.
- A file that a second try read to the end still counts as not finished.
