# The package's bytes are hashed at intake (December 2026)

No verdict, rule, gate, table or coverage change. ScoringEngine stays `2.4.20`,
the decision version stays `2.3.0` and the bundle format stays `1`. No database
change.

## Before

A store download was hashed from the saved file, after it was written. The
package identity (file hash, payload hash, container, signer and signature
state) was read after the archive had been unpacked, by a step that never
fails a scan. An upload and a mirror download were first hashed there too.

## Change

- A package's bytes are hashed while they arrive (`core/intake.py`): a store
  download and a mirror download as they are written to disk, an upload as it
  is read from the request. Nothing is read back to make the hash.
- Before the package step opens anything, it claims that record. The saved
  file is hashed again and must still be the bytes that were received.
- The record is the scan's subject, the byte subject of ADR 0005 §4.1. It is
  set in the scan's state before the archive is opened, and a failed scan
  keeps it.
- Reading the container and checking the signature stay in
  `utils/artifact_identity.py`. What they return describes the subject and is
  recorded only when it is about the same bytes.
- The hash the decision is stored with (`facts.artifact_hash`) is taken from
  the intake record. For every package checked it is the value it was before.
- The record is kept under `intake`: in the scan's state, in the report file
  and in the scan history (`scan_records.result`), for a completed and for a
  failed scan. A capture made by `scripts/scoring/evidence_bundles.py` holds it
  too. A served report leaves it out, and the `scan_results` row does not hold
  it.
- An upload's subject in the scan history uses the intake hash.
- Nothing that decides reads the record.

## What the record holds

| Field | Value |
|---|---|
| `subject_id` | `sha256:` and the hash |
| `sha256` | SHA-256 of the bytes as received, in hex |
| `size_bytes` | how many bytes were received |
| `source` | `store`, `mirror`, `upload` or `local_file` |
| `host` | the host that served a download; empty for an upload or a local file |
| `hashed` | `on_arrival` when the bytes were hashed as they arrived, `at_rest` when the file was already on disk |

A `local_file` is a package scanned from a path, as the capture tool does.
Nobody saw it arrive, so it is hashed once, from the file, before it is opened.

## What fails now

A scan does not start on bytes it cannot name.

| Case | Before | Now |
|---|---|---|
| A download passes the size limit | the download fails; no file is kept | the same |
| A store download is cut off | the download fails; the part already written stayed in storage until the next download of that extension | the download fails; no file is kept |
| The saved package cannot be read | the scan fails when it is unpacked | the scan fails before anything opens it |
| The saved package is not the bytes that were received | the scan went on with the file as it was | the scan fails; the package is not opened |
| The container cannot be read after unpacking worked | the scan completes without a package identity | the scan completes; the intake record still names its bytes |

The fourth row is the one change in what a scan does. It needs the file to
change on disk between its arrival and the start of its scan.

## Verification

The frozen sets are the 96 saved packages and the 60 benign ones. One of the 60
has no decision to replay, which leaves 155 cases.

| Check | Result |
|---|---|
| Intake hash of the 156 packages against `shasum -a 256` | equal for all 156, hashed from the file and hashed in chunks as a download |
| Intake hash against the stored package identity | equal for all 155 that have one |
| Replay of the 155 frozen cases | every verdict the same: 127 NEEDS_REVIEW, 13 ALLOW, 15 BLOCK |
| The 156 packages scanned with the new code and with the old code, on the same recorded Semgrep output | the same verdict, deciding row and status for all 156, and the same content once the order in which code findings are merged is set aside; 106 are identical as captured; the only addition is `intake`. The one package that cannot be unpacked now carries the hash of its bytes |
| A stream that is cut off, or passes its limit | no file is left and nothing is remembered, for the store and for the mirror |
| The order of the package step, for an upload, a store download, a mirror download and the mirror as fallback | the bytes are named first; the archive is opened and the container read after |
| The archive opener fails | the scan fails and still carries the complete hash |
| A package that cannot be named, or that changed after it arrived | the scan fails; nothing opens the package |
| An upload through the API | the record is in the report file and in the scan history, where one query reads it; a failed scan keeps it; the report and batch routes do not serve it |
| Test suite | 2,654 pass, 53 of them new; no test reaches a host it did not reach before |

## Not in this change

- No database column or table is added. The record is stored inside the scan
  result that the history already keeps.
- The order of sources is unchanged: which scans use the store and which use
  the mirror is as it was.
- A signature that does not verify still does not fail a scan or change a
  verdict.
- The record names no analyzer version or rule set, and no file inside the
  package. Those belong to the evidence record of ADR 0005 §4.
- The record of bytes received and not yet claimed lives in the API process. A
  scan that does not find one names the package from the saved file.
