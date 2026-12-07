# An encoder is not a send, and a beacon needs a network call (December 2026)

ScoringEngine `2.4.15`.

## What was wrong

PURPOSE_MISMATCH blocks when a secret or key-press read sits next to a "send".
Three rules counted as the send without sending anything:

- `periodic_beacon` matched every `setInterval` with a function, network call or
  not.
- `base64_encoded_data` matches `btoa` / `atob`.
- `image_steganography` matches canvas `getImageData` / `toDataURL` / `toBlob`.

In the trial that read every packaged script, one benign package was blocked as
"captures keystrokes and transmits them" for an Escape-key handler 391
characters from a QR code drawn with `toDataURL`.

The regex fallback for external API calls also recorded no position, so it
paired with any read in the package regardless of distance.

## Change

- `periodic_beacon` now matches a network call (`fetch`, `sendBeacon`,
  `.send()`, `new WebSocket`, `$.ajax`, `$.post`) inside a `setInterval`
  callback. The match is the call itself.
- `base64_encoded_data` and `image_steganography` no longer complete a
  read-and-send block. They are still findings and still count in the score.
  When they are the only "send", the credentialed or external send, if there is
  one, is used for the pairing instead.
- The fallback finding records its character range.

## Verdict diff, offline

| Set | BLOCK | NEEDS_REVIEW | ALLOW |
|---|---|---|---|
| Benign, 60 | 0 → 0 | 59 → 59 | 0 → 0 |
| Saved cohort, 96 | 16 → 16 | 75 → 75 | 5 → 5 |

No verdict changed. Scores rose on 14 cohort packages (at most +7) and 6 benign
packages (at most +8), where a timer without a network call is no longer a
finding. The keylogger and credential fixtures still block.

## Limit

A timer that calls a named function (`setInterval(send, 5000)`) is not matched;
it was not matched before either. A read whose only neighbour is an encoder is
reviewed, not blocked.
