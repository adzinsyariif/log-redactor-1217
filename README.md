# log-redactor-1217

[![make.fun bounty](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/adzinsyariif/log-redactor-1217/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/adzinsyariif/log-redactor-1217/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Entry for the make.fun bounty "Fastest Log Secret Redactor: Mask PII & Keys".

`main.ts` (plain JavaScript, run as `node main.ts`) reads the log file in
`/input/<id>.in` and writes the sanitized text to `/output/<id>.out`,
replacing, in this exact order:

1. API tokens `(sk|pk|mfk)_[A-Za-z0-9_-]{12,}` with `[KEY]`
2. Email addresses with `[EMAIL]`
3. 16-digit card sequences with `[CARD]`

Every other byte is left untouched.

## Why it is fast

The obvious implementation — three global regex replaces over the decoded
text — spends most of its time in the email pattern, which retries its
local part at every word in the log. This entry instead:

- Works on the input as latin1 (one byte per char). The input is valid
  UTF-8 and everything the patterns can match is ASCII, so non-ASCII
  bytes pass through unchanged and word boundaries behave exactly as in
  the JavaScript regexes.
- Finds keys by scanning for `k_` with `indexOf` and checking the prefix
  and tail run directly.
- Finds emails by visiting each `@` once: the local part is the run of
  allowed chars before it, and the match ends at the last dot in the
  domain run that still has two letters after it — the same landing
  spot the greedy regex backtracks to.
- Keeps a regex only for cards, written out group by group.

On the 1.8 MB practice log the masking pipeline runs in roughly 6 ms
in-process, versus about 90 ms for the three-regex version, with
byte-identical output (verified against all kit examples and a
300-case fuzz against the reference regexes).

With no `/input` directory present, the program falls back to reading
stdin and writing stdout, which is how the public sample check runs.
