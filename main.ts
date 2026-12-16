// Fastest log secret redactor: mask API keys, emails, then card numbers,
// in that order, leaving every other byte untouched.
//
// The input is valid UTF-8 and every character the three patterns can
// match is ASCII, so the text is handled as latin1: one byte per char,
// non-ASCII bytes pass through unchanged, and word-boundary behaviour
// matches the JavaScript regexes (a word char is [A-Za-z0-9_] either way).
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Character classes for the email pattern, as lookup tables.
const LOCAL = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN = new Uint8Array(256); // [A-Za-z0-9.-]
const LETTER = new Uint8Array(256); // [A-Za-z]
for (let c = 48; c <= 57; c++) LOCAL[c] = DOMAIN[c] = 1;
for (let c = 65; c <= 90; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1;
for (let c = 97; c <= 122; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1;
for (const ch of '._%+-') LOCAL[ch.charCodeAt(0)] = 1;
for (const ch of '.-') DOMAIN[ch.charCodeAt(0)] = 1;
const KEYCH = new Uint8Array(256); // [A-Za-z0-9_-]
for (let c = 0; c < 256; c++) KEYCH[c] = LETTER[c];
for (let c = 48; c <= 57; c++) KEYCH[c] = 1;
KEYCH[95] = KEYCH[45] = 1; // _ and -

// Email pass, equivalent to replacing
// /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g with '[EMAIL]'.
// That regex backtracks badly on ordinary log words (it retries the
// local part at every position), so instead each '@' is visited once:
// the local part is the run of LOCAL chars right before it, and the
// domain match ends at the last dot in the DOMAIN run that still has
// two letters after it, exactly where the greedy regex lands.
function maskEmails(s) {
  const n = s.length;
  let out = '';
  let lastEnd = 0;
  let pos = 0;
  let found = false;
  for (;;) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    let start = at;
    while (start > lastEnd && LOCAL[s.charCodeAt(start - 1)]) start--;
    if (start === at) { pos = at + 1; continue; }
    let runEnd = at + 1;
    while (runEnd < n && DOMAIN[s.charCodeAt(runEnd)]) runEnd++;
    let dot = -1;
    for (let i = runEnd - 1; i >= at + 2; i--) {
      if (s.charCodeAt(i) === 46 && i + 2 < n &&
          LETTER[s.charCodeAt(i + 1)] && LETTER[s.charCodeAt(i + 2)]) {
        dot = i;
        break;
      }
    }
    if (dot < 0) { pos = at + 1; continue; }
    let end = dot + 1;
    while (end < n && LETTER[s.charCodeAt(end)]) end++;
    out += s.slice(lastEnd, start) + '[EMAIL]';
    found = true;
    lastEnd = end;
    pos = end;
  }
  return found ? out + s.slice(lastEnd) : s;
}

// Key pass, equivalent to replacing /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g
// with '[KEY]'. Every match contains 'k_', so candidates come from
// indexOf; the prefix is the one or two chars before it, and the tail
// is the run of KEYCH chars after it, taken whole when it reaches 12.
function maskKeys(s) {
  const n = s.length;
  let out = '';
  let lastEnd = 0;
  let pos = 0;
  let found = false;
  for (;;) {
    const p = s.indexOf('k_', pos);
    if (p < 0) break;
    const prev = p > 0 ? s.charCodeAt(p - 1) : 0;
    let start = -1;
    if (prev === 115 || prev === 112) start = p - 1; // sk_ or pk_
    else if (prev === 102 && p > 1 && s.charCodeAt(p - 2) === 109) start = p - 2; // mfk_
    if (start < lastEnd) { pos = p + 2; continue; }
    let end = p + 2;
    while (end < n && KEYCH[s.charCodeAt(end)]) end++;
    if (end - p < 14) { pos = p + 2; continue; } // fewer than 12 tail chars
    out += s.slice(lastEnd, start) + '[KEY]';
    found = true;
    lastEnd = end;
    pos = end;
  }
  return found ? out + s.slice(lastEnd) : s;
}

function redact(buf) {
  const text = maskKeys(buf.toString('latin1'));
  // Card pass: /\b(?:\d{4}[- ]?){3}\d{4}\b/ written out group by group,
  // which the regex engine runs faster than the counted repetition.
  const masked = maskEmails(text)
    .replace(/\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g, '[CARD]');
  return Buffer.from(masked, 'latin1');
}

let names = [];
try {
  names = readdirSync('/input').filter((name) => name.endsWith('.in'));
} catch {
  names = [];
}
if (names.length === 0) {
  // No grader input mounted: fall back to stdin -> stdout (sample check).
  process.stdout.write(redact(readFileSync(0)));
} else {
  for (const name of names) {
    const out = '/output/' + name.slice(0, -3) + '.out';
    writeFileSync(out, redact(readFileSync('/input/' + name)));
  }
}
