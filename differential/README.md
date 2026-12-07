# The detectors against the C libinjection

Development only. `@detectSQLi` and `@detectXSS` call `libinjectionrs`, a Rust
translation of libinjection. This directory links the C library the translation
follows, libinjection 4.0.3 (it was made from `85e252a` and ported forward), and
compares the two, value by value: the SQL-injection verdict, the fingerprint and the
XSS verdict. The engine itself has no C and no `unsafe`; this crate
is not a dependency of anything.

```
differential/fetch.sh        # the C library, by commit, sha256 checked, into libinjection-c/ (not committed)
cd differential
cargo test --release -- --nocapture                    # the C library's own samples
DIFFERENTIAL_YAML_DIRS=<crs>/tests/regression/tests:<gotestwaf>/testcases \
CRS_DIR=<crs> cargo test --release -- --nocapture      # plus those corpora, and what the misses cost behind the CRS
cargo +nightly fuzz run differential -- -max_total_time=600 -max_len=128
```

`../gate.sh` runs the comparison when `libinjection-c/` is there and says so when it
is not. It needs a C compiler.

The test fails on a disagreement that has none of the causes below; the fuzz target
crashes on one. The fuzz target compares the bytes as they are, so values that are not
UTF-8 (a 0xFF byte) are compared too; the corpora are text. With `DIFFERENTIAL_COLLECT=<dir>` the fuzz target writes disagreements
to files and goes on, and `DIFFERENTIAL_RAW_DIRS=<dir> cargo test` lists them by kind.

## What it found, and what is left

The first comparison was of `libinjectionrs` 0.1.1 as published, against libinjection
`85e252a`, on 531,480 values (the C library's samples, the OWASP CRS 4.30 regression
tests, GoTestWAF 0.5.10's cases; each as written, URL-decoded and cut at `?&=`), of
which the C library calls 132,933 SQL injection and 115,159 XSS. 2,174 disagreed, and
387 of the values the translation missed passed the CRS at paranoia 1 as a query
argument. Two causes were misses of the translation and are fixed in the project's
fork of it (<https://github.com/marcsvll/libinjectionrs>, 0.2.0), which the engine
builds since 0.10.0:

| Fixed | Values | Smallest case | What was wrong |
|---|---|---|---|
| Three-word keywords | 2,152 | `1 IN BOOLEAN MODE) AND 1` | The keyword table has entries such as `IN BOOLEAN`, `LOCK IN`, `CREATE OR`, typed as plain words, so that `IN BOOLEAN MODE`, `LOCK IN SHARE MODE`, `CREATE OR REPLACE` can be assembled word by word. C merges two words when the pair is in the table; the translation merged only when the pair's type was not "plain word", so those keywords never formed. |
| `INTO` compared with its case | 8 | `1 into outfile 'a'` | A two-token fingerprint is let through unless it is `INTO OUTFILE` or `INTO DUMPFILE`. C compares `INTO` without case; the translation used `starts_with(b"INTO")`. |

With the fork, 14 of the 531,480 values disagreed, all for C's comparison of
event-handler names as a prefix, and none of them passed the CRS.

### Libinjection 4.0.3

The comparison moved from `85e252a` to libinjection 4.0.3 with `libinjectionrs` 0.4.0
(engine 0.17.0), which ports what changed a verdict in C in between:

| Ported | Smallest case | What changed |
|---|---|---|
| A URL scheme split by TAB, LF or CR (4.0.3, GHSA-r97g-xfh2-h3jj; port 0.3.0) | `<a href="ja&#9;vascript:x">` | Browsers strip TAB, LF and CR anywhere in a URL; C skipped LF alone when comparing the scheme. |
| `1.e` is no token (4.0.0) | `1' or 1.e(1)--` | MySQL ignores a number with an `e` and no exponent; it was a bareword, which hid the injection. |
| `LIKE` after an operand is the operator (4.0.1, #94) | `1 LIKE (SELECT 1)` | Fingerprints only. |
| MySQL charset introducers (4.0.2, #101) | `' or _gb18030'1'='1` | `_utf8mb4`, `_gb18030` and six more are SQL types. |
| A 0xFF byte is not the end of the input (4.0.1, #93) | `<a \xff onerror=alert(1)>` | C read it as the end where char is signed, and the translation copied that. |
| Event-handler names (2025 lists) and C's bounded prefix comparison | `<img onerrorx=a>` | 432 names; an event name that starts the attribute's counts, compared over the shorter length, which ends C's over-read. |

On 531,945 values (the C library's samples, now 4.0.3's, the CRS 4.30 regression tests
and GoTestWAF 0.5.10's cases) no value disagrees but for the causes below, and the
C library reports none that the engine does not.

What following 4.0.3 changes against the port before it (C `85e252a` plus the advisory's
fix), on the same values: SQL injection reported for 301 more and 68 fewer, XSS for 185
more and none fewer, 3 fingerprints different. The 68 are browser-test XSS payloads still
percent-encoded (`%3Cscript%3E...`) that the old tokenizer happened to read as SQL; their
decoded forms, which is what the CRS hands the operator after `t:urlDecodeUni`, are values
of their own here. `1.e` being no token also lets through inputs that only read as SQL
with it: `1'||1.e#` and `x' or 1.eunion select 1--` (a syntax error in MySQL, which
ignores `1.e`) are no longer reported by `@detectSQLi`, and the CRS blocks them at
paranoia 2, not 1; `-1 union select 1.e,2--`, a valid UNION where `1.e` reads as `1.`
with an alias (PostgreSQL up to 14), is still blocked at paranoia 1 (942190, 942360,
942560).

## Known causes that stay

`src/lib.rs` (`known_cause`) recognizes each by what triggers it, which is broader
than the difference itself: a new disagreement in a value that also has a trigger is
not seen.

| Cause | Which side | Smallest case | What happens |
|---|---|---|---|
| `sp_password` compared without its case | the engine reports SQL injection, C does not or with another fingerprint | `sP_password#` | A fingerprint that ends in a comment is SQL injection when the input contains `sp_password`. C looks for it in lower case only; the engine ignores case. Where C does not find it, it goes on to the next quote context and may report another fingerprint (`sp_passworDb#'/*`: the engine `nc`, C `sc`). Seen under fuzz only. |
| A NUL inside the value | not analysed | `$\0+@` | A disagreement in a value with a NUL counts as this cause only when the two agree on the value without its NULs. The CRS applies `t:removeNulls` before both operators (941100, 941101, 942100, 942101), so that is the value that reaches them. Seen under fuzz only. |

After these causes, fuzz runs of about 2 million inputs each found no other
disagreement. That is not exhaustive.
