# Offline acceptance candidate — 2026-12-28

**Review branch only; not deployed, not approved for real-device testing, not a release.**

The original verified source commit was local-only:
`97506a8f2df9fb73c1d3a18cc4652b51ee034830`. Its Git tree was
`7e2b926ffd925148ced53c1f3003530d3ff88b35`. The remote main branch
at preparation was its ancestor `33d7f352c6f8b6635149d3e20f78fb65b9d5c50c`.
To publish without substituting main for the accepted base, the review branch
first records a snapshot commit with the identical verified local base tree;
its new commit SHA is deliberately not represented as the original local SHA.

The accepted tracked diff (before adding independent tests and companion files)
is SHA-256:
`5ce6fb0bd17c86b897ddecfa624ce8cedfc310fa8712f88f4a41620740e7aeef`.
The candidate includes the required ten companion source/fixture files, then
independent test-only additions in a separate commit. The final modifier gate
is a small change to HID key submission: recheck the lease before a new character
Down after an awaited modifier Down. Modifier Up remains cleanup; failed cleanup
retains the held-modifier recovery state. No change to the eleven-second deadline,
authentication, orientation, fresh-frame checks, or automatic tap replay.

## Test evidence (across two isolated environments)

| Suite | Local run | Follow-up in AF_UNIX-capable Linux |
|---|---:|---:|
| Keyboard boundary controls | 11/11 | Not rerun |
| Independent targeted cases | 16/16 | Not rerun |
| device unit tests | 205 passed, 4 AF_UNIX permission failures | 4/4 individually passed |
| paired TLS integration | 8/8 | Not rerun |
| daemon unit tests | 470 passed, 11 AF_UNIX permission failures | 11/11 individually passed |
| Lease registry and shared adapter | 300 + 300 simulated rounds | Not rerun |

All 15 initially blocked tests were individually executed with one test passed
and exit code zero in an AF_UNIX-capable Linux environment. These are combined
results, not a claim of a single uninterrupted all-green full suite. Separate
test-only fixtures are included so reviewers can reproduce the targeted cases.
The 300-round adapter simulation uses mock peers; no physical phone was controlled.
A previous full test binary cache reuse was detected via SHA and discarded;
valid results were obtained after forced rebuilding.

## Reviewer commands

Use an isolated non-root Linux environment capable of AF_UNIX listeners;
install the project's standard build/test dependencies. If switching checkouts,
clean the affected package build artifacts and verify the tested binary SHA.
With dependencies cached, run:

    cargo test -p ictl-device --locked --offline -- --test-threads=1
    cargo test -p ictl-daemon --locked --offline -- --test-threads=1
    cargo test -p ictl-device --locked --offline independent_ -- --nocapture --test-threads=1

During branch CI, the repository-wide environment-name lint rejected three HEVC
test-harness variables. Renamed those three test-only constants to the existing
ICTL_TEST_ convention; the production candidate tree remains unchanged.

The offline evidence does not prove physical delivery, physical speed, complete
in-flight media/WDA or cached probe wire timing, or remote device cleanup.
Before any release, review CI, then explicitly authorize separately staged
real-device verification: idle first tap, consecutive taps, correct fresh image,
and only then the agreed 20-round normal-network test. No production changes or
device access were made during this acceptance.
