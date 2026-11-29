# Second-pass adversarial source review

Reviewed 041abcab53024af47d139944badcd6226e5eeb15; prior successful CI and benchmark records remain unchanged. This is a separate review pass by the implementing assistant, not third-party independence.

A01: JSON parser silently accepted duplicate object keys and nonfinite constants, creating ambiguous external records. Reject them at CLI and DB boundaries.
A02: Custom definitions silently ignored mismatched id and unknown top-level fields. Fail closed.
A03: Evidence path was checked before opening, leaving a race to a FIFO or nonregular file. Open nonblocking then inspect descriptor. Symlinks to regular files still allowed; not a sandbox.
A04: CLI accepted a checkpoint with init and ignored it; reject that combination. Verify schema requires exact integer.
A05: Previously documented whole-history rewrite without external checkpoint, actor impersonation, and full replay costs persist; v0.3 addresses authority separately.
A06: Read-side checkpoint proves only anchored prefix; no automatic trusted latest-head discovery. Explicit limitation.
A07: Baselines match decision behavior; no superiority. Preserve the 38-case and 31-operation results.

Published v0.2 protocol is unchanged. Re-run all tests and both benchmarks before merging; inspect actual logs. No red-before-green assertion.
