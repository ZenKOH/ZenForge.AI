# Second-pass v0.5 audit

Reviewed 10560d8d2a7ab34e71b24069d8ac909f494adaa2; frozen protocol and all prior records remain unchanged. Separate review by implementing assistant, not third-party audit.

A01 Git replacement objects could substitute a different tree for an approved object ID. Disable replacement refs in Git subprocesses.
A02 ASCII case-folded file or directory collisions can alias exports on case-insensitive filesystems; reject before export.
A03 Unbounded verifier file read and malformed allowlist; bound read and validate types before set conversion.
A04 A cleanup exception after candidate creation could return a rejected record with a candidate ID. Clear candidate field on failure (dangling objects may exist but are not approved).
A05 Reject subclassed runner objects in the public adapter. Trusted in-process Python code can still mutate internals; not a hostile-host boundary.
A06 Prior macOS Docker skips, real-agent runtime blockers, no v0.4 signed authority integration, and conventional baseline ties are preserved. No empirical productivity acceptance. Functional gate permits explicitly blocked unavailable model/runtime cases; only merge functional release if all applicable original tests pass, with empirical gates explicitly incomplete.
