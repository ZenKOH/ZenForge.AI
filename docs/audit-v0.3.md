# Second-pass v0.3 audit

Reviewed 99c564bd571d3759961fedb840d26fdc580eb79e; previous results and negative tests remain intact. Separate review by implementing assistant, not third-party audit.
- A01 malformed signed grant/intent identifiers could raise TypeError instead of GateError. Validate canonical identifiers before map lookup.
- A02 malformed witness anchor and adapter envelope could raise KeyError rather than a controlled denial. Validate shapes.
- A03 path equality did not catch hardlinked service/witness DB alias; reject same inode. This does not establish administrative independence.
- A04 unanchored revocation and execution rollback are original negative findings, not silently fixed in v0.3. v0.4 must change the commit boundary.
- A05 valid stolen key remains indistinguishable; rotation mitigates only after detection. Time is trusted service sampling, not a distributed effect guarantee.
- A06 conventional methods matched decisions; full replay costly. No superiority, production security or actual agent integration.
Original protocol unchanged. Require all CI jobs and original benchmarks to pass before merge.
