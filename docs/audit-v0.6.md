# Second-pass adversarial audit

Reviewed 245e81212a43bd2434c736e98a72891f8d5aba45. All original protocol/results preserved. Separate review by implementing assistant, not independent third party.

A01 encoded artifact size was checked after base64 decoding; bound encoded input first.
A02 same-inode ledger/sink alias not rejected; reject hardlinks.
A03 budget allowed a completed inference with unknown output count and boolean elapsed time; require measured count for completion and numeric timing.
A04 verify signed result digest format. Actual budget reference remains an attestation, not independent reconciliation; v0.7 addresses this.
A05 v0.6 lock-held verification delays revocation; trusted sink/ledger, verifier, host and clock remain assumptions.
A06 actual 12-call local model run: all three workflows 2/4 accepted, 575/647/721 tokens, zero paid API. No superiority. Actual Superpowers, multi-tool agents and independent model reviewer remain blocked. Preserve all failures and raw records; no retuning.
A07 frozen protocol permits incomplete empirical comparison; conditional functional merge only after all applicable gates, including actual model replay, pass. Not full empirical acceptance.
