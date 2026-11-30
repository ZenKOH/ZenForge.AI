# Second-pass audit
Reviewed 795f6f2bc4812e472c4d921449fdc100028e94b3. Separate review by implementing assistant, not a third party.
- A01: a failed/timeout first inference could permit second reservation at the ledger API, contrary to protocol. Require completed first inference.
- A02: independent ledger read did not check relational prerequisites or exact reserved cap. Revalidate both; deleting a prerequisite now denies consumption. Trusted store rollback/deletion of all records remains outside guarantees.
- A03: exceptional post-acceptance integrity check could leave accepted=True in a failed benchmark row. Clear on exception.
- A04: zero-success experiment is a floor effect: 18 identical-within-task proposals, no successful repair, ten REJECT verdicts, no positive reviewer control; not evidence of reviewer sensitivity or adaptive reliability. Replay unchanged prompts, models, tasks and policy; preserve raw results.
- A05: feedback differs by arm, no isolated causal factorial estimate; instruction-conflict effect not identifiable. External repository/Superpowers/human review still blocked; local budget ledger trusted. No full session-resumption claim.
- A06: functional acceptance is separate from model success under frozen protocol; model success explicitly not required. Conditional functional merge only after verified CI and actual replay.
