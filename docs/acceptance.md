# v0.1 acceptance criteria

Acceptance is limited to these functional properties, not scientific novelty or production assurance.

1. All bundled workflows validate, and every referenced skill resolves.
2. The CLI can start and inspect a persistent run and render its current prompt.
3. Missing, failed, corrupt, wrong-stage and wrong-criterion evidence blocks approval.
4. Explicit approval and nonempty actor label are required.
5. A later passing record can resolve a failed criterion without deleting the failure.
6. A passing approval records the exact evidence IDs and advances exactly one stage.
7. Repeated/stale approval is rejected; completion prevents new evidence/advancement.
8. Separate runs remain isolated; definitions are frozen at creation.
9. Evidence file snapshots survive changes to the source file.
10. Unit tests execute in CI and failures block release review by policy (branch protection must be configured separately).

No acceptance claim is made until actual test results are inspected. Agent efficacy is not tested by these unit tests.
