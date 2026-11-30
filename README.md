# ZenForge.AI

**Agentic Development & Assurance Framework — v0.7 (experimental)**

Turn human intent into reviewable, evidence-backed work. ZenForge is a local, model-independent workflow coordinator and portable skill library, inspired by [obra/superpowers](https://github.com/obra/superpowers). It is not an autonomous coding agent or a safety certification system.

## v1.1 — Calibrated Decision Economics & Semantic Identifiability (research)

Finite robust constrained planning, pinned external CLAMBER and HumanEval prospective trials, signed evidence provenance. See [protocol](docs/v1.1-protocol.md). Not production ready.

## v1.0 — Non-Degenerate Evidence Economics & Justified Execution (research)

Exact finite evidence planning, independent open-loop comparison, semantic challenge and actual signed matched local-model execution. See [frozen protocol](docs/v1.0-protocol.md). Not production ready.

## v0.9 — Evidence Utility & Capability-Aware Governance

Frozen calibration/evaluation split, evidence utility, matched local model routing, signed selective acceptance. See [protocol](docs/v0.9-protocol.md).

## v0.8 — Productive Assurance & Counterfactual Verification

Frozen non-degenerate reviewer calibration, counterfactual Docker oracles, bounded matched repair across 0.5B/1.5B local coders. See [protocol](docs/v0.8-protocol.md) and [guide](docs/v0.8.md). No paid API or external effects.

## v0.7 — Adaptive Governance & Multi-Step Agent Evaluation

Bounded real local model repair, separate reviewer model, reconciled budget-to-patch evidence and adaptive review policy. Run `python -m zenforge.v7`. See [guide](docs/v0.7.md) and [frozen protocol](docs/v0.7-protocol.md). No paid API or actual Superpowers harness.

## v0.6 — Integrated Agent Governance & Real-World Evaluation

Opt-in signed manifest coding sink, persistent zero-paid-API model budget and optional real local CPU model benchmark. Run `python -m zenforge.v6 probe`. See [guide](docs/v0.6.md) and [frozen protocol](docs/v0.6-protocol.md). Actual Superpowers and independent model reviewer remain explicitly blocked unless available.

## v0.5 — Governed Coding Agents & Empirical Productivity

Opt-in local patch governance, detached worktree, independent restricted Docker verification and persistent task ledger. Run `python -m zenforge.v5 probe` or `python -m zenforge.v5 apply --help`. Real model comparisons are explicitly blocked unless an authorised runtime is available; deterministic fixture experiments are not agent productivity. See [guide](docs/v0.5.md) and [frozen protocol](docs/v0.5-protocol.md).

## v0.4 — Transactional Authority & Governed Agent Execution

Opt-in local witnessed authority and idempotent synthetic proposal sink. Install with `python -m pip install '.[authority]'`, then `python -m zenforge.v4 demo`. No external coding agent or repository changes. See [guide](docs/v0.4.md) and [frozen protocol](docs/v0.4-protocol.md).

## v0.3 — Authenticated Authority & Independent Trust

Opt-in experimental signed-command authority and witness API. Install with `python -m pip install '.[authority]'`, then `python -m zenforge.v3 demo` for an isolated local-receipt demonstration. No external execution. See [guide](docs/v0.3.md) and [frozen protocol](docs/v0.3-protocol.md).

## v0.2 — Evidence, Continuity & Execution Integrity

Opt in using `python -m zenforge.v2`. Revision-checked event replay, explicit dependencies, cascading revocation/reopening, frozen skill instructions and portable checkpointed evidence exports. Legacy v0.1 CLI remains supported; no automatic migration. See [v0.2 guide](docs/v0.2.md) and [frozen protocol](docs/v0.2-protocol.md).

## Legacy v0.1 quick start (Python 3.10+, no runtime dependencies)

Run from the repository root, or install with `python -m pip install .`.

```sh
python -m zenforge skills
python -m zenforge workflows
python -m zenforge init software-development "Build a small application"
```

Copy the run ID printed by init into the following commands. Replace RUN_ID, and create your own real evidence file (e.g. a reviewed specification).

```sh
python -m zenforge status RUN_ID
python -m zenforge prompt RUN_ID
python -m zenforge evidence RUN_ID brief reviewed-spec.md --stage intent --actor reviewer --result pass
python -m zenforge advance RUN_ID --stage intent --actor owner --approve
python -m zenforge history RUN_ID
```

The prompt command renders the current skill instructions for use in your preferred agent. Evidence registration stores a byte snapshot and SHA-256 digest. The coordinator rejects advancement unless every criterion in the current stage has a latest passing record with intact bytes and an explicit approval flag. Failed records remain in history. The workflow definition is frozen at run creation. Local state defaults to `.zenforge/state.sqlite3`; set `--db PATH` before the subcommand to override it.

## Included

- 20 original portable SKILL.md playbooks, with workflow routing.
- Four seven-stage workflows: software development, scientific research, strategic analysis, robotics assurance.
- SQLite transactional state, append-only-by-API evidence and approval history, content hashes, criterion-level pass/fail records.
- CLI for listing skills/workflows, creating runs, rendering instructions, recording evidence, approving advancement and inspecting history.
- Standard-library unit tests and GitHub Actions CI configuration.
- No network calls, automatic tool execution, model API keys, or automatic GitHub changes at runtime.

## Boundaries

Passing evidence is an operator assertion, not proof of truth. Actor labels and approval flags are not identity authentication or cryptographic signatures. The local database is not tamper-proof; hashes detect inconsistency, not malicious rewriting by an administrator. Reviewers must independently inspect artefacts. Do not register secrets or patient data; snapshots are stored unencrypted locally. No clinical or physical safety claim is made. Do not use for autonomous device control.

See [architecture](docs/architecture.md), [acceptance criteria](docs/acceptance.md), [security](SECURITY.md) and [roadmap](docs/roadmap.md).

## Tests

```sh
python -m unittest discover -s tests -v
```

## Provenance

Original implementation; architectural inspiration from Superpowers (MIT, Jesse Vincent). No upstream source copied. See [NOTICE](NOTICE.md). Licence for ZenForge itself is intentionally deferred to the owner; no open-source grant is implied by public visibility.
