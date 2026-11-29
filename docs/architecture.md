# Architecture

The registry loads local JSON workflow definitions and Markdown skills. Engine.start freezes the workflow definition as JSON in SQLite. A run advances monotonically through stages. Evidence is tied to run, stage and criterion. Each record stores a byte snapshot and hash. The latest record determines the criterion status; a later passing correction retains earlier failures. An explicit actor-labelled approval records the exact accepted evidence IDs. BEGIN IMMEDIATE serialises evidence insertion and advancement, and a caller-supplied stage identifier rejects stale operations.

The CLI renders skill prompts for human-assisted agent use. It deliberately does not invoke models, execute shell commands, deploy, or merge branches. This reduces the initial trust surface. Skills themselves are read at prompt time and are not frozen; version them through Git.

Future work: authenticated approvals, external hash anchoring, evidence export, revocation/reopening, adapter compatibility and independently measured outcomes. Completed stages cannot currently be reopened; start a new run to reassess.
