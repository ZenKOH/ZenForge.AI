# Second-pass v0.4 audit

Reviewed e7d765b09a54a6b69dc9c0c630047ac3b26f97b7. Original protocol, prior experiments and negative findings retained. Separate source review by implementing assistant, not third-party audit.

- A01: sink receipt signature was checked without checking the actual stored proposal bytes. Validate stored payload digest on lookup and repeated perform.
- A02: delivered job could return a historical acknowledgement even if the sink effect disappeared or was corrupted. Reconcile against the actual sink receipt on repeated dispatch; deny rather than repeat an effect.
- A03: malformed adapter envelope could raise uncontrolled exceptions. Validate envelope.
- A04: witness/sink rollback, direct trusted sink calls, unpublished evidence and stolen active key remain documented boundaries. No distributed guarantee.
- A05: full historical audit does not independently audit the external sink; repeated dispatch now checks the referenced effect, not all effects.
Original functional acceptance criteria unchanged. Require all CI environments and benchmarks to pass before merge.
