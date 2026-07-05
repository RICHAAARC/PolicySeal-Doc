# PolicySeal-Doc

PolicySeal-Doc is a lightweight Python prototype for policy-bound, field-level evidence integrity in high-trust documents.

Instead of only asking whether a whole file changed, PolicySeal-Doc verifies whether protected fields such as amounts, dates, account identifiers, table rows, seals, clauses, or audit notes remain consistent with a declared field policy.

Verification returns:

```text
pass | tampered | indeterminate
```

`indeterminate` is a safe-failure state for missing or insufficient evidence. It is not treated as a weak pass.

## Installation

Use Python 3.10 or newer.

```bash
git clone https://github.com/RICHAAARC/PolicySeal-Doc.git
cd PolicySeal-Doc
pip install -e .
```

The core package currently has no required third-party runtime dependencies.

## Quick Demo

```bash
python minimal_policyseal_demo.py
```

The demo builds a synthetic protected field, creates a policy-bound commitment bundle, signs the evidence envelope, and verifies three cases:

```json
{
  "complete_evidence_decision": "pass",
  "missing_evidence_decision": "indeterminate",
  "policy_tamper_decision": "tampered",
  "signature_envelope_valid": true
}
```

This is a compact usage example for the core API, not a benchmark.

## Project Layout

```text
main/
  core/        digests, commitments, Merkle roots, records, signature envelopes
  protocol/    field descriptors, policies, edit-chain records, verification states
  methods/     commitment builder, verifier, evidence fusion, PDF/render helpers
minimal_policyseal_demo.py
```