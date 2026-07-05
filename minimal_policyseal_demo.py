"""Minimal PolicySeal-Doc core demonstration.

The demo uses synthetic in-memory values and a mock demo key. It prints one
supported field decision, one policy-tamper decision, and one missing-evidence
decision.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from main.core.digest import build_stable_digest
from main.core.signature_envelope import build_signature_envelope, verify_signature_envelope
from main.methods.field_commitment_builder import build_commitment_bundle
from main.methods.verifier import aggregate_verification_decision, verify_commitment_bundle
from main.protocol.fields import FieldBoundingBox, FieldDescriptor
from main.protocol.policies import FieldPolicy
from main.protocol.verification import FieldVerificationResult, VerificationDecision


def build_demo_field() -> FieldDescriptor:
    return FieldDescriptor(
        document_id="demo_document",
        document_version="v1",
        page_id="page_1",
        field_id="amount_total",
        field_type="amount",
        field_bbox=FieldBoundingBox(10.0, 20.0, 110.0, 40.0),
        canonical_value_digest=build_stable_digest({"normalized_amount": "100.00", "currency": "USD"}),
        policy_id="amount_policy_v1",
    )


def build_demo_policy(*, allow_rewrite: bool = False) -> FieldPolicy:
    transforms = ("format_normalization", "value_rewrite") if allow_rewrite else ("format_normalization",)
    return FieldPolicy(
        policy_id="amount_policy_v1",
        field_type="amount",
        allowed_transforms=transforms,
        allowed_editors=("auditor_1",),
        canonicalization_rule="amount_decimal_currency",
        sensitivity_level="high",
        version_rule="same_document_version",
    )


def main() -> None:
    key = b"demo-only-policyseal-key"
    field = build_demo_field()
    policy = build_demo_policy()
    bundle = build_commitment_bundle(key, (field,), (policy,))
    envelope = build_signature_envelope(key, key_id="demo_key", signed_payload=bundle.to_dict())

    pass_results = verify_commitment_bundle(key, (field,), (policy,), bundle)
    tampered_results = verify_commitment_bundle(key, (field,), (build_demo_policy(allow_rewrite=True),), bundle)
    missing_evidence = FieldVerificationResult(
        field_id="amount_total",
        decision=VerificationDecision.INDETERMINATE,
        verification_reason="required_merkle_proof_missing",
        extraction_confidence=0.0,
    )

    output = {
        "signature_envelope_valid": verify_signature_envelope(key, envelope, signed_payload=bundle.to_dict()),
        "complete_evidence_decision": aggregate_verification_decision(pass_results).value,
        "policy_tamper_decision": aggregate_verification_decision(tampered_results).value,
        "missing_evidence_decision": aggregate_verification_decision((missing_evidence,)).value,
        "merkle_root_digest": bundle.merkle_root,
    }
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
