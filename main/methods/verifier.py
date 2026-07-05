"""提供文档级验证结果聚合逻辑。"""

from __future__ import annotations

from main.methods.field_commitment_builder import CommitmentBundle, build_commitment_bundle
from main.methods.evidence_fusion import FieldEvidenceBundle, fuse_document_evidence
from main.protocol.fields import FieldDescriptor
from main.protocol.policies import FieldPolicy
from main.protocol.verification import FieldVerificationResult, VerificationDecision


def aggregate_verification_decision(results: tuple[FieldVerificationResult, ...]) -> VerificationDecision:
    """将字段级结果聚合为文档级结果, 保证 indeterminate 不会被误判为 pass。"""
    if not results:
        return VerificationDecision.INDETERMINATE
    decisions = {result.decision for result in results}
    if VerificationDecision.TAMPERED in decisions:
        return VerificationDecision.TAMPERED
    if VerificationDecision.INDETERMINATE in decisions:
        return VerificationDecision.INDETERMINATE
    return VerificationDecision.PASS


def verify_commitment_bundle(
    key: bytes,
    fields: tuple[FieldDescriptor, ...],
    policies: tuple[FieldPolicy, ...],
    expected_bundle: CommitmentBundle,
) -> tuple[FieldVerificationResult, ...]:
    """复验字段承诺和 Merkle root, 缺证据时进入 indeterminate。"""
    if not fields or not expected_bundle.commitments:
        return (
            FieldVerificationResult(
                field_id="document",
                decision=VerificationDecision.INDETERMINATE,
                verification_reason="missing_commitment_evidence",
                extraction_confidence=0.0,
            ),
        )
    actual_bundle = build_commitment_bundle(key, fields, policies)
    expected_by_field = {commitment.field_id: commitment for commitment in expected_bundle.commitments}
    actual_by_field = {commitment.field_id: commitment for commitment in actual_bundle.commitments}
    results: list[FieldVerificationResult] = []
    for field in fields:
        expected = expected_by_field.get(field.field_id)
        actual = actual_by_field.get(field.field_id)
        if expected is None or actual is None:
            decision = VerificationDecision.INDETERMINATE
            reason = "missing_field_commitment"
        elif expected.commitment_digest != actual.commitment_digest:
            decision = VerificationDecision.TAMPERED
            reason = "field_commitment_mismatch"
        elif expected_bundle.merkle_root != actual_bundle.merkle_root:
            decision = VerificationDecision.TAMPERED
            reason = "merkle_root_mismatch"
        else:
            decision = VerificationDecision.PASS
            reason = "commitment_and_merkle_match"
        results.append(
            FieldVerificationResult(
                field_id=field.field_id,
                decision=decision,
                verification_reason=reason,
                extraction_confidence=1.0,
            )
        )
    return tuple(results)


def verify_dual_layer_document(bundles: tuple[FieldEvidenceBundle, ...]) -> tuple[tuple[FieldVerificationResult, ...], VerificationDecision]:
    field_results = fuse_document_evidence(bundles)
    return field_results, aggregate_verification_decision(field_results)
