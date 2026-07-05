"""Fuse PDF object, render watermark, commitment, and edit-chain evidence."""

from __future__ import annotations

from dataclasses import dataclass

from main.protocol.edit_chain import AuthorizedEditStep, verify_authorized_edit_step
from main.protocol.policies import FieldPolicy
from main.protocol.verification import FieldVerificationResult, VerificationDecision


@dataclass(frozen=True)
class FieldEvidenceBundle:
    """Evidence used to verify one field or document-scoped binding."""

    field_id: str
    pdf_object_result: FieldVerificationResult
    render_watermark_result: FieldVerificationResult
    commitment_result: FieldVerificationResult
    authorized_edit_result: FieldVerificationResult


def build_authorized_edit_result(
    key: bytes,
    *,
    field_id: str,
    changed_fields: tuple[str, ...],
    policy: FieldPolicy | None,
    edit_step: AuthorizedEditStep | None,
    old_merkle_root: str,
    new_merkle_root: str,
) -> FieldVerificationResult:
    """Return a three-state result for an authorized edit chain check."""
    if not changed_fields:
        return FieldVerificationResult(
            field_id=field_id,
            decision=VerificationDecision.PASS,
            verification_reason="no_authorized_edit_required",
            extraction_confidence=1.0,
        )
    if policy is None or edit_step is None:
        return FieldVerificationResult(
            field_id=field_id,
            decision=VerificationDecision.INDETERMINATE,
            verification_reason="authorized_edit_chain_incomplete",
            extraction_confidence=0.0,
        )
    if verify_authorized_edit_step(
        key,
        edit_step,
        policy,
        old_merkle_root=old_merkle_root,
        new_merkle_root=new_merkle_root,
        changed_fields=changed_fields,
    ):
        return FieldVerificationResult(
            field_id=field_id,
            decision=VerificationDecision.PASS,
            verification_reason="authorized_edit_chain_match",
            extraction_confidence=1.0,
        )
    return FieldVerificationResult(
        field_id=field_id,
        decision=VerificationDecision.TAMPERED,
        verification_reason="unauthorized_field_change",
        extraction_confidence=1.0,
    )


def fuse_field_evidence(bundle: FieldEvidenceBundle) -> FieldVerificationResult:
    """Fuse one field's evidence while preserving tampered and indeterminate states."""
    evidence_results = (
        bundle.pdf_object_result,
        bundle.render_watermark_result,
        bundle.commitment_result,
        bundle.authorized_edit_result,
    )
    for result in evidence_results:
        if result.decision == VerificationDecision.TAMPERED:
            return FieldVerificationResult(
                field_id=bundle.field_id,
                decision=VerificationDecision.TAMPERED,
                verification_reason=result.verification_reason,
                extraction_confidence=min(item.extraction_confidence for item in evidence_results),
            )
    for result in evidence_results:
        if result.decision == VerificationDecision.INDETERMINATE:
            return FieldVerificationResult(
                field_id=bundle.field_id,
                decision=VerificationDecision.INDETERMINATE,
                verification_reason=result.verification_reason,
                extraction_confidence=min(item.extraction_confidence for item in evidence_results),
            )
    return FieldVerificationResult(
        field_id=bundle.field_id,
        decision=VerificationDecision.PASS,
        verification_reason="dual_layer_evidence_match",
        extraction_confidence=min(item.extraction_confidence for item in evidence_results),
    )


def fuse_document_evidence(bundles: tuple[FieldEvidenceBundle, ...]) -> tuple[FieldVerificationResult, ...]:
    return tuple(fuse_field_evidence(bundle) for bundle in bundles)
