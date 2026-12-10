"""Independent Consent Verification Engine.

Never marks consent VERIFIED merely because a button was clicked or a banner disappeared.
Synthesizes CMP APIs, consent cookies, storage changes, and Google Consent Mode updates.
"""

from __future__ import annotations

from consentwatch.cmp.base import AdapterVerificationEvidence
from consentwatch.models import (
    CMPInteractionResult,
    ConfidenceLevel,
    ConsentModeSummary,
    ConsentSignalState,
    ConsentVerificationResult,
    CookieDiffSummary,
    InconclusiveReason,
    VerificationStatus,
)


class ConsentVerificationEngine:
    """Evaluates multi-signal post-interaction evidence into structured verification statuses."""

    def evaluate(
        self,
        *,
        requested_action: str,
        interaction: CMPInteractionResult | None,
        adapter_evidence: AdapterVerificationEvidence | None,
        cookie_diff: CookieDiffSummary | None,
        pre_storage: dict[str, str],
        post_storage: dict[str, str],
        consent_mode: ConsentModeSummary,
    ) -> ConsentVerificationResult:
        if requested_action == "BEFORE" or interaction is None:
            return ConsentVerificationResult(
                status=VerificationStatus.NOT_APPLICABLE,
                requested_action=requested_action,
                actual_interaction="none",
                verification_methods=[],
                observed_evidence=["No consent interaction requested in BEFORE scenario."],
                confidence=ConfidenceLevel.HIGH,
            )

        if not interaction.clicked:
            return ConsentVerificationResult(
                status=VerificationStatus.UNVERIFIED,
                requested_action=requested_action,
                actual_interaction=interaction.action_performed,
                verification_methods=[],
                observed_evidence=[interaction.details or "Consent interaction was not executed."],
                confidence=ConfidenceLevel.LOW,
                uncertainty_reason=interaction.details
                or "Target consent control could not be clicked.",
                inconclusive_reason=interaction.failure_reason
                or (
                    InconclusiveReason.REJECT_OPTION_NOT_FOUND
                    if requested_action == "REJECT"
                    else InconclusiveReason.ACCEPT_OPTION_NOT_FOUND
                ),
            )

        methods: list[str] = []
        observed_evidence: list[str] = []
        contradictions: list[str] = []
        strong_confirmations = 0
        partial_confirmations = 0

        # 1. CMP-specific API & consent cookie evaluation
        if adapter_evidence is not None:
            methods.extend(adapter_evidence.methods)
            observed_evidence.extend(adapter_evidence.evidence)
            contradictions.extend(adapter_evidence.contradictions)
            if adapter_evidence.verified_match is True:
                strong_confirmations += 1
            elif adapter_evidence.verified_match is False:
                pass  # contradictions already captured
            elif adapter_evidence.partial_match:
                partial_confirmations += 1

        # 2. Google Consent Mode post-interaction state evaluation
        gcm_post = consent_mode.post_interaction_states
        if gcm_post:
            key_storages = ("analytics_storage", "ad_storage")
            observed_gcm = {
                k: gcm_post[k]
                for k in key_storages
                if k in gcm_post
                and gcm_post[k] in {ConsentSignalState.GRANTED, ConsentSignalState.DENIED}
            }
            if observed_gcm:
                methods.append("google_consent_mode_post_interaction")
                observed_evidence.append(
                    "Google Consent Mode post-interaction states="
                    + str({k: v.value for k, v in observed_gcm.items()})
                )
                if requested_action == "REJECT":
                    if all(v == ConsentSignalState.DENIED for v in observed_gcm.values()):
                        if consent_mode.update_observed:
                            strong_confirmations += 1
                        else:
                            partial_confirmations += 1
                    elif any(v == ConsentSignalState.GRANTED for v in observed_gcm.values()):
                        contradictions.append(
                            f"Google Consent Mode reports GRANTED after REJECT: "
                            f"{ {k: v.value for k, v in observed_gcm.items()} }"
                        )
                elif requested_action == "ACCEPT":
                    if all(v == ConsentSignalState.GRANTED for v in observed_gcm.values()):
                        strong_confirmations += 1
                    elif any(v == ConsentSignalState.GRANTED for v in observed_gcm.values()):
                        partial_confirmations += 1
                    elif consent_mode.update_observed and all(
                        v == ConsentSignalState.DENIED for v in observed_gcm.values()
                    ):
                        contradictions.append(
                            "Google Consent Mode update kept analytics/ad storage DENIED after ACCEPT"
                        )

        # 3. Consent-related browser storage changes (supporting/partial signal)
        changed_storage_keys = sorted(k for k, v in post_storage.items() if pre_storage.get(k) != v)
        if changed_storage_keys:
            methods.append("consent_storage_diff")
            observed_evidence.append(
                f"Consent-related storage keys created/updated: {changed_storage_keys}"
            )
            partial_confirmations += 1

        # 4. General cookie diff (only counts as partial if a consent-named cookie changed)
        if cookie_diff is not None and (cookie_diff.added or cookie_diff.changed):
            observed_evidence.append(
                f"Cookie diff: +{len(cookie_diff.added)} added, "
                f"~{len(cookie_diff.changed)} changed, -{len(cookie_diff.removed)} removed"
            )

        # 5. Banner disappearance — STRICTLY supporting evidence only, never sufficient proof
        if interaction.banner_hidden_after is True:
            methods.append("banner_visibility_supporting_only")
            observed_evidence.append(
                "Supporting observation only: consent banner no longer visible after click "
                "(insufficient alone to verify consent state)."
            )
        elif interaction.banner_hidden_after is False:
            observed_evidence.append("Banner remained visible after consent click.")

        # Synthesize final verification verdict
        if contradictions:
            return ConsentVerificationResult(
                status=VerificationStatus.CONTRADICTORY,
                requested_action=requested_action,
                actual_interaction=interaction.action_performed,
                verification_methods=methods,
                observed_evidence=observed_evidence
                + [f"CONTRADICTION: {c}" for c in contradictions],
                confidence=ConfidenceLevel.MEDIUM if strong_confirmations else ConfidenceLevel.LOW,
                uncertainty_reason="; ".join(contradictions),
                inconclusive_reason=InconclusiveReason.CONSENT_CONTRADICTORY,
            )

        if strong_confirmations >= 1:
            return ConsentVerificationResult(
                status=VerificationStatus.VERIFIED,
                requested_action=requested_action,
                actual_interaction=interaction.action_performed,
                verification_methods=methods,
                observed_evidence=observed_evidence,
                confidence=ConfidenceLevel.HIGH
                if strong_confirmations >= 2 or partial_confirmations >= 1
                else ConfidenceLevel.MEDIUM,
                uncertainty_reason=None,
                inconclusive_reason=None,
            )

        if partial_confirmations >= 1:
            return ConsentVerificationResult(
                status=VerificationStatus.PARTIALLY_VERIFIED,
                requested_action=requested_action,
                actual_interaction=interaction.action_performed,
                verification_methods=methods,
                observed_evidence=observed_evidence,
                confidence=ConfidenceLevel.LOW,
                uncertainty_reason=(
                    "Consent interaction produced indirect consent cookie/storage/signal changes "
                    "but no authoritative CMP API or explicit category flag confirmation."
                ),
                inconclusive_reason=InconclusiveReason.CONSENT_NOT_VERIFIED,
            )

        return ConsentVerificationResult(
            status=VerificationStatus.UNVERIFIED,
            requested_action=requested_action,
            actual_interaction=interaction.action_performed,
            verification_methods=methods,
            observed_evidence=observed_evidence,
            confidence=ConfidenceLevel.LOW,
            uncertainty_reason=(
                "Button click occurred (and banner may have hidden), but no verifiable CMP API, "
                "consent cookie, consent storage change, or Consent Mode update confirmed the state."
            ),
            inconclusive_reason=InconclusiveReason.CONSENT_NOT_VERIFIED,
        )
