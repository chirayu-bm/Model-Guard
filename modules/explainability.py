"""
Module 8 — Explainability Engine

Generates human-readable, structured explanations for every security decision.
Every API response includes a full per-factor risk breakdown.
"""

import logging
from dataclasses import dataclass

from modules.threat_level import ThreatLevelEngine

logger = logging.getLogger(__name__)


def generate_explanation(risk_breakdown, injection_result=None,
                         campaign_result=None, behavior_report=None,
                         mitigation_result=None, trust_score=70.0) -> dict:
    """
    Generate a complete, human-readable explanation of a security decision.

    Args:
        risk_breakdown: RiskBreakdown from the Risk Engine.
        injection_result: InjectionResult from the Injection Detector.
        campaign_result: CampaignResult from the Campaign Detector.
        behavior_report: BehaviorReport from the Behavioral Engine.
        mitigation_result: MitigationResult from the Mitigation Engine.
        trust_score: Current user trust score (0-100).

    Returns:
        dict with structured explanation data.
    """
    breakdown = risk_breakdown
    reasons = []

    # --- Injection Factor ---
    inj_explanation = "No injection patterns detected."
    if injection_result and injection_result.is_injection:
        inj_explanation = injection_result.explanation
    elif injection_result and injection_result.confidence > 0.2:
        inj_explanation = (
            f"Mild injection indicators (confidence: {injection_result.confidence:.1%}) "
            f"— below detection threshold."
        )

    reasons.append({
        "factor": "Injection Detection",
        "score": round(breakdown.injection_score, 1),
        "weight": 0.25,
        "contribution": round(breakdown.injection_score * 0.25, 1),
        "explanation": inj_explanation,
    })

    # --- Behavioral Threat Factor ---
    threat_explanation = "Normal behavioral patterns."
    if behavior_report:
        bt = behavior_report.behavioral_threat_score
        if bt > 60:
            threat_explanation = (
                f"Multiple threat indicators active (score: {bt:.0f}): "
                "possible attack iteration or systematic probing."
            )
        elif bt > 30:
            threat_explanation = (
                f"Moderate behavioral anomalies detected (score: {bt:.0f})."
            )

    reasons.append({
        "factor": "Behavioral Threat",
        "score": round(breakdown.behavioral_threat, 1),
        "weight": 0.15,
        "contribution": round(breakdown.behavioral_threat * 0.15, 1),
        "explanation": threat_explanation,
    })

    # --- Similarity Factor ---
    sim_explanation = "Query diversity within normal range."
    if behavior_report and behavior_report.similarity_score > 60:
        sim_explanation = (
            f"High query similarity ({behavior_report.similarity_score:.0f}%) — "
            "systematic input patterns detected."
        )

    reasons.append({
        "factor": "Query Similarity",
        "score": round(breakdown.similarity, 1),
        "weight": 0.15,
        "contribution": round(breakdown.similarity * 0.15, 1),
        "explanation": sim_explanation,
    })

    # --- Frequency Factor ---
    freq_explanation = "Request frequency within normal limits."
    if behavior_report and behavior_report.query_frequency_score > 50:
        freq_explanation = (
            f"Elevated request frequency (score: {behavior_report.query_frequency_score:.0f}) — "
            "above baseline rate."
        )

    reasons.append({
        "factor": "Query Frequency",
        "score": round(breakdown.frequency, 1),
        "weight": 0.15,
        "contribution": round(breakdown.frequency * 0.15, 1),
        "explanation": freq_explanation,
    })

    # --- Campaign Factor ---
    camp_explanation = "No attack campaign detected."
    if campaign_result and campaign_result.campaign_detected:
        camp_explanation = campaign_result.explanation

    reasons.append({
        "factor": "Campaign Detection",
        "score": round(breakdown.campaign_score, 1),
        "weight": 0.15,
        "contribution": round(breakdown.campaign_score * 0.15, 1),
        "explanation": camp_explanation,
    })

    # --- History Factor ---
    history_explanation = f"Trust score at {trust_score:.0f}/100"
    if trust_score < 40:
        history_explanation += " — low trust due to previous incidents."
    elif trust_score < 70:
        history_explanation += " — moderate trust, some prior incidents."
    else:
        history_explanation += " — good standing."

    reasons.append({
        "factor": "History / Reputation",
        "score": round(breakdown.history_score, 1),
        "weight": 0.15,
        "contribution": round(breakdown.history_score * 0.15, 1),
        "explanation": history_explanation,
    })

    # --- Campaign Alert ---
    campaign_alert = {
        "detected": False,
        "campaign_type": "NONE",
        "amplifier": 1.0,
        "explanation": "No campaign pattern detected.",
    }
    if campaign_result and campaign_result.campaign_detected:
        campaign_alert = {
            "detected": True,
            "campaign_type": campaign_result.campaign_type,
            "amplifier": campaign_result.risk_amplifier,
            "explanation": campaign_result.explanation,
        }

    # --- Mitigation Summary ---
    mitigation_summary = "No mitigation applied."
    if mitigation_result:
        mitigation_summary = mitigation_result.explanation

    # --- Build final explanation ---
    threat_level = breakdown.threat_level
    result = {
        "risk_score": breakdown.total_risk,
        "threat_level": threat_level,
        "threat_emoji": ThreatLevelEngine.get_emoji(threat_level),
        "threat_description": ThreatLevelEngine.get_description(threat_level),
        "risk_breakdown": {r["factor"]: r for r in reasons},
        "reasons": reasons,
        "campaign_alert": campaign_alert,
        "mitigation_applied": mitigation_summary,
        "recommended_action": mitigation_result.action if mitigation_result else "ALLOWED",
    }
    
    if behavior_report:
        result["requests_last_60s"] = behavior_report.requests_last_60s
        result["requests_last_10s"] = behavior_report.requests_last_10s

    return result


def format_risk_table(risk_breakdown) -> str:
    """
    Format risk breakdown as a text table for logging / console output.

    Output:
        Risk Breakdown
        ─────────────────────────────
        Frequency           20
        Similarity          15
        Behavioral Threat   18
        Injection Score     22
        Campaign Score       3
        History Score        0
        ─────────────────────────────
        Total Risk          78
        Threat Level        HIGH
    """
    bd = risk_breakdown
    lines = [
        "Risk Breakdown",
        "─" * 35,
        f"  Frequency           {bd.frequency:>5.0f}",
        f"  Similarity          {bd.similarity:>5.0f}",
        f"  Behavioral Threat   {bd.behavioral_threat:>5.0f}",
        f"  Injection Score     {bd.injection_score:>5.0f}",
        f"  Campaign Score      {bd.campaign_score:>5.0f}",
        f"  History Score       {bd.history_score:>5.0f}",
        "─" * 35,
        f"  Base Score          {bd.base_score:>5.0f}",
    ]
    if bd.campaign_amplifier > 1.0:
        lines.append(f"  Campaign Amplifier  ×{bd.campaign_amplifier:.1f}")

    lines.extend([
        f"  Total Risk          {bd.total_risk:>5d}",
        f"  Threat Level        {bd.threat_level}",
    ])

    return "\n".join(lines)
