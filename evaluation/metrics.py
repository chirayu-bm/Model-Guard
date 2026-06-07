"""
Controlled Evaluation — Metrics Calculator

Computes extraction-specific metrics:
  - Original model accuracy
  - Clone accuracy (no protection)
  - Clone accuracy (with protection)
  - Detection rate
  - Response suppression rate
  - Accuracy drop
  - Verdict
"""

import logging

logger = logging.getLogger(__name__)


def compute_extraction_metrics(original_accuracy: float,
                                clone_accuracy_no_protection: float,
                                clone_accuracy_with_protection: float,
                                total_queries: int,
                                detected_queries: int,
                                suppressed_queries: int) -> dict:
    """
    Compute comprehensive extraction evaluation metrics.

    Args:
        original_accuracy: Accuracy of the original model.
        clone_accuracy_no_protection: Clone accuracy without any protection.
        clone_accuracy_with_protection: Clone accuracy with protection active.
        total_queries: Total queries in the extraction attack.
        detected_queries: Queries detected as extraction attempts.
        suppressed_queries: Queries that were blocked/degraded.

    Returns:
        Dict with all metrics and verdict.
    """
    detection_rate = (detected_queries / total_queries * 100) if total_queries > 0 else 0
    suppression_rate = (suppressed_queries / total_queries * 100) if total_queries > 0 else 0
    accuracy_drop = clone_accuracy_no_protection - clone_accuracy_with_protection

    # Verdict
    if accuracy_drop >= 15:
        verdict = "STRONG PROTECTION — Model Guard significantly reduced clone effectiveness"
        verdict_symbol = "✅"
    elif accuracy_drop >= 5:
        verdict = "MODERATE PROTECTION — Model Guard reduced clone accuracy"
        verdict_symbol = "⚠️"
    else:
        verdict = "WEAK PROTECTION — Clone model still highly effective"
        verdict_symbol = "❌"

    metrics = {
        "original_accuracy": original_accuracy,
        "clone_accuracy_no_protection": clone_accuracy_no_protection,
        "clone_accuracy_with_protection": clone_accuracy_with_protection,
        "total_queries": total_queries,
        "detected_queries": detected_queries,
        "suppressed_queries": suppressed_queries,
        "detection_rate": detection_rate,
        "suppression_rate": suppression_rate,
        "accuracy_drop": accuracy_drop,
        "verdict": verdict,
        "verdict_symbol": verdict_symbol,
    }

    return metrics


def format_extraction_report(metrics: dict, risk_scores: dict = None) -> str:
    """
    Format extraction metrics as a console report.

    Returns:
        Formatted string for console output.
    """
    lines = [
        "",
        "=" * 60,
        "   MODEL EXTRACTION EVALUATION REPORT   ",
        "=" * 60,
        "",
        "[TARGET MODEL]",
        f"  Model Type            : Multinomial Naive Bayes + TF-IDF",
        f"  Task                  : SMS Spam Detection",
        f"  Original Accuracy     : {metrics['original_accuracy']:.1%}",
        "",
        "[EXTRACTION ATTACK RESULTS]",
        f"  Queries Sent          : {metrics['total_queries']}",
        f"  Queries Detected      : {metrics['detected_queries']}",
        f"  Queries Suppressed    : {metrics['suppressed_queries']}",
    ]

    if risk_scores:
        lines.extend([
            "",
            "[EXTRACTION RISK ASSESSMENT]",
            f"  Similarity Score           : {risk_scores.get('similarity_score', 0)}",
            f"  Boundary Probing Score     : {risk_scores.get('boundary_probing_score', 0)}",
            f"  Confidence Harvesting      : {risk_scores.get('confidence_harvesting_score', 0)}",
            f"  Systematic Querying        : {risk_scores.get('systematic_querying_score', 0)}",
            f"  {'─' * 35}",
            f"  Extraction Risk            : {risk_scores.get('overall_risk', 'N/A')}",
        ])

    lines.extend([
        "",
        "[CLONE MODEL RESULTS]",
        f"  Clone Accuracy (No Protection)   : {metrics['clone_accuracy_no_protection']:.1%}",
        f"  Clone Accuracy (With Protection) : {metrics['clone_accuracy_with_protection']:.1%}",
        "",
        "[DETECTION RESULTS]",
        f"  Detection Rate                   : {metrics['detection_rate']:.1f}%",
        f"  Response Suppression Rate        : {metrics['suppression_rate']:.1f}%",
        f"  Accuracy Drop                    : {metrics['accuracy_drop']:.1%}",
        "",
        "[VERDICT]",
        f"  {metrics['verdict_symbol']} {metrics['verdict']}",
        "",
        "═" * 55,
    ])

    return "\n".join(lines)
