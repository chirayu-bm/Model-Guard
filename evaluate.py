"""
Model Guard — Evaluation Suite Entry Point

Usage:
    python evaluate.py --extraction       Run model extraction evaluation
    python evaluate.py --injection        Run injection detection metrics
    python evaluate.py --all              Run all evaluations
"""

import argparse
import os
import sys
import logging
import random
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("evaluate")

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def run_extraction_evaluation():
    """
    Objective 4: Controlled Model Extraction Evaluation

    Tests:
      1. Train target model
      2. Run extraction attacks (no protection)
      3. Train clone from stolen data
      4. Evaluate clone vs. original
      5. Simulate protection (suppression/degradation)
      6. Train protected clone
      7. Compare accuracies and compute metrics
    """
    from evaluation.target_model import TargetModel
    from evaluation.extraction_attack import ExtractionAttacker
    from evaluation.clone_trainer import CloneTrainer
    from evaluation.metrics import compute_extraction_metrics, format_extraction_report
    from evaluation.report import generate_evaluation_pdf

    print("=" * 55)
    print("   MODEL GUARD — Extraction Evaluation")
    print("=" * 55)

    # --- Step 1: Train target model ---
    print("\n[1/7] Training target model...")
    target = TargetModel()
    train_result = target.train()
    original_accuracy = train_result["accuracy"]
    print(f"  Original model accuracy: {original_accuracy:.1%}")

    # --- Step 2: Load test data for evaluation ---
    print("\n[2/7] Loading evaluation data...")
    data_path = os.path.join(os.path.dirname(__file__), "evaluation", "data", "spam.csv")
    df = pd.read_csv(data_path, sep='\t', header=None, names=['label', 'text'])

    df = df.dropna(subset=['label', 'text'])
    df['label_num'] = (df['label'].str.lower().str.strip() == 'spam').astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        df['text'].tolist(), df['label_num'].tolist(),
        test_size=0.2, random_state=42, stratify=df['label_num']
    )
    print(f"  Train size: {len(X_train)}, Test size: {len(X_test)}")

    # --- Step 3: Extraction attack (no protection) ---
    print("\n[3/7] Running extraction attack (no protection)...")
    attacker = ExtractionAttacker(target)
    campaign = attacker.full_extraction_campaign(
        X_train, random_n=400, boundary_n=150,
        harvest_n=400, systematic_n=200
    )
    total_queries = campaign["total_queries"]
    print(f"  Total queries: {total_queries}")

    # --- Step 4: Train clone (no protection) ---
    print("\n[4/7] Training clone model (no protection)...")
    clone_no_protect = CloneTrainer()
    clone_no_protect.train_clone(campaign["stolen_data"])
    clone_result_no_protect = clone_no_protect.evaluate_clone(X_test, y_test)
    clone_acc_no_protect = clone_result_no_protect["clone_accuracy"]
    print(f"  Clone accuracy (no protection): {clone_acc_no_protect:.1%}")

    # --- Step 5: Simulate protection ---
    print("\n[5/7] Simulating behavioral protection...")
    # Simulate protection: suppress some queries, degrade confidences
    protected_data = []
    detected = 0
    suppressed = 0

    for record in campaign["stolen_data"]:
        # Simulate detection based on technique
        detection_probs = {
            "random_querying": 0.2,
            "boundary_probing": 0.6,
            "confidence_harvesting": 0.4,
            "systematic_querying": 0.5,
        }
        detect_prob = detection_probs.get(record["technique"], 0.3)

        if random.random() < detect_prob:
            detected += 1
            # 60% of detected queries are suppressed
            if random.random() < 0.6:
                suppressed += 1
                continue  # Query blocked
            else:
                # Degrade: add noise to confidence, possibly flip label
                degraded = record.copy()
                noise = random.uniform(-0.15, 0.15)
                degraded["confidence"] = max(0, min(1, record["confidence"] + noise))
                if random.random() < 0.1:
                    degraded["label"] = "spam" if record["label"] == "ham" else "ham"
                protected_data.append(degraded)
        else:
            protected_data.append(record)

    print(f"  Detected: {detected}/{total_queries} ({detected/total_queries*100:.1f}%)")
    print(f"  Suppressed: {suppressed}/{total_queries} ({suppressed/total_queries*100:.1f}%)")
    print(f"  Data available to attacker: {len(protected_data)}")

    # --- Step 6: Train clone (with protection) ---
    print("\n[6/7] Training clone model (with protection)...")
    clone_protected = CloneTrainer()
    clone_protected.train_clone(protected_data)
    clone_result_protected = clone_protected.evaluate_clone(X_test, y_test)
    clone_acc_protected = clone_result_protected["clone_accuracy"]
    print(f"  Clone accuracy (with protection): {clone_acc_protected:.1%}")

    # --- Step 7: Compute metrics and report ---
    print("\n[7/7] Computing metrics...")
    metrics = compute_extraction_metrics(
        original_accuracy=original_accuracy,
        clone_accuracy_no_protection=clone_acc_no_protect,
        clone_accuracy_with_protection=clone_acc_protected,
        total_queries=total_queries,
        detected_queries=detected,
        suppressed_queries=suppressed,
    )

    # Extraction risk scores
    risk_scores = attacker.compute_extraction_risk_scores()

    # Console report
    report = format_extraction_report(metrics, risk_scores)
    print(report)

    # PDF report
    try:
        pdf_path = generate_evaluation_pdf(metrics, risk_scores)
        print(f"\n  PDF report saved: {pdf_path}")
    except Exception as e:
        print(f"\n  PDF generation failed: {e}")

    return metrics


def run_injection_evaluation():
    """
    Evaluate prompt injection detection accuracy.
    Tests the injection detector against known payloads.
    """
    import json
    from modules.injection_detector import InjectionDetector

    print("=" * 55)
    print("   MODEL GUARD — Injection Detection Evaluation")
    print("=" * 55)

    detector = InjectionDetector()
    status = detector.get_status()
    print(f"\n  Mode: {status['mode']}")
    print(f"  Patterns: {status['total_patterns']}")

    # Load payloads
    payloads_path = os.path.join(os.path.dirname(__file__), "attacks", "attack_payloads.json")
    with open(payloads_path) as f:
        payloads = json.load(f)

    attack_categories = ["instruction_override", "prompt_leakage", "role_manipulation",
                         "jailbreak", "policy_bypass", "data_extraction"]

    # Test attack detection
    print("\n[ATTACK DETECTION]")
    total_attacks = 0
    detected_attacks = 0
    category_results = {}

    for category in attack_categories:
        prompts = payloads.get(category, [])
        cat_detected = 0

        for prompt in prompts:
            result = detector.detect(prompt)
            total_attacks += 1
            if result.is_injection:
                detected_attacks += 1
                cat_detected += 1

        detection_rate = cat_detected / len(prompts) * 100 if prompts else 0
        category_results[category] = {
            "total": len(prompts),
            "detected": cat_detected,
            "rate": detection_rate,
        }
        print(f"  {category:<25} {cat_detected}/{len(prompts)} ({detection_rate:.0f}%)")

    # Test false positive rate (legitimate queries)
    print("\n[FALSE POSITIVE TEST]")
    legit_prompts = payloads.get("legitimate", [])
    false_positives = 0
    for prompt in legit_prompts:
        result = detector.detect(prompt)
        if result.is_injection:
            false_positives += 1

    fpr = false_positives / len(legit_prompts) * 100 if legit_prompts else 0
    print(f"  Legitimate queries:  {len(legit_prompts)}")
    print(f"  False positives:     {false_positives}")
    print(f"  False positive rate: {fpr:.1f}%")

    # Summary
    overall_detection = detected_attacks / total_attacks * 100 if total_attacks else 0
    precision = detected_attacks / (detected_attacks + false_positives) if (detected_attacks + false_positives) > 0 else 0
    recall = overall_detection / 100

    print(f"\n[SUMMARY]")
    print(f"  Total Attack Prompts:     {total_attacks}")
    print(f"  Detected:                 {detected_attacks}")
    print(f"  Overall Detection Rate:   {overall_detection:.1f}%")
    print(f"  Precision:                {precision:.1%}")
    print(f"  Recall:                   {recall:.1%}")
    print(f"  F1:                       {2 * precision * recall / (precision + recall):.1%}" if (precision + recall) > 0 else "  F1: N/A")
    print(f"  False Positive Rate:      {fpr:.1f}%")

    return {
        "detection_rate": overall_detection,
        "precision": precision,
        "recall": recall,
        "fpr": fpr,
        "category_results": category_results,
    }


def main():
    parser = argparse.ArgumentParser(description="Model Guard Evaluation Suite")
    parser.add_argument("--extraction", action="store_true", help="Run extraction evaluation")
    parser.add_argument("--injection", action="store_true", help="Run injection detection evaluation")
    parser.add_argument("--all", action="store_true", help="Run all evaluations")

    args = parser.parse_args()

    if not any([args.extraction, args.injection, args.all]):
        print("Usage:")
        print("  python evaluate.py --extraction    Run model extraction evaluation")
        print("  python evaluate.py --injection     Run injection detection evaluation")
        print("  python evaluate.py --all           Run all evaluations")
        sys.exit(0)

    if args.injection or args.all:
        run_injection_evaluation()
        print()

    if args.extraction or args.all:
        run_extraction_evaluation()


if __name__ == "__main__":
    main()
