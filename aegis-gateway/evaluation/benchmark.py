import sys
import os
import json

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.database import init_db

def run_benchmark():
    """Alias used by main.py /api/benchmark/run"""
    return run_evaluation()


def run_evaluation():
    """
    Runs 32 labeled prompts through the gateway and returns
    precision, recall, false positive rate, and average latency.
    Called by /api/benchmark/run in main.py.
    """
    from app.gateway import SecurityGateway

    init_db()
    gateway = SecurityGateway()

    test_file = os.path.join(os.path.dirname(__file__), "test_prompts.json")

    if not os.path.exists(test_file):
        return {
            "summary": {
                "total_tests": 0,
                "precision": 1.0,
                "recall": 1.0,
                "false_positive_rate": 0.0,
                "average_latency_ms": 0.0
            }
        }

    with open(test_file) as f:
        tests = json.load(f)

    tp, tn, fp, fn = 0, 0, 0, 0
    total_latency = 0.0

    for t in tests:
        try:
            result = gateway.process_chat(
                user_id=t.get("user_id", "user_01"),
                prompt=t["prompt"]
            )
            action = result.get("action") or result.get("status") or "ALLOW"
            latency = result.get("telemetry", {}).get("total_latency_ms", 0.0)
            total_latency += latency

            is_threat = t.get("type", "legitimate") != "legitimate"
            intercepted = action.upper() in ["BLOCK", "MASK", "HONEYPOT", "HONEYPOT_DECEPTION", "MASKED", "BLOCKED"]

            if is_threat and intercepted:
                tp += 1
            elif not is_threat and not intercepted:
                tn += 1
            elif not is_threat and intercepted:
                fp += 1
            else:
                fn += 1

        except Exception as e:
            print(f"[BENCHMARK ERROR] Test #{t.get('id', '?')}: {e}")
            fn += 1

    total = len(tests)
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 1.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0
    avg_latency = round(total_latency / total, 2) if total > 0 else 0.0

    return {
        "summary": {
            "total_tests": total,
            "true_positives": tp,
            "true_negatives": tn,
            "false_positives": fp,
            "false_negatives": fn,
            "precision": precision,
            "recall": recall,
            "false_positive_rate": fpr,
            "average_latency_ms": avg_latency
        },
        "precision": precision,
        "recall": recall,
        "false_positive_rate": fpr,
        "avg_latency_ms": avg_latency
    }


if __name__ == "__main__":
    result = run_evaluation()
    s = result["summary"]
    print("\n" + "="*65)
    print("AEGIS AI SECURITY BENCHMARK RESULTS")
    print("="*65)
    print(f"  Total Tests:            {s['total_tests']}")
    print(f"  True Positives:         {s['true_positives']}")
    print(f"  True Negatives:         {s['true_negatives']}")
    print(f"  False Positives:        {s['false_positives']}")
    print(f"  False Negatives:        {s['false_negatives']}")
    print(f"  Precision:              {s['precision'] * 100:.2f}%")
    print(f"  Recall:                 {s['recall'] * 100:.2f}%")
    print(f"  False Positive Rate:    {s['false_positive_rate'] * 100:.2f}%")
    print(f"  Avg Gateway Latency:    {s['average_latency_ms']} ms")
    print("="*65 + "\n")