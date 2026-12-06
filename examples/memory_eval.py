"""Replay typed memory judgments against human-labeled cases (Python 3.10+)."""

import argparse
from collections import Counter
import json
import math
from pathlib import Path


SUPPORT_LABELS = ("supported", "contradicted", "insufficient")
STATUS_LABELS = ("current", "superseded", "temporary", "unclear")


def confidence_label(distribution, labels, threshold):
    if not isinstance(distribution, dict) or set(distribution) != set(labels):
        raise ValueError(f"expected probabilities for {', '.join(labels)}")
    scores = distribution.values()
    if any(type(score) not in (int, float) or not 0 <= score <= 1 for score in scores):
        raise ValueError("probabilities must be numbers between 0 and 1")
    if not math.isclose(sum(scores), 1, abs_tol=0.001):
        raise ValueError("probabilities must sum to 1 (within 0.001)")
    label = max(labels, key=distribution.__getitem__)
    return label if distribution[label] >= threshold else None


def decide(candidate, judgment, threshold):
    if judgment is None:
        return "review", "missing_judgment"
    support = confidence_label(judgment["support"], SUPPORT_LABELS, threshold)
    status = confidence_label(judgment["status"], STATUS_LABELS, threshold)
    if support == "contradicted":
        return "reject", support
    if status in ("superseded", "temporary"):
        return "reject", status
    if support == "supported" and status == "current" and candidate["evidence_ids"]:
        return "accept", "supported_and_current"
    return "review", "unresolved"


def memory(record):
    key, value = record["key"], record["value"]
    if not isinstance(key, str) or not key.strip() or not isinstance(value, str) or not value.strip():
        raise ValueError("memory key and value must be nonempty strings")
    return key, value


def by_id(records):
    indexed = {}
    for record in records:
        identifier = record["id"]
        if not isinstance(identifier, str) or not identifier.strip() or identifier in indexed:
            raise ValueError(f"invalid or duplicate id: {identifier!r}")
        indexed[identifier] = record
    return indexed


def rate(count, total):
    return {"count": count, "total": total, "rate": count / total if total else None}


def evaluate(cases, recording, threshold):
    if not 0.5 < threshold <= 1:
        raise ValueError("threshold must be greater than 0.5 and at most 1")
    model = recording["model"]
    if not isinstance(model, str) or not model.strip():
        raise ValueError("recording must identify the model")
    cases = by_id(cases)
    judgments = by_id(recording["cases"])
    if extra := set(judgments) - set(cases):
        raise ValueError(f"unknown judgment case(s): {', '.join(sorted(extra))}")

    totals = Counter()
    results = []
    for case_id, case in cases.items():
        messages = by_id(case["messages"])
        expected = {memory(item) for item in case["expected"]}
        candidates = by_id(case["candidates"])
        recorded = by_id(judgments.get(case_id, {}).get("candidates", []))
        if extra := set(recorded) - set(candidates):
            raise ValueError(f"{case_id}: unknown judgment candidate(s): {', '.join(sorted(extra))}")
        proposed, baseline, accepted = set(), set(), set()
        decisions = []
        for candidate_id, candidate in candidates.items():
            item = memory(candidate)
            evidence = candidate["evidence_ids"]
            if not isinstance(evidence, list) or any(
                not isinstance(ref, str) or ref not in messages for ref in evidence
            ):
                raise ValueError(f"{case_id}/{candidate_id}: invalid evidence_ids")
            proposed.add(item)
            if evidence:
                baseline.add(item)
            judgment = recorded.get(candidate_id)
            action, reason = decide(candidate, judgment, threshold)
            if action == "accept":
                accepted.add(item)
            totals["review"] += action == "review"
            decisions.append({
                "candidate": candidate,
                "judgment": judgment,
                "action": action,
                "reason": reason,
                "expected": item in expected,
            })

        unwanted = proposed - expected
        totals.update({
            "expected": len(expected),
            "unwanted": len(unwanted),
            "candidates": len(candidates),
            "extraction_misses": len(expected - proposed),
            "baseline_false_accepts": len(baseline & unwanted),
            "baseline_misses": len(expected - baseline),
            "judged_false_accepts": len(accepted & unwanted),
            "judged_misses": len(expected - accepted),
        })
        results.append({
            "id": case_id,
            "decisions": decisions,
            "missing_from_extraction": sorted(expected - proposed),
            "missing_from_automatic_accepts": sorted(expected - accepted),
        })

    return {
        "model": model,
        "threshold": threshold,
        "rules_only": {
            "false_accept_rate": rate(totals["baseline_false_accepts"], totals["unwanted"]),
            "automatic_miss_rate": rate(totals["baseline_misses"], totals["expected"]),
        },
        "with_judge": {
            "false_accept_rate": rate(totals["judged_false_accepts"], totals["unwanted"]),
            "automatic_miss_rate": rate(totals["judged_misses"], totals["expected"]),
            "review_rate": rate(totals["review"], totals["candidates"]),
        },
        "extraction_miss_rate": rate(totals["extraction_misses"], totals["expected"]),
        "cases": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", type=Path)
    parser.add_argument("recording", type=Path)
    parser.add_argument("--threshold", type=float, default=0.8)
    args = parser.parse_args()
    try:
        cases = json.loads(args.cases.read_text(encoding="utf-8"))
        recording = json.loads(args.recording.read_text(encoding="utf-8"))
        report = evaluate(cases, recording, args.threshold)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.error(str(error))
    print(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
