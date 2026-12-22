import json
import random
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from sqlalchemy.orm import Session

from backend.collectors.pipeline import ingest
from backend.config import ROOT
from backend.correlation.rules import classify
from backend.database import iso, make_engine, parse_time
from backend.models import Anomaly, Base, MonitoredPrefix, NetworkCheck, Service
from backend.replay.engine import scenarios
from backend.repositories import rows, save

SEED = 49021


def metrics(outcomes, method):
    tp = fp = tn = fn = correct = abstain = 0
    delays = []
    matrix = {}
    for row in outcomes:
        actual = row["expected"]
        prediction = row[method]
        matrix.setdefault(str(actual), {})
        matrix[str(actual)][str(prediction)] = matrix[str(actual)].get(str(prediction), 0) + 1
        positive = actual not in {None, "Insufficient evidence"}
        predicted = prediction not in {None, "Insufficient evidence"}
        tp += positive and predicted
        fp += not positive and predicted
        tn += not positive and not predicted
        fn += positive and not predicted
        correct += prediction == actual
        abstain += prediction == "Insufficient evidence"
        if positive and predicted and row.get(method + "_delay") is not None:
            delays.append(row[method + "_delay"])
    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(2 * precision * recall / max(precision + recall, 1e-9), 4),
        "classification_accuracy": round(correct / len(outcomes), 4),
        "false_positive_rate": round(fp / max(fp + tn, 1), 4),
        "insufficient_evidence_rate": round(abstain / len(outcomes), 4),
        "mean_detection_latency_s": round(sum(delays) / len(delays), 2) if delays else None,
        "confusion_matrix": matrix,
    }


def evaluate():
    rng = random.Random(SEED)
    outcomes = []
    with TemporaryDirectory() as folder:
        engine = make_engine("sqlite:///" + (Path(folder) / "evaluation.db").as_posix())
        Base.metadata.create_all(engine)
        with Session(engine) as db:
            db.add(
                Service(
                    id="eval",
                    scope="evaluation",
                    data={
                        "name": "Evaluation service",
                        "host": "eval.example.test",
                        "addresses": ["192.0.2.3"],
                    },
                )
            )
            db.flush()
            # Evaluation cases use separate scopes and fixed, reproducibly perturbed timing and latency.
            for scenario in scenarios().values():
                for trial in range(3):
                    scope = f"eval-{scenario['id']}-{trial}"
                    db.add(
                        Service(
                            id=scope,
                            scope=scope,
                            data={
                                "name": "Evaluation service",
                                "host": "eval.example.test",
                                "addresses": ["192.0.2.3"],
                            },
                        )
                    )
                    db.flush()
                    save(
                        db,
                        MonitoredPrefix,
                        scope,
                        "192.0.2.0/28",
                        {"origins": [64496]},
                        prefix="192.0.2.0/28",
                    )
                    first = parse_time(scenario["events"][0]["timestamp"])
                    initial = {}
                    result = None
                    for index, event in enumerate(scenario["events"]):
                        event = json.loads(json.dumps(event))
                        moment = parse_time(event["timestamp"]) + timedelta(
                            seconds=trial * 120 + index * trial
                        )
                        event["timestamp"] = iso(moment)
                        if event["kind"] == "network" and event["data"].get("latency_ms") is not None:
                            event["data"]["latency_ms"] += rng.randint(-12, 12)
                        ingest(db, scope, event, scope)
                        checks = [r.public() for r in rows(db, NetworkCheck, scope)]
                        anomalies = [r.public() for r in rows(db, Anomaly, scope, service_id=scope)]
                        from backend.models import CloudCheck

                        cloud = [r.public() for r in rows(db, CloudCheck, scope, service_id=scope)]
                        result = classify(anomalies, checks, cloud)
                        uptime = (
                            "Application or API failure"
                            if any(c.get("available") is False for c in checks)
                            else None
                        )
                        bgp = "Suspected routing anomaly" if anomalies else None
                        nettrace = result["category"] if result else None
                        for method, pred in [("uptime", uptime), ("bgp", bgp), ("nettrace", nettrace)]:
                            if pred not in {None, "Insufficient evidence"} and method not in initial:
                                initial[method] = (
                                    moment - first - timedelta(seconds=trial * 120)
                                ).total_seconds()
                    outcomes.append(
                        {
                            "scenario": scenario["id"],
                            "trial": trial,
                            "expected": scenario["expected"],
                            "uptime": uptime,
                            "bgp": bgp,
                            "nettrace": nettrace,
                            **{key + "_delay": value for key, value in initial.items()},
                        }
                    )
        engine.dispose()
    return {
        "seed": SEED,
        "evaluation_unit": "One final classification per synthetic scenario variant; insufficient evidence treated as abstention/negative for binary metrics; latency measured from scenario start to first positive prediction.",
        "provenance": "Synthetic variants derived from development fixtures; not independent real-world validation.",
        "metrics": {method: metrics(outcomes, method) for method in ("uptime", "bgp", "nettrace")},
        "outcomes": outcomes,
    }


def main():
    result = evaluate()
    path = ROOT / "data" / "evaluation_results.json"
    path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    for name, values in result["metrics"].items():
        print(name, {k: v for k, v in values.items() if k != "confusion_matrix"})


if __name__ == "__main__":
    main()
