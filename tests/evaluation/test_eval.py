from backend.evaluation.run import evaluate


def test_evaluation_reproduces():
    result = evaluate()
    assert len(result["outcomes"]) == 30
    assert 0 <= result["metrics"]["nettrace"]["f1"] <= 1
    assert result["metrics"]["nettrace"]["classification_accuracy"] >= 0.8
