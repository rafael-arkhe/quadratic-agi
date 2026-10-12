import pytest
from agi_core.eval.harness.decomposition import TaskResult, DecompositionInstrument
from agi_core.eval.harness.harness_ratio import HarnessRatioCalculator
from agi_core.eval.harness.instrument import EvaluatorInstrument

def test_decomposition():
    instrument = DecompositionInstrument()
    result = TaskResult(task_name="test", bare_model_score=0.4, scaffolded_model_score=0.9)

    decomp = instrument.decompose(result)
    assert decomp["model_capacity"] == 0.4
    assert decomp["scaffold_contribution"] == 0.5
    assert decomp["total_score"] == 0.9

def test_harness_ratio():
    calc = HarnessRatioCalculator()

    # H = (0.9 - 0.4) / 0.4 = 0.5 / 0.4 = 1.25
    result1 = TaskResult(task_name="test", bare_model_score=0.4, scaffolded_model_score=0.9)
    assert abs(calc.calculate_ratio(result1) - 1.25) < 1e-6

    # Division by zero case
    result2 = TaskResult(task_name="test", bare_model_score=0.0, scaffolded_model_score=0.5)
    assert calc.calculate_ratio(result2) == float('inf')

def test_evaluator_instrument():
    def bare_runner(x): return 0.5
    def scaffolded_runner(x): return 0.8

    instrument = EvaluatorInstrument(bare_runner, scaffolded_runner)
    result = instrument.evaluate_task("task1", "input")

    assert result.task_name == "task1"
    assert result.bare_model_score == 0.5
    assert result.scaffolded_model_score == 0.8
