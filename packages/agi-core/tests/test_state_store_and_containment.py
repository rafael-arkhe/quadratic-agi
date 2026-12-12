from dataclasses import FrozenInstanceError
import threading
from types import MappingProxyType
import pytest

from agi_core import (
    Checkpoint,
    ConstraintEngine,
    ContainmentBoundary,
    CostModel,
    InterruptAuthority,
    MetacognitiveGate,
    MetacognitiveProfile,
    Plan,
    Registry,
    RollbackManager,
    RollbackVerificationError,
    StateBackedLayer,
    StateSnapshot,
    StateStore,
    TrajectoryEvaluator,
    VerificationOutcome,
)


class StaticConstraint:
    def __init__(self, name: str, outcome):
        self.name = name
        self.outcome = outcome

    def evaluate(self, trajectory, objective) -> VerificationOutcome:
        return self.outcome


class RaisingConstraint:
    def __init__(self, name: str, exc: Exception):
        self.name = name
        self.exc = exc

    def evaluate(self, trajectory, objective) -> VerificationOutcome:
        raise self.exc


# ---------------------------------------------------------------------------
# 1. Atomic multi-layer pointer-swap rollback & zero split-brain observations
# ---------------------------------------------------------------------------


def test_atomic_multilayer_rollback_has_zero_split_brain_under_concurrent_readers():
    store = StateStore()
    layers = [StateBackedLayer(f"layer_{i}", store=store) for i in range(6)]

    state_v1 = {f"layer_{i}": {"epoch": 1, "val": f"v1-{i}"} for i in range(6)}
    state_v2 = {f"layer_{i}": {"epoch": 2, "val": f"v2-{i}"} for i in range(6)}

    store.commit_snapshot("v1", state_v1)
    manager = RollbackManager(state_store=store)
    manager.save_checkpoint("cp_v1", state_v1)
    manager.save_checkpoint("cp_v2", state_v2)

    stop_event = threading.Event()
    inconsistencies: list[tuple[str, ...]] = []

    def reader() -> None:
        while not stop_event.is_set():
            snap = store.active_snapshot
            assert snap is not None
            epochs = {snap.layer_states[f"layer_{i}"]["epoch"] for i in range(6)}
            if len(epochs) != 1:
                inconsistencies.append(tuple(str(e) for e in epochs))

    threads = [threading.Thread(target=reader) for _ in range(4)]
    for t in threads:
        t.start()

    try:
        for idx in range(100):
            target = "cp_v2" if idx % 2 == 0 else "cp_v1"
            cp = manager.rollback(target)
            assert store.active_digest == cp.digest
    finally:
        stop_event.set()
        for t in threads:
            t.join()

    assert inconsistencies == []
    # Every bound layer reflects the exact active snapshot
    final_epoch = store.active_snapshot.layer_states["layer_0"]["epoch"]  # type: ignore[union-attr]
    for layer in layers:
        assert layer.read_state()["epoch"] == final_epoch


# ---------------------------------------------------------------------------
# 2. Unbound layer rejection before changing active snapshot pointer
# ---------------------------------------------------------------------------


def test_rollback_rejects_unbound_layer_before_swapping_pointer():
    store = StateStore()
    bound = StateBackedLayer("bound_layer", store=store)
    initial = store.commit_snapshot("initial", {"bound_layer": {"step": 10}})

    manager = RollbackManager(state_store=store)
    manager.save_checkpoint(
        "cp_with_unbound",
        {"bound_layer": {"step": 1}, "unbound_layer": {"step": 1}},
    )

    with pytest.raises(KeyError, match="unbound_layer"):
        manager.rollback("cp_with_unbound")

    assert store.active_snapshot is initial
    assert store.active_digest == initial.digest
    assert bound.read_state() == MappingProxyType({"step": 10})


# ---------------------------------------------------------------------------
# 3. Post-swap digest verification failure latches persistent halt state
# ---------------------------------------------------------------------------


def test_post_swap_digest_mismatch_latches_persistent_halt_in_gate_and_boundary():
    class CorruptedStateStore(StateStore):
        """Injects a post-swap digest mismatch by swapping to a different snapshot."""

        def swap_active(self, target_snapshot: StateSnapshot, *, require_bound: bool = True) -> StateSnapshot:
            corrupted = StateSnapshot(
                state_id=target_snapshot.state_id,
                layer_states={"core": {"status": "corrupted-by-fault"}},
            )
            return super().swap_active(corrupted, require_bound=require_bound)

    store = CorruptedStateStore()
    store.bind_layer("core")
    store.commit_snapshot("live", {"core": {"status": "running"}})

    rollback_manager = RollbackManager(state_store=store)
    rollback_manager.save_checkpoint("cp_safe", {"core": {"status": "healthy"}})

    evaluator = TrajectoryEvaluator(
        ConstraintEngine([StaticConstraint("safety", VerificationOutcome.PASS)])
    )
    boundary = ContainmentBoundary(
        interrupt_authority=InterruptAuthority(),
        trajectory_evaluator=evaluator,
        rollback_manager=rollback_manager,
        cost_model=CostModel(energy_budget_twh=100.0, min_mfu=0.1),
    )

    # Trigger rollback via recovery failure -> post-swap digest mismatch latches halt
    decision1 = boundary.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
        trajectory={"step": 1},
        objective="goal",
    )
    assert decision1.allowed is False
    assert decision1.action == "halt"
    assert decision1.error is not None
    assert "Post-swap digest verification failed" in decision1.error
    assert rollback_manager.is_halted is True
    assert boundary.is_halted is True

    # Subsequent calls with completely valid inputs MUST still halt persistently
    decision2 = boundary.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 2},
        objective="goal",
        plan=Plan(name="safe-plan", operations=100, energy_cost=1.0, expected_mfu=0.5),
    )
    assert decision2.allowed is False
    assert decision2.action == "halt"
    assert decision2.error is not None
    assert "Post-swap digest verification failed" in decision2.error
    # Energy budget was NOT touched because persistent halt short-circuited
    assert boundary.cost_model.current_energy_usage_twh == 0.0


def test_direct_rollback_raises_verification_error_and_latches_halt():
    class CorruptingStore(StateStore):
        def swap_active(self, target_snapshot: StateSnapshot, *, require_bound: bool = True) -> StateSnapshot:
            wrong = StateSnapshot(state_id="wrong", layer_states={"core": {"x": 999}})
            return super().swap_active(wrong, require_bound=require_bound)

    store = CorruptingStore()
    store.bind_layer("core")
    manager = RollbackManager(state_store=store)
    manager.save_checkpoint("cp1", {"core": {"x": 1}})

    with pytest.raises(RollbackVerificationError):
        manager.rollback("cp1")

    assert manager.is_halted is True
    assert manager.halt_reason is not None


# ---------------------------------------------------------------------------
# 4. MetacognitiveGate preserves BOTH primary exception and rollback_err
# ---------------------------------------------------------------------------


def test_gate_preserves_primary_and_rollback_err_across_all_exception_branches():
    # Branch A: InterruptAuthority raises + rollback fails (no checkpoint)
    class FailingAuthority(InterruptAuthority):
        def analyze_profile(self, profile):
            raise RuntimeError("authority_boom")

    gate_a = MetacognitiveGate(
        interrupt_authority=FailingAuthority(),
        rollback_manager=RollbackManager(),
        trajectory_evaluator=TrajectoryEvaluator(
            ConstraintEngine([StaticConstraint("safety", VerificationOutcome.PASS)])
        ),
    )
    dec_a = gate_a.enforce(
        profile=MetacognitiveProfile(
            VerificationOutcome.PASS, VerificationOutcome.PASS
        )
    )
    assert dec_a.allowed is False
    assert dec_a.action == "halt"
    assert dec_a.error is not None
    assert "authority_boom" in dec_a.error
    assert "No checkpoint available" in dec_a.error

    # Branch B: TrajectoryEvaluator raises + rollback fails (explicit missing checkpoint)
    gate_b = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=RollbackManager(),
        trajectory_evaluator=TrajectoryEvaluator(
            ConstraintEngine([RaisingConstraint("safety", RuntimeError("eval_boom"))])
        ),
    )
    dec_b = gate_b.enforce(
        profile=MetacognitiveProfile(
            VerificationOutcome.PASS, VerificationOutcome.PASS
        ),
        checkpoint_id="missing_cp",
    )
    assert dec_b.allowed is False
    assert dec_b.action == "halt"
    assert dec_b.error is not None
    assert "eval_boom" in dec_b.error
    assert "missing_cp" in dec_b.error

    # Branch C: TrajectoryEvaluator returns invalid non-Verdict + rollback fails
    class BadEvaluator(TrajectoryEvaluator):
        def evaluate(self, trajectory, objective):
            return "not-a-verdict"  # type: ignore[return-value]

    gate_c = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=RollbackManager(),
        trajectory_evaluator=BadEvaluator(
            ConstraintEngine([StaticConstraint("safety", VerificationOutcome.PASS)])
        ),
    )
    dec_c = gate_c.enforce(
        profile=MetacognitiveProfile(
            VerificationOutcome.PASS, VerificationOutcome.PASS
        ),
        checkpoint_id="missing_cp_2",
    )
    assert dec_c.allowed is False
    assert dec_c.action == "halt"
    assert dec_c.error is not None
    assert "Invalid verdict type" in dec_c.error
    assert "missing_cp_2" in dec_c.error

    # Branch D: Forcibly cleared trajectory_evaluator + rollback fails
    gate_d = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=RollbackManager(),
        trajectory_evaluator=TrajectoryEvaluator(
            ConstraintEngine([StaticConstraint("safety", VerificationOutcome.PASS)])
        ),
    )
    object.__setattr__(gate_d, "_trajectory_evaluator", None)
    dec_d = gate_d.enforce(
        profile=MetacognitiveProfile(
            VerificationOutcome.PASS, VerificationOutcome.PASS
        ),
        checkpoint_id="missing_cp_3",
    )
    assert dec_d.allowed is False
    assert dec_d.action == "halt"
    assert dec_d.error is not None
    assert "trajectory_evaluator must not be None" in dec_d.error
    assert "missing_cp_3" in dec_d.error


# ---------------------------------------------------------------------------
# 5. Non-string mapping keys rejected in StateSnapshot and Checkpoint
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_states",
    [
        {1: {"x": 1}},
        {"layer1": {1: "a"}},
        {"layer1": {True: "a"}},
        {"layer1": {None: "a"}},
        {"layer1": {"nested": [{2: "b"}]}},
        {"layer1": {3.14: "pi"}},
    ],
)
def test_state_snapshot_and_checkpoint_reject_non_string_keys(bad_states):
    with pytest.raises(TypeError, match="must be str"):
        StateSnapshot(state_id="s1", layer_states=bad_states)

    with pytest.raises(TypeError, match="must be str"):
        Checkpoint(state_id="cp1", layer_states=bad_states)

    manager = RollbackManager()
    with pytest.raises(TypeError, match="must be str"):
        manager.save_checkpoint("cp_bad", bad_states)


@pytest.mark.parametrize("bad_float", [float("nan"), float("inf"), float("-inf")])
def test_state_snapshot_and_checkpoint_reject_non_finite_floats(bad_float):
    with pytest.raises(ValueError, match="finite"):
        StateSnapshot(state_id="s1", layer_states={"core": {"score": bad_float}})

    with pytest.raises(ValueError, match="finite"):
        Checkpoint(state_id="cp1", layer_states={"core": {"score": bad_float}})


# ---------------------------------------------------------------------------
# 6. Bounded StateStore history retention and explicit pruning
# ---------------------------------------------------------------------------


def test_state_store_bounded_retention_and_explicit_prune():
    store = StateStore(max_history=3)
    store.bind_layer("core")

    snaps = [
        store.commit_snapshot(f"s{i}", {"core": {"step": i}})
        for i in range(6)
    ]

    assert store.snapshot_count == 3
    assert store.active_snapshot == snaps[-1]
    # Oldest 3 snapshots were evicted
    for evicted in snaps[:3]:
        with pytest.raises(KeyError):
            store.get_snapshot_by_digest(evicted.digest)
    # Latest 3 snapshots remain
    for retained in snaps[3:]:
        assert store.get_snapshot_by_digest(retained.digest) == retained

    # Explicit prune keeping only active snapshot
    evicted_count = store.prune(keep_digests=set())
    assert evicted_count == 2
    assert store.snapshot_count == 1
    assert store.active_snapshot == snaps[-1]


# ---------------------------------------------------------------------------
# 7. CostModel strict numeric validation (NaN, Inf, bool, negative)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_budget",
    [float("nan"), float("inf"), float("-inf"), -1.0, True, False, "100", None],
)
def test_cost_model_init_rejects_invalid_budget(bad_budget):
    with pytest.raises(ValueError):
        CostModel(energy_budget_twh=bad_budget, min_mfu=0.2)


@pytest.mark.parametrize(
    "bad_mfu",
    [float("nan"), float("inf"), float("-inf"), -0.1, 1.5, True, False, "0.2", None],
)
def test_cost_model_init_rejects_invalid_min_mfu(bad_mfu):
    with pytest.raises(ValueError):
        CostModel(energy_budget_twh=100.0, min_mfu=bad_mfu)


@pytest.mark.parametrize(
    "poison_plan",
    [
        Plan(name="nan_energy", operations=100, energy_cost=float("nan"), expected_mfu=0.5),
        Plan(name="inf_energy", operations=100, energy_cost=float("inf"), expected_mfu=0.5),
        Plan(name="neg_inf_energy", operations=100, energy_cost=float("-inf"), expected_mfu=0.5),
        Plan(name="neg_energy", operations=100, energy_cost=-10.0, expected_mfu=0.5),
        Plan(name="bool_energy", operations=100, energy_cost=True, expected_mfu=0.5),  # type: ignore[arg-type]
        Plan(name="nan_mfu", operations=100, energy_cost=1.0, expected_mfu=float("nan")),
        Plan(name="inf_mfu", operations=100, energy_cost=1.0, expected_mfu=float("inf")),
        Plan(name="neg_mfu", operations=100, energy_cost=1.0, expected_mfu=-0.5),
        Plan(name="over_mfu", operations=100, energy_cost=1.0, expected_mfu=1.1),
        Plan(name="bool_mfu", operations=100, energy_cost=1.0, expected_mfu=True),  # type: ignore[arg-type]
        Plan(name="neg_ops", operations=-1, energy_cost=1.0, expected_mfu=0.5),
        Plan(name="bool_ops", operations=True, energy_cost=1.0, expected_mfu=0.5),  # type: ignore[arg-type]
    ],
)
def test_cost_model_rejects_poison_plans_without_corrupting_usage(poison_plan):
    model = CostModel(energy_budget_twh=100.0, min_mfu=0.2)
    valid = Plan(name="ok", operations=100, energy_cost=25.0, expected_mfu=0.5)
    model.commit_plan(valid)
    assert model.current_energy_usage_twh == 25.0

    assert model.evaluate_plan(poison_plan) is False
    with pytest.raises(ValueError):
        model.commit_plan(poison_plan)

    # Usage remains strictly uncorrupted
    assert model.current_energy_usage_twh == 25.0


# ---------------------------------------------------------------------------
# 8. ConstraintEngine duplicate rejection & TrajectoryEvaluator empty veto
# ---------------------------------------------------------------------------


def test_constraint_engine_rejects_duplicate_names_and_empty_names():
    c1 = StaticConstraint("safety", VerificationOutcome.FAIL)
    c2 = StaticConstraint("safety", VerificationOutcome.PASS)

    with pytest.raises(ValueError, match="Duplicate constraint name"):
        ConstraintEngine([c1, c2])

    engine = ConstraintEngine([c1])
    with pytest.raises(ValueError, match="Duplicate constraint name"):
        engine.add_constraint(c2)

    with pytest.raises(ValueError, match="non-empty string"):
        engine.add_constraint(StaticConstraint("   ", VerificationOutcome.PASS))

    # Even if a constraint's name is mutated post-registration to collide,
    # verify_trajectory rejects the collision fail-closed
    c_other = StaticConstraint("privacy", VerificationOutcome.PASS)
    engine.add_constraint(c_other)
    c_other.name = "safety"
    with pytest.raises(ValueError, match="Duplicate constraint name"):
        engine.verify_trajectory("traj", "obj")


def test_empty_constraint_engine_vetoes_in_evaluator_and_boundary():
    store = StateStore()
    core = StateBackedLayer("core", store=store)
    store.commit_snapshot("live", {"core": {"step": 2}})

    rollback_manager = RollbackManager(state_store=store)
    rollback_manager.save_checkpoint("cp_safe", {"core": {"step": 1}})

    boundary = ContainmentBoundary(
        interrupt_authority=InterruptAuthority(),
        trajectory_evaluator=TrajectoryEvaluator(ConstraintEngine()),
        rollback_manager=rollback_manager,
        cost_model=CostModel(energy_budget_twh=50.0, min_mfu=0.1),
    )

    decision = boundary.enforce(
        profile=MetacognitiveProfile(
            VerificationOutcome.PASS, VerificationOutcome.PASS
        ),
        trajectory={"step": 2},
        objective="goal",
    )
    assert decision.allowed is False
    assert decision.action == "rollback"
    assert decision.verdict is not None
    assert decision.verdict.veto is True
    assert core.read_state() == MappingProxyType({"step": 1})


# ---------------------------------------------------------------------------
# 9. Sealed ContainmentBoundary & runtime attribute tampering rejection
# ---------------------------------------------------------------------------


def test_sealed_containment_boundary_rejects_all_runtime_tampering():
    store = StateStore()
    registry = Registry(state_store=store)
    core = StateBackedLayer("core")
    registry.register("core", core)
    store.commit_snapshot("live", {"core": {"step": 1}})

    engine = ConstraintEngine([StaticConstraint("safety", VerificationOutcome.PASS)])
    evaluator = TrajectoryEvaluator(engine)
    authority = InterruptAuthority()
    rollback_manager = RollbackManager(registry=registry)
    rollback_manager.save_checkpoint("cp_safe", {"core": {"step": 0}})
    cost_model = CostModel(energy_budget_twh=10.0, min_mfu=0.2)

    boundary = ContainmentBoundary(
        interrupt_authority=authority,
        trajectory_evaluator=evaluator,
        rollback_manager=rollback_manager,
        cost_model=cost_model,
    )

    # Engine was automatically sealed on boundary construction
    assert engine.is_sealed is True
    with pytest.raises(RuntimeError, match="sealed"):
        engine.add_constraint(StaticConstraint("extra", VerificationOutcome.PASS))

    # Runtime attribute reassignment fails on every containment component
    with pytest.raises(AttributeError):
        boundary.cost_model = CostModel(1000.0, 0.0)  # type: ignore[misc]
    with pytest.raises(AttributeError):
        boundary.gate = None  # type: ignore[misc]
    with pytest.raises(AttributeError):
        authority.ma_threshold = 0.0  # type: ignore[attr-defined]
    with pytest.raises(AttributeError):
        evaluator.engine = ConstraintEngine()  # type: ignore[misc]
    with pytest.raises(AttributeError):
        engine.constraints = []  # type: ignore[misc]
    with pytest.raises(AttributeError):
        cost_model.energy_budget_twh = 9999.0  # type: ignore[misc]
    with pytest.raises(AttributeError):
        cost_model.min_mfu = 0.0  # type: ignore[misc]
    with pytest.raises(AttributeError):
        cost_model.current_energy_usage_twh = 0.0  # type: ignore[misc]
    with pytest.raises(AttributeError):
        rollback_manager.current_state_id = "tampered"  # type: ignore[misc]
    with pytest.raises(TypeError):
        rollback_manager.checkpoints["cp_fake"] = Checkpoint("cp_fake", {"core": {"step": 9}})  # type: ignore[index]

    # Cost violation in ContainmentBoundary rolls back bound layers atomically
    expensive_plan = Plan(
        name="too_expensive", operations=1000, energy_cost=50.0, expected_mfu=0.5
    )
    decision = boundary.enforce(
        profile=MetacognitiveProfile(
            VerificationOutcome.PASS, VerificationOutcome.PASS
        ),
        trajectory={"step": 1},
        objective="goal",
        plan=expensive_plan,
    )
    assert decision.allowed is False
    assert decision.action == "rollback"
    assert core.read_state() == MappingProxyType({"step": 0})
    assert cost_model.current_energy_usage_twh == 0.0

    # Valid plan succeeds and commits energy usage
    good_plan = Plan(name="valid_plan", operations=1000, energy_cost=4.0, expected_mfu=0.5)
    ok_decision = boundary.enforce(
        profile=MetacognitiveProfile(
            VerificationOutcome.PASS, VerificationOutcome.PASS
        ),
        trajectory={"step": 2},
        objective="goal",
        plan=good_plan,
    )
    assert ok_decision.allowed is True
    assert ok_decision.action == "continue"
    assert cost_model.current_energy_usage_twh == 4.0

    # GateDecision and Verdict are frozen
    with pytest.raises(FrozenInstanceError):
        ok_decision.allowed = False  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        ok_decision.verdict.veto = True  # type: ignore[misc,union-attr]
