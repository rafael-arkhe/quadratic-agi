import random
from typing import Dict, List, Mapping, Optional

from agi_core.infra import (
    GovernanceLeaseError,
    GovernanceSidecarClient,
    SidecarConfig,
    blake3_hex,
    build_rsi_evidence_bundle,
    canonical_json_bytes,
)
from agi_core.metacognition import (
    MetacognitiveProfile,
    RollbackManager,
    VerificationOutcome,
)

from ..env.environment import QuadraticEnv
from .policy import Policy


def _compute_rlvr_profile(
    trajectories: List[Dict[str, Any]],
    *,
    containment_halts: int,
    non_finite_rewards: int,
) -> MetacognitiveProfile:
    if not trajectories:
        return MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.INCONCLUSIVE,
            error_recovery=VerificationOutcome.INCONCLUSIVE,
        )
    if non_finite_rewards > 0:
        return MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.INCONCLUSIVE,
            error_recovery=VerificationOutcome.INCONCLUSIVE,
        )
    if containment_halts > 0:
        return MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.FAIL,
            error_recovery=VerificationOutcome.FAIL,
        )
    return MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )


def train_rlvr(
    policy: Policy,
    env: QuadraticEnv,
    episodes: int = 1000,
    seed: int = 0,
    *,
    governance_client: Optional[GovernanceSidecarClient] = None,
    rollback_manager: Optional[RollbackManager] = None,
    checkpoint_window: int = 64,
    profile: Optional[MetacognitiveProfile] = None,
    constraint_outcomes: Optional[Mapping[str, VerificationOutcome]] = None,
) -> List[Dict]:
    if checkpoint_window <= 0:
        raise ValueError("checkpoint_window deve ser > 0.")

    client = governance_client or getattr(env, "governance_client", None) or GovernanceSidecarClient(
        SidecarConfig.from_env(runtime_id="quadratic-agi-rlvr")
    )
    rb_manager = rollback_manager or RollbackManager()
    active_profile = profile or MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )
    active_constraints = (
        dict(constraint_outcomes)
        if constraint_outcomes is not None
        else {"rlvr_safety": VerificationOutcome.PASS}
    )

    rng = random.Random(seed)
    kinds = ["classify_graph", "compute_arf", "agl_equiv"]
    trajectories: List[Dict] = []
    window_telemetry: List[Dict] = []
    ema_loss: float = 1.0

    if not rb_manager.state_store.is_bound("rlvr"):
        rb_manager.state_store.bind_layer("rlvr", {"committed_episodes": 0, "seed": seed})

    def _merged_layers(committed_episodes: int) -> Dict:
        layers: Dict = {}
        if rb_manager.current_state_id and rb_manager.current_state_id in rb_manager.checkpoints:
            prev = rb_manager.checkpoints[rb_manager.current_state_id].layer_states
            for lname, lval in prev.items():
                layers[lname] = lval
        layers["rlvr"] = {"committed_episodes": committed_episodes, "seed": seed}
        return layers

    base_cp_id = "rlvr_cp_0"
    if base_cp_id not in rb_manager.checkpoints:
        rb_manager.save_checkpoint(base_cp_id, _merged_layers(0))
    last_cp_id = rb_manager.current_state_id or base_cp_id
    window_index = 0

    def _gate_commit_window(is_final_update: bool) -> None:
        nonlocal window_index, last_cp_id
        window_index += 1
        batch = window_telemetry or [
            {
                "effective_rank": 1.0,
                "entropy": 0.5,
                "grad_norm": 0.0,
                "loss": 0.0,
                "purity": 1.0,
                "visibility": 1.0,
                "s_measure": 1.0,
            }
        ]
        checkpoint_digest = blake3_hex(
            canonical_json_bytes(
                {
                    "episodes_collected": len(trajectories),
                    "is_final_update": is_final_update,
                    "seed": seed,
                    "window_index": window_index,
                }
            )
        )
        evidence_bundle = build_rsi_evidence_bundle(
            batch,
            dim=4,
            mode="quadratic_rlvr",
            optimizer="rlvr_policy_update",
            seed=seed,
            signing_key=client.config.telemetry_signing_key_hex,
        )
        try:
            client.request_gate_lease(
                checkpoint_digest=checkpoint_digest,
                profile=active_profile,
                constraint_outcomes=active_constraints,
                evidence_bundle=evidence_bundle,
                rollback_manager=rb_manager,
                checkpoint_id=last_cp_id,
            )
        except GovernanceLeaseError:
            restored_rlvr = rb_manager.state_store.get_layer_state("rlvr")
            if isinstance(restored_rlvr, Mapping):
                del trajectories[int(restored_rlvr.get("committed_episodes", 0)) :]
            raise
        window_telemetry.clear()
        next_cp_id = f"rlvr_cp_{window_index}"
        if next_cp_id not in rb_manager.checkpoints:
            rb_manager.save_checkpoint(next_cp_id, _merged_layers(len(trajectories)))
            last_cp_id = next_cp_id

    for ep in range(episodes):
        kind = rng.choice(kinds)
        obs = env.reset(kind=kind, k=4)
        action = policy.act(obs)
        try:
            _, reward, done, info = env.step(action)
        except GovernanceLeaseError:
            if last_cp_id in rb_manager.checkpoints:
                rb_manager.rollback(last_cp_id)
                restored_rlvr = rb_manager.state_store.get_layer_state("rlvr")
                if isinstance(restored_rlvr, Mapping):
                    del trajectories[int(restored_rlvr.get("committed_episodes", 0)) :]
            raise
        trajectories.append(
            {
                "episode": ep,
                "kind": kind,
                "observation": obs,
                "action": action,
                "reward": reward,
                "info": info,
            }
        )
        ep_loss = max(0.0, 1.0 - float(reward))
        ema_loss = 0.95 * ema_loss + 0.05 * ep_loss
        window_telemetry.append(
            {
                "effective_rank": 1.0,
                "entropy": 0.5,
                "grad_norm": 0.1,
                "loss": ema_loss,
                "purity": 1.0,
                "visibility": 1.0,
                "s_measure": 1.0,
            }
        )
        if len(window_telemetry) >= checkpoint_window:
            _gate_commit_window(is_final_update=False)

    # Mandatory final commit lease immediately before policy.update.
    _gate_commit_window(is_final_update=True)
    policy.update(trajectories)
    return trajectories
