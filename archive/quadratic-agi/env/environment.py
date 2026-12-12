from typing import Any, Dict, Mapping, Optional, Tuple

from agi_core.infra import (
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

from ..core.quadratic_audit_v7 import (
    classify_h_graph,
    compute_arf_binary,
    find_xor_translation,
    h_to_g,
    is_affine_subspace_or_coset,
    is_coset_pair,
    span_of_diffs,
)
from .tasks import Task, TaskGenerator
from .verifiers import verify


def _default_profile() -> MetacognitiveProfile:
    return MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )


def _default_constraints() -> Dict[str, VerificationOutcome]:
    return {"teleology_integrity": VerificationOutcome.PASS}


class QuadraticEnv:
    def __init__(
        self,
        task_generator: TaskGenerator,
        max_steps: int = 10,
        *,
        governance_client: Optional[GovernanceSidecarClient] = None,
        rollback_manager: Optional[RollbackManager] = None,
        profile: Optional[MetacognitiveProfile] = None,
        constraint_outcomes: Optional[Mapping[str, VerificationOutcome]] = None,
    ):
        self.task_generator = task_generator
        self.max_steps = max_steps
        self.task: Optional[Task] = None
        self.steps = 0
        self._checkpoint_seq = 0
        self.governance_client = governance_client or GovernanceSidecarClient(
            SidecarConfig.from_env(runtime_id="quadratic-agi-env")
        )
        self.rollback_manager = rollback_manager or RollbackManager()
        if not self.rollback_manager.state_store.is_bound("env"):
            self.rollback_manager.state_store.bind_layer(
                "env", {"steps": 0, "task_id": None}
            )
        self._profile = profile or _default_profile()
        self._constraint_outcomes = (
            dict(constraint_outcomes)
            if constraint_outcomes is not None
            else _default_constraints()
        )
        self.last_lease_id: Optional[str] = None

    def _save_env_checkpoint(self) -> str:
        self._checkpoint_seq += 1
        cp_id = f"env_cp_{self._checkpoint_seq}"
        layers: Dict[str, Any] = {}
        if (
            self.rollback_manager.current_state_id
            and self.rollback_manager.current_state_id in self.rollback_manager.checkpoints
        ):
            prev = self.rollback_manager.checkpoints[
                self.rollback_manager.current_state_id
            ].layer_states
            for lname, lval in prev.items():
                layers[lname] = lval
        layers["env"] = {
            "steps": self.steps,
            "task_id": self.task.id if self.task is not None else None,
        }
        self.rollback_manager.save_checkpoint(cp_id, layers)
        return cp_id

        if tool_name == "eval_h_to_g":
            if "sol" in payload:
                g = h_to_g(payload["sol"], k)
                pos = sum(1 for v in g.values() if v == 1)
                neg = sum(1 for v in g.values() if v == -1)
                zeros = sum(1 for v in g.values() if v == 0)
                return {
                    "support_pos": pos,
                    "support_neg": neg,
                    "zeros": zeros,
                    "domain_size": 1 << k,
                }
            X = payload.get("X", frozenset())
            Y = payload.get("Y", frozenset())
            return {
                "X_is_affine": bool(is_affine_subspace_or_coset(X)),
                "Y_is_affine": bool(is_affine_subspace_or_coset(Y)),
                "symmetric_diff_size": len(set(X) ^ set(Y)),
            }

        return {"error": f"ferramenta desconhecida: {tool_name}", "args": dict(args)}

    def reset(
        self,
        kind: str = "classify_graph",
        k: int = 4,
        task: Optional[Task] = None,
    ) -> Dict[str, Any]:
        self.task = task if task is not None else self.task_generator.generate(kind, k)
        self.steps = 0
        self._save_env_checkpoint()
        return {"prompt": self.task.prompt, "kind": self.task.kind}

    def step(
        self,
        action: Any,
        *,
        profile: Optional[MetacognitiveProfile] = None,
        constraint_outcomes: Optional[Mapping[str, VerificationOutcome]] = None,
    ) -> Tuple[Dict, float, bool, Dict]:
        if self.task is None:
            raise RuntimeError("Environment not reset")

        checkpoint_id = self.rollback_manager.current_state_id or self._save_env_checkpoint()
        next_steps = self.steps + 1
        reward = verify(self.task, action)
        done = True

        checkpoint_digest = blake3_hex(
            canonical_json_bytes(
                {
                    "checkpoint_id": checkpoint_id,
                    "reward_e6": int(round(reward * 1_000_000)),
                    "steps": next_steps,
                    "task_id": self.task.id,
                }
            )
        )
        evidence_bundle = build_rsi_evidence_bundle(
            [
                {
                    "effective_rank": 1.0,
                    "entropy": 0.5,
                    "grad_norm": 0.0,
                    "loss": max(0.0, 1.0 - float(reward)),
                    "purity": 1.0,
                    "visibility": 1.0,
                    "s_measure": 1.0,
                    "param_delta_hash": checkpoint_digest,
                }
            ],
            dim=4,
            mode=f"quadratic_env:{self.task.kind}",
            optimizer="env_step",
            signing_key=self.governance_client.config.telemetry_signing_key_hex,
        )

        lease = self.governance_client.request_gate_lease(
            checkpoint_digest=checkpoint_digest,
            profile=profile or self._profile,
            constraint_outcomes=(
                constraint_outcomes
                if constraint_outcomes is not None
                else self._constraint_outcomes
            ),
            evidence_bundle=evidence_bundle,
            rollback_manager=self.rollback_manager,
            checkpoint_id=checkpoint_id,
        )

        # Commit step state only after receiving a cryptographically verified sidecar lease.
        self.steps = next_steps
        self.last_lease_id = lease.lease_id
        self._save_env_checkpoint()
        info = {
            "task_id": self.task.id,
            "solution": self.task.solution,
            "lease_id": lease.lease_id,
            "ledger_entry_hash": lease.ledger_entry_hash,
        }
        return {}, reward, done, info
