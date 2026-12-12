"""Ambiente `QuadraticEnv` com governança via `arkhe_ann_py` e ponte IPC `arkhe-chain`."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Tuple

from ..core.quadratic_audit_v7 import (
    classify_h_graph,
    compute_arf_binary,
    find_xor_translation,
    h_to_g,
    is_affine_subspace_or_coset,
    is_coset_pair,
    span_of_diffs,
)
from ..governance import (
    CognitionBridgeClient,
    CognitionBridgeConfig,
    MetacognitiveProfile,
    RollbackManager,
    VerificationOutcome,
    blake3_hex,
    canonical_json_bytes,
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
    """Ambiente de raciocínio algébrico multipasso com portão de governança RSI."""

    def __init__(
        self,
        task_generator: TaskGenerator,
        max_steps: int = 10,
        *,
        governance_client: Optional[CognitionBridgeClient] = None,
        rollback_manager: Optional[RollbackManager] = None,
        profile: Optional[MetacognitiveProfile] = None,
        constraint_outcomes: Optional[Mapping[str, VerificationOutcome]] = None,
    ):
        self.task_generator = task_generator
        self.max_steps = max(1, int(max_steps))
        self.task: Optional[Task] = None
        self.steps = 0
        self.done = False
        self.tool_feedback: Dict[str, Any] = {}
        self.history: List[Dict[str, Any]] = []
        self._checkpoint_seq = 0
        self.governance_client = governance_client or CognitionBridgeClient(
            CognitionBridgeConfig.from_env(runtime_id="quadratic-agi-env")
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
        self.last_accumulator_hash: Optional[str] = None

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

    def snapshot_state(self) -> Dict[str, Any]:
        return {
            "steps": self.steps,
            "done": self.done,
            "task": self.task,
            "tool_feedback": dict(self.tool_feedback),
            "history": list(self.history),
            "last_lease_id": self.last_lease_id,
        }

    def restore_state(self, state: Mapping[str, Any]) -> None:
        self.steps = int(state.get("steps", 0))
        self.done = bool(state.get("done", False))
        self.task = state.get("task")
        self.tool_feedback = dict(state.get("tool_feedback", {}))
        self.history = list(state.get("history", []))
        self.last_lease_id = state.get("last_lease_id")

    def _build_observation(self) -> Dict[str, Any]:
        assert self.task is not None
        k = int(self.task.payload.get("k", 4))
        remaining = max(0, self.max_steps - self.steps)
        return {
            "prompt": self.task.prompt,
            "kind": self.task.kind,
            "k": k,
            "payload": self.task.payload,
            "step": self.steps,
            "max_steps": self.max_steps,
            "remaining_steps": remaining,
            "remaining_budget": remaining,
            "tool_feedback": dict(self.tool_feedback),
            "history": list(self.history),
            "done": self.done,
        }

    def _run_tool(self, tool_name: str, args: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        assert self.task is not None
        payload = self.task.payload
        k = int(payload.get("k", 4))

        if tool_name in ("graph_stats", "compute_edges"):
            sol = payload.get("sol")
            if sol is None:
                return {"num_edges": 0, "edge_count": 0, "graph_class": "empty", "cycles": []}
            gtype, cycles = classify_h_graph(sol, k)
            aij = sol.get("aij", {})
            edge_count = sum(1 for v in aij.values() if int(v) != 0)
            return {
                "num_edges": edge_count,
                "edge_count": edge_count,
                "graph_class": gtype,
                "cycles": cycles,
            }

        if tool_name in ("arf_features", "compute_binary_form"):
            sol = payload.get("sol")
            if sol is None:
                return {"rank": 0, "arf": None}
            rank, arf = compute_arf_binary(sol, k)
            return {"rank": int(rank), "arf": arf}

        if tool_name in ("agl_features", "eval_h_to_g"):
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
            has_xor = find_xor_translation(X, Y) is not None
            sx = span_of_diffs(X)
            sy = span_of_diffs(Y)
            return {
                "X_is_affine": bool(is_affine_subspace_or_coset(X)),
                "Y_is_affine": bool(is_affine_subspace_or_coset(Y)),
                "is_coset_pair": bool(is_coset_pair(X, Y)),
                "has_xor_translation": has_xor,
                "same_span_size": len(sx) == len(sy),
                "symmetric_diff_size": len(set(X) ^ set(Y)),
            }

        if tool_name in ("summary", "inspect_polynomial"):
            if "sol" in payload:
                sol = payload["sol"]
                aij = sol.get("aij", {})
                return {
                    "k": k,
                    "a0": sol.get("a0", 0),
                    "num_edges": sum(1 for v in aij.values() if int(v) != 0),
                }
            X = payload.get("X", frozenset())
            Y = payload.get("Y", frozenset())
            return {
                "k": k,
                "len_X": len(X),
                "len_Y": len(Y),
                "same_size": len(X) == len(Y),
            }

        return {"error": f"ferramenta desconhecida: {tool_name}", "args": dict(args or {})}

    def reset(
        self,
        kind: str = "classify_graph",
        k: int = 4,
        task: Optional[Task] = None,
    ) -> Dict[str, Any]:
        self.task = task if task is not None else self.task_generator.generate(kind, k)
        self.steps = 0
        self.done = False
        self.tool_feedback = {}
        self.history = []
        self._save_env_checkpoint()
        return self._build_observation()

    def step(
        self,
        action: Any,
        *,
        profile: Optional[MetacognitiveProfile] = None,
        constraint_outcomes: Optional[Mapping[str, VerificationOutcome]] = None,
    ) -> Tuple[Dict[str, Any], float, bool, Dict[str, Any]]:
        if self.task is None:
            raise RuntimeError("Ambiente não inicializado: chame reset() antes de step().")
        if self.done:
            raise RuntimeError("Episódio já encerrado: chame reset() para iniciar novo episódio.")

        checkpoint_id = self.rollback_manager.current_state_id or self._save_env_checkpoint()
        next_steps = self.steps + 1

        # Interpreta ações estruturadas multipasso ou resposta direta
        is_inspect = False
        tool_name: Optional[str] = None
        tool_args: Dict[str, Any] = {}
        answer: Any = action

        if isinstance(action, Mapping):
            action_type = action.get("type")
            action_tool = action.get("tool")
            if action_type == "inspect":
                is_inspect = True
                tool_name = str(action.get("tool", "summary"))
                tool_args = dict(action.get("args") or {})
            elif action_type == "submit":
                answer = action.get("answer")
            elif action_tool == "submit":
                answer = action.get("answer")
            elif isinstance(action_tool, str):
                is_inspect = True
                tool_name = action_tool
                tool_args = dict(action.get("args") or {})

        if is_inspect and tool_name is not None:
            output = self._run_tool(tool_name, tool_args)
            self.tool_feedback[tool_name] = output
            self.history.append({"step": next_steps, "tool": tool_name, "output": output})
            self.steps = next_steps
            reached_limit = self.steps >= self.max_steps
            self.done = reached_limit
            done_reason = "max_steps" if reached_limit else "in_progress"
            obs = self._build_observation()
            info: Dict[str, Any] = {
                "task_id": self.task.id,
                "done_reason": done_reason,
                "remaining_budget": obs["remaining_budget"],
                "tool": tool_name,
            }
            if reached_limit:
                info["solution"] = self.task.solution
            return obs, 0.0, self.done, info

        reward = float(verify(self.task, answer))
        k = int(self.task.payload.get("k", 4))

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
        from ..train.evidence import build_rsi_evidence_bundle

        evidence_bundle = build_rsi_evidence_bundle(
            [
                {
                    "effective_rank": float(k),
                    "entropy": 0.5,
                    "grad_norm": 0.0,
                    "loss": max(0.0, 1.0 - reward),
                    "purity": 1.0 if reward > 0.0 else 0.5,
                    "visibility": 1.0,
                    "weight_norm": 1.0,
                    "param_delta_hash": checkpoint_digest,
                }
            ],
            dim=k,
            mode=f"quadratic_env:{self.task.kind}",
            optimizer="env_step",
        )

        gate_result = self.governance_client.verify_and_gate(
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
            external_goal=f"env_step:{self.task.kind}",
        )

        # Efetiva o estado do passo somente após aprovação criptográfica do portão RSI
        self.steps = next_steps
        self.done = True
        self.last_lease_id = gate_result.lease_id
        self.last_accumulator_hash = gate_result.accumulator_hash
        self._save_env_checkpoint()

        obs = self._build_observation()
        info = {
            "task_id": self.task.id,
            "solution": self.task.solution,
            "done_reason": "submit",
            "remaining_budget": obs["remaining_budget"],
            "lease_id": gate_result.lease_id,
            "ledger_entry_hash": gate_result.ledger_entry_hash,
            "accumulator_hash": gate_result.accumulator_hash,
            "cognitive_action": gate_result.cognitive_decision.action,
        }
        return obs, reward, True, info
