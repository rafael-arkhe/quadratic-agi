from abc import ABC, abstractmethod
import copy
import hashlib
import math
import random
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    import torch
    import torch.nn as nn
    from torch.distributions import Categorical

    HAS_TORCH = True
except ImportError:  # pragma: no cover - exercitado sem extra [train]
    torch = None  # type: ignore[assignment]
    nn = None  # type: ignore[assignment]
    Categorical = None  # type: ignore[assignment]
    HAS_TORCH = False


TASK_KINDS: Tuple[str, ...] = ("classify_graph", "compute_arf", "agl_equiv")
INTERMEDIATE_TOOLS: Tuple[str, ...] = (
    "inspect_polynomial",
    "compute_edges",
    "compute_binary_form",
    "eval_h_to_g",
)

CLASSIFY_CANDIDATES: Tuple[Tuple[str, List[int]], ...] = (
    ("empty", []),
    ("edge", []),
    ("edges_2", []),
    ("edges_3", []),
    ("edges_4", []),
    ("cycle_3", [3]),
    ("cycle_3_with_edges", [3]),
    ("cycle_4", [4]),
    ("cycle_4_with_edges", [4]),
    ("multi_cycle_2", [3, 3]),
)

ARF_CANDIDATES: Tuple[Tuple[int, Optional[int]], ...] = (
    (0, None),
    (1, None),
    (2, 0),
    (2, 1),
    (2, None),
    (3, None),
    (4, 0),
    (4, 1),
    (4, None),
)

AGL_CANDIDATES: Tuple[bool, ...] = (True, False)


def _build_action_catalog() -> List[Dict[str, Any]]:
    catalog: List[Dict[str, Any]] = []
    for tool in INTERMEDIATE_TOOLS:
        catalog.append({"kind": "tool", "tool": tool})
    catalog.append({"kind": "submit_tool_graph", "task_kind": "classify_graph"})
    for cand in CLASSIFY_CANDIDATES:
        catalog.append({"kind": "submit", "task_kind": "classify_graph", "answer": cand})
    catalog.append({"kind": "submit_tool_arf", "task_kind": "compute_arf"})
    for cand in ARF_CANDIDATES:
        catalog.append({"kind": "submit", "task_kind": "compute_arf", "answer": cand})
    for cand in AGL_CANDIDATES:
        catalog.append({"kind": "submit", "task_kind": "agl_equiv", "answer": cand})
    return catalog


ACTION_CATALOG: List[Dict[str, Any]] = _build_action_catalog()
NUM_ACTIONS: int = len(ACTION_CATALOG)
DEFAULT_MAX_K: int = 8
# Dimensão fixa: 3 (kind) + 3 (k, step, remaining) + 1 (a0) + max_k (a)
# + 8 (estatísticas de aij/grafo) + 4 (estatísticas AGL X/Y) + 4 (histórico de ferramentas)
# + 4 (saídas numéricas resumidas das ferramentas)
FEATURE_DIM: int = 3 + 3 + 1 + DEFAULT_MAX_K + 8 + 4 + len(INTERMEDIATE_TOOLS) + 4


def encode_observation(
    observation: Dict[str, Any],
    max_k: int = DEFAULT_MAX_K,
) -> List[float]:
    """Codifica observação estruturada (polinômio quadrático + histórico) em vetor fixo."""
    kind = str(observation.get("kind", ""))
    kind_vec = [1.0 if kind == tk else 0.0 for tk in TASK_KINDS]

    k = int(observation.get("k", 4))
    step = int(observation.get("step", 0))
    max_steps = max(1, int(observation.get("max_steps", 1)))
    remaining = int(observation.get("remaining_steps", max(0, max_steps - step)))
    meta_vec = [
        min(float(k) / float(max_k), 2.0),
        float(step) / float(max_steps),
        float(remaining) / float(max_steps),
    ]

    payload = observation.get("payload") or {}
    a0_val = 0.0
    a_vec = [0.0] * max_k
    poly_stats = [0.0] * 8
    agl_stats = [0.0] * 4

    if "sol" in payload:
        sol = payload["sol"]
        a0_val = float(sol.get("a0", 0)) / 4.0
        a_list = sol.get("a", [])
        for idx in range(min(max_k, len(a_list))):
            a_vec[idx] = float(a_list[idx]) / 4.0

        aij = sol.get("aij", {})
        nonzero = [int(v) for v in aij.values() if int(v) != 0]
        odd_edges = [int(v) for v in aij.values() if int(v) % 2 != 0]
        max_pairs = max(1, k * (k - 1) // 2)
        degrees = [0] * max(1, k)
        for pair, val in aij.items():
            if int(val) != 0 and isinstance(pair, (tuple, list)) and len(pair) == 2:
                i, j = int(pair[0]), int(pair[1])
                if 0 <= i < k:
                    degrees[i] += 1
                if 0 <= j < k:
                    degrees[j] += 1
        max_deg = max(degrees) if degrees else 0
        deg_ge_2 = sum(1 for d in degrees if d >= 2)
        mean_abs = (sum(abs(v) for v in nonzero) / len(nonzero)) / 4.0 if nonzero else 0.0
        mean_signed = (sum(nonzero) / len(nonzero)) / 4.0 if nonzero else 0.0
        poly_stats = [
            float(len(nonzero)) / float(max_pairs),
            float(len(odd_edges)) / float(max_pairs),
            mean_abs,
            mean_signed,
            float(max_deg) / float(max(1, k)),
            float(deg_ge_2) / float(max(1, k)),
            1.0 if len(nonzero) == 0 else 0.0,
            1.0 if len(nonzero) == 1 else 0.0,
        ]
    else:
        X = payload.get("X", [])
        Y = payload.get("Y", [])
        domain = float(max(1, 1 << min(k, 12)))
        sx = set(X)
        sy = set(Y)
        agl_stats = [
            float(len(sx)) / domain,
            float(len(sy)) / domain,
            1.0 if len(sx) == len(sy) else 0.0,
            float(len(sx ^ sy)) / domain,
        ]

    history = observation.get("history") or []
    called_tools = {str(h.get("tool", "")) for h in history}
    tool_flags = [1.0 if tool in called_tools else 0.0 for tool in INTERMEDIATE_TOOLS]

    # Resumo numérico das saídas já obtidas no histórico de ferramentas
    hist_edge_count = 0.0
    hist_rank = 0.0
    hist_arf = 0.0
    hist_xor_or_coset = 0.0
    for item in history:
        out = item.get("output")
        if not isinstance(out, dict):
            continue
        if "edge_count" in out:
            hist_edge_count = min(float(out["edge_count"]) / 10.0, 2.0)
        if "rank" in out:
            hist_rank = float(out["rank"]) / float(max(1, max_k))
        if "arf" in out:
            arf = out["arf"]
            hist_arf = 0.0 if arf is None else (1.0 if arf == 1 else -1.0)
        if "has_xor_translation" in out:
            hist_xor_or_coset = 1.0 if out["has_xor_translation"] else -1.0
        elif "same_span_size" in out and hist_xor_or_coset == 0.0:
            hist_xor_or_coset = 0.5 if out["same_span_size"] else -0.5

    hist_summary = [hist_edge_count, hist_rank, hist_arf, hist_xor_or_coset]
    return kind_vec + meta_vec + [a0_val] + a_vec + poly_stats + agl_stats + tool_flags + hist_summary


def _find_tool_output(observation: Dict[str, Any], tool_name: str) -> Optional[Dict[str, Any]]:
    for item in reversed(observation.get("history") or []):
        if item.get("tool") == tool_name and isinstance(item.get("output"), dict):
            return item["output"]
    return None


def valid_action_mask(observation: Dict[str, Any]) -> List[bool]:
    """Retorna máscara booleana das ações válidas para o estado atual."""
    kind = str(observation.get("kind", ""))
    remaining = int(observation.get("remaining_steps", 1))
    history = observation.get("history") or []
    called_tools = {str(h.get("tool", "")) for h in history}
    has_graph_out = _find_tool_output(observation, "compute_edges") is not None
    has_arf_out = _find_tool_output(observation, "compute_binary_form") is not None

    mask: List[bool] = []
    for spec in ACTION_CATALOG:
        spec_kind = spec["kind"]
        if spec_kind == "tool":
            # Não permite ferramenta intermediária no último passo nem repetição trivial
            allow_tool = remaining > 1 and spec["tool"] not in called_tools
            mask.append(allow_tool)
        elif spec_kind == "submit_tool_graph":
            mask.append(kind == "classify_graph" and has_graph_out)
        elif spec_kind == "submit_tool_arf":
            mask.append(kind == "compute_arf" and has_arf_out)
        else:
            mask.append(spec["task_kind"] == kind)

    if not any(mask):
        # Fallback seguro: habilita todas as submissões
        mask = [spec["kind"] == "submit" for spec in ACTION_CATALOG]
    return mask


def action_index_to_env_action(action_idx: int, observation: Dict[str, Any]) -> Dict[str, Any]:
    """Converte um índice discreto do catálogo em ação estruturada do QuadraticEnv."""
    spec = ACTION_CATALOG[action_idx]
    spec_kind = spec["kind"]
    if spec_kind == "tool":
        return {"tool": spec["tool"], "args": {}}
    if spec_kind == "submit_tool_graph":
        out = _find_tool_output(observation, "compute_edges") or {}
        gtype = out.get("graph_class", "empty")
        cycles = list(out.get("cycles", []))
        return {"tool": "submit", "answer": (gtype, cycles)}
    if spec_kind == "submit_tool_arf":
        out = _find_tool_output(observation, "compute_binary_form") or {}
        rank = int(out.get("rank", 0))
        arf = out.get("arf", None)
        return {"tool": "submit", "answer": (rank, arf)}
    return {"tool": "submit", "answer": spec["answer"]}


class Policy(ABC):
    @abstractmethod
    def act(self, observation: Dict[str, Any]) -> Any:
        ...

    def update(self, trajectories: list) -> Optional[Dict[str, float]]:
        return None


class RandomPolicy(Policy):
    def __init__(self, seed: int = 0):
        self.rng = random.Random(seed)

    def act(self, observation: Dict[str, Any]) -> Any:
        kind = observation.get("kind")
        if kind == "classify_graph":
            return {"tool": "submit", "answer": ("empty", [])}
        if kind == "compute_arf":
            return {"tool": "submit", "answer": (0, None)}
        if kind == "agl_equiv":
            return {"tool": "submit", "answer": self.rng.choice([True, False])}
        return {"tool": "submit", "answer": None}


def _require_torch() -> None:
    if not HAS_TORCH:
        raise ImportError(
            "PyTorch é necessário para NeuralPolicy. "
            "Instale com: pip install -e 'packages/quadratic-agi[train]'"
        )


if HAS_TORCH:

    class _PolicyNetwork(nn.Module):
        def __init__(self, input_dim: int, hidden_dim: int, num_actions: int):
            super().__init__()
            self.net = nn.Sequential(
                nn.Linear(input_dim, hidden_dim),
                nn.LayerNorm(hidden_dim),
                nn.GELU(),
                nn.Linear(hidden_dim, hidden_dim),
                nn.GELU(),
                nn.Linear(hidden_dim, num_actions),
            )

        def forward(self, x: "torch.Tensor") -> "torch.Tensor":
            return self.net(x)


class NeuralPolicy(Policy):
    """Política neural em PyTorch que codifica características polinomiais e histórico de passos."""

    def __init__(
        self,
        hidden_dim: int = 64,
        lr: float = 3e-3,
        max_k: int = DEFAULT_MAX_K,
        seed: int = 0,
        device: str = "cpu",
    ):
        _require_torch()
        self.hidden_dim = hidden_dim
        self.lr = lr
        self.max_k = max_k
        self.input_dim = 3 + 3 + 1 + max_k + 8 + 4 + len(INTERMEDIATE_TOOLS) + 4
        self.num_actions = NUM_ACTIONS
        self.device = torch.device(device)

        torch.manual_seed(seed)
        self.model = _PolicyNetwork(self.input_dim, hidden_dim, self.num_actions).to(self.device)
        self.optimizer = torch.optim.AdamW(self.model.parameters(), lr=lr)
        self.update_count = 0

    def _masked_logits(
        self,
        features: "torch.Tensor",
        masks: "torch.Tensor",
    ) -> "torch.Tensor":
        logits = self.model(features)
        return logits.masked_fill(~masks, -1e9)

    def act_with_log_prob(
        self,
        observation: Dict[str, Any],
        deterministic: bool = False,
    ) -> Tuple[Dict[str, Any], int, float, List[float]]:
        feat = encode_observation(observation, max_k=self.max_k)
        mask = valid_action_mask(observation)
        x = torch.tensor([feat], dtype=torch.float32, device=self.device)
        m = torch.tensor([mask], dtype=torch.bool, device=self.device)

        with torch.no_grad():
            logits = self._masked_logits(x, m)
            dist = Categorical(logits=logits)
            if deterministic:
                action_tensor = torch.argmax(logits, dim=-1)
            else:
                action_tensor = dist.sample()
            log_prob = float(dist.log_prob(action_tensor).item())
            action_idx = int(action_tensor.item())

        env_action = action_index_to_env_action(action_idx, observation)
        return env_action, action_idx, log_prob, feat

    def act(self, observation: Dict[str, Any], deterministic: bool = False) -> Dict[str, Any]:
        env_action, _, _, _ = self.act_with_log_prob(observation, deterministic=deterministic)
        return env_action

    def evaluate_actions(
        self,
        observations: Sequence[Dict[str, Any]],
        action_indices: Sequence[int],
    ) -> Tuple["torch.Tensor", "torch.Tensor"]:
        feats = [encode_observation(obs, max_k=self.max_k) for obs in observations]
        masks = [valid_action_mask(obs) for obs in observations]
        x = torch.tensor(feats, dtype=torch.float32, device=self.device)
        m = torch.tensor(masks, dtype=torch.bool, device=self.device)
        actions = torch.tensor(list(action_indices), dtype=torch.long, device=self.device)

        logits = self._masked_logits(x, m)
        dist = Categorical(logits=logits)
        return dist.log_prob(actions), dist.entropy()

    def clone_reference(self) -> "NeuralPolicy":
        ref = NeuralPolicy(
            hidden_dim=self.hidden_dim,
            lr=self.lr,
            max_k=self.max_k,
            device=str(self.device),
        )
        ref.model.load_state_dict(copy.deepcopy(self.model.state_dict()))
        ref.model.eval()
        for param in ref.model.parameters():
            param.requires_grad_(False)
        return ref

    def update(
        self,
        trajectories: list,
        ref_policy: Optional["NeuralPolicy"] = None,
        clip_eps: float = 0.2,
        kl_coef: float = 0.04,
        update_epochs: int = 2,
        max_grad_norm: float = 1.0,
    ) -> Dict[str, float]:
        """Executa atualização GRPO com surrogate clipping e regularização KL."""
        observations: List[Dict[str, Any]] = []
        action_indices: List[int] = []
        old_log_probs: List[float] = []
        advantages: List[float] = []
        rewards: List[float] = []

        for traj in trajectories:
            adv = float(traj.get("advantage", 0.0))
            rewards.append(float(traj.get("reward", 0.0)))
            transitions = traj.get("transitions") or []
            for step_item in transitions:
                if "action_idx" not in step_item or "log_prob" not in step_item:
                    continue
                observations.append(step_item["observation"])
                action_indices.append(int(step_item["action_idx"]))
                old_log_probs.append(float(step_item["log_prob"]))
                advantages.append(adv)

        if not observations:
            return {
                "loss": 0.0,
                "initial_loss": 0.0,
                "final_loss": 0.0,
                "grad_norm": 0.0,
                "kl": 0.0,
                "mean_reward": sum(rewards) / len(rewards) if rewards else 0.0,
                "steps_updated": 0.0,
            }

        reference = ref_policy if ref_policy is not None else self.clone_reference()
        old_lp_t = torch.tensor(old_log_probs, dtype=torch.float32, device=self.device)
        adv_t = torch.tensor(advantages, dtype=torch.float32, device=self.device)

        with torch.no_grad():
            ref_lp_t, _ = reference.evaluate_actions(observations, action_indices)

        initial_loss: Optional[float] = None
        final_loss = 0.0
        last_grad_norm = 0.0
        last_kl = 0.0

        self.model.train()
        for _ in range(max(1, update_epochs)):
            new_lp_t, _ = self.evaluate_actions(observations, action_indices)
            log_ratio = new_lp_t - old_lp_t
            ratio = torch.exp(torch.clamp(log_ratio, -10.0, 10.0))

            surr1 = ratio * adv_t
            surr2 = torch.clamp(ratio, 1.0 - clip_eps, 1.0 + clip_eps) * adv_t
            policy_loss = -torch.min(surr1, surr2).mean()

            # Estimador KL não-negativo (Schulman / GRPO): exp(ref - new) - (ref - new) - 1
            ref_diff = torch.clamp(ref_lp_t - new_lp_t, -10.0, 10.0)
            kl = (torch.exp(ref_diff) - ref_diff - 1.0).mean()

            loss = policy_loss + kl_coef * kl
            loss_val = float(loss.item())
            if initial_loss is None:
                initial_loss = loss_val

            self.optimizer.zero_grad()
            loss.backward()
            grad_norm = float(
                torch.nn.utils.clip_grad_norm_(self.model.parameters(), max_grad_norm).item()
            )
            self.optimizer.step()

            final_loss = loss_val
            last_grad_norm = grad_norm
            last_kl = float(kl.item())
            self.update_count += 1

        # Recalcula perda pós-atualização para refletir convergência real
        with torch.no_grad():
            post_lp_t, _ = self.evaluate_actions(observations, action_indices)
            post_ratio = torch.exp(torch.clamp(post_lp_t - old_lp_t, -10.0, 10.0))
            post_surr1 = post_ratio * adv_t
            post_surr2 = torch.clamp(post_ratio, 1.0 - clip_eps, 1.0 + clip_eps) * adv_t
            post_ref_diff = torch.clamp(ref_lp_t - post_lp_t, -10.0, 10.0)
            post_kl = (torch.exp(post_ref_diff) - post_ref_diff - 1.0).mean()
            final_loss = float((-torch.min(post_surr1, post_surr2).mean() + kl_coef * post_kl).item())

        return {
            "loss": final_loss,
            "initial_loss": initial_loss if initial_loss is not None else final_loss,
            "final_loss": final_loss,
            "grad_norm": last_grad_norm,
            "kl": last_kl,
            "mean_reward": sum(rewards) / len(rewards) if rewards else 0.0,
            "steps_updated": float(len(observations)),
        }

    def checkpoint_digest(self) -> str:
        """Calcula hash SHA-256 determinístico dos pesos do checkpoint."""
        hasher = hashlib.sha256()
        for name, tensor in sorted(self.model.state_dict().items()):
            hasher.update(name.encode("utf-8"))
            arr = tensor.detach().cpu().contiguous().numpy()
            hasher.update(arr.tobytes())
        return hasher.hexdigest()

    def save_checkpoint(self, path: str) -> str:
        payload = {
            "state_dict": self.model.state_dict(),
            "hidden_dim": self.hidden_dim,
            "lr": self.lr,
            "max_k": self.max_k,
            "update_count": self.update_count,
        }
        torch.save(payload, path)
        return self.checkpoint_digest()

    def load_checkpoint(self, path: str) -> None:
        payload = torch.load(path, map_location=self.device, weights_only=True)
        self.model.load_state_dict(payload["state_dict"])
        self.update_count = int(payload.get("update_count", 0))
