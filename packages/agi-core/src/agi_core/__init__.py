"""Pacote canônico `agi_core` para AGI-N1 (Estágios 0–3) e conformidade regulatória Marco M6.

IMPORTANTE: Este `__init__.py` propositalmente NÃO importa `agi_core.copilot`,
preservando a invariante de que o verificador externo re-deriva todas as decisões
com `assert 'agi_core.copilot' not in sys.modules`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from agi_core.usf_p7_studio import UsfP7StudioAdapter


def get_usf_p7_studio_adapter() -> UsfP7StudioAdapter:
    """Retorna instância canônica do adaptador USF P7 sem carregar `agi_core.copilot`."""
    from agi_core.usf_p7_studio import UsfP7StudioAdapter

    return UsfP7StudioAdapter()


__all__ = [
    "aaca_ledger",
    "abi_client",
    "artifact_guard",
    "code_interpreter",
    "compliance",
    "copilot",
    "episodic",
    "get_usf_p7_studio_adapter",
    "graph_contract",
    "langgraph_contract",
    "langgraph_runner",
    "model_registry",
    "p9_policy_wasm",
    "pii_guard",
    "receipt_kernel",
    "release_manifest",
    "rlvr_env",
    "runtime_client",
    "safety",
    "schema",
    "stateful_graph",
    "telemetry",
    "usf_p7_studio",
    "verifier",
]
