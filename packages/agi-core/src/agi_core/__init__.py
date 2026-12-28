"""Pacote canônico `agi_core` para AGI-N1 (Estágios 0–3) e conformidade regulatória Marco M6.

IMPORTANTE: Este `__init__.py` propositalmente NÃO importa `agi_core.copilot`,
preservando a invariante de que o verificador externo re-deriva todas as decisões
com `assert 'agi_core.copilot' not in sys.modules`.
"""

from __future__ import annotations

__all__ = [
    "aaca_ledger",
    "abi_client",
    "artifact_guard",
    "code_interpreter",
    "compliance",
    "copilot",
    "episodic",
    "graph_contract",
    "langgraph_contract",
    "langgraph_runner",
    "model_registry",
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
