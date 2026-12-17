"""Pacote `agi_n1_stages` para AGI-N1 (Estágios 1–3) e conformidade regulatória Marco M6.

IMPORTANTE: Este `__init__.py` propositalmente NÃO importa `agi_core.copilot`,
nem importa antecipadamente `orchestrator` ou `governance`, preservando a invariante
de que o verificador externo re-deriva todas as decisões com
`assert "agi_core.copilot" not in sys.modules`.
"""

from __future__ import annotations

__all__ = [
    "abi_client",
    "compliance",
    "episodic",
    "governance",
    "model_registry",
    "orchestrator",
    "safety",
    "telemetry",
    "verifier",
]
