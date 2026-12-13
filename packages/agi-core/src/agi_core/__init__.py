"""Pacote AGI-N1 (`agi_core`) — schema de recibos, guarda de PII e orquestrador adaptativo.

Importante: este `__init__.py` NÃO importa `agi_core.copilot`, preservando o isolamento
estrito exigido pelo verificador independente (`assert 'agi_core.copilot' not in sys.modules`).
"""

from __future__ import annotations

__all__ = ["pii_guard", "schema"]
