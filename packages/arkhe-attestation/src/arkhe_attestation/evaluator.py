from .contract import Attestation, GateDecision


def evaluate(att: Attestation) -> GateDecision:
    """
    Regras fail-closed, idênticas para qualquer domínio.

      1. Nenhum contador negativo
      2. item_count > 0, falsifier_count > 0 e falsifier_count >= item_count
      3. counterexamples_executed > 0
      4. counterexamples_survived <= counterexamples_executed
      5. counterexamples_equivalent <= counterexamples_survived
      6. effective_survivors == 0
      7. status == "verified"
      8. artifact_hash e tree_commit não vazios nem apenas espaços
    """
    negative_fields = [
        name
        for name, value in (
            ("item_count", att.item_count),
            ("falsifier_count", att.falsifier_count),
            ("counterexamples_executed", att.counterexamples_executed),
            ("counterexamples_survived", att.counterexamples_survived),
            ("counterexamples_equivalent", att.counterexamples_equivalent),
        )
        if value < 0
    ]
    if negative_fields:
        return GateDecision(
            False,
            f"dados inválidos: contadores negativos ({', '.join(negative_fields)})",
        )
    if att.item_count <= 0:
        return GateDecision(
            False,
            f"itens insuficientes: item_count={att.item_count}",
        )
    if att.falsifier_count <= 0:
        return GateDecision(
            False,
            f"falsificadores insuficientes: falsifier_count={att.falsifier_count}",
        )
    if att.falsifier_count < att.item_count:
        return GateDecision(
            False,
            f"falsificadores insuficientes: "
            f"{att.falsifier_count}/{att.item_count}",
        )
    if att.counterexamples_executed <= 0:
        return GateDecision(
            False,
            "nenhum contraexemplo executado: "
            f"counterexamples_executed={att.counterexamples_executed}",
        )
    if att.counterexamples_survived > att.counterexamples_executed:
        return GateDecision(
            False,
            f"dados inválidos: survived={att.counterexamples_survived} "
            f"> executed={att.counterexamples_executed}",
        )
    if att.counterexamples_equivalent > att.counterexamples_survived:
        return GateDecision(
            False,
            f"dados inválidos: equivalent={att.counterexamples_equivalent} "
            f"> survived={att.counterexamples_survived}",
        )
    effective = (
        att.counterexamples_survived - att.counterexamples_equivalent
    )
    if effective > 0:
        return GateDecision(False, f"contraexemplos sobreviventes: {effective}")
    if att.status != "verified":
        return GateDecision(False, f"estado não verificado: {att.status}")
    if not isinstance(att.artifact_hash, str) or not att.artifact_hash.strip():
        return GateDecision(False, "hash do artefacto vazio")
    if not isinstance(att.tree_commit, str) or not att.tree_commit.strip():
        return GateDecision(False, "tree_commit vazio")
    return GateDecision(True, "ok")
