from .contract import Attestation, GateDecision


def evaluate(att: Attestation) -> GateDecision:
    """
    Regras fail-closed, idênticas para qualquer domínio.

      1. falsifier_count >= item_count
      2. counterexamples_equivalent <= counterexamples_survived
      3. effective_survivors == 0
      4. status == "verified"
      5. hash e tree_commit não vazios
    """
    if att.falsifier_count < att.item_count:
        return GateDecision(
            False,
            f"falsificadores insuficientes: "
            f"{att.falsifier_count}/{att.item_count}",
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
    if not att.artifact_hash:
        return GateDecision(False, "hash do artefacto vazio")
    if not att.tree_commit:
        return GateDecision(False, "tree_commit vazio")
    return GateDecision(True, "ok")
