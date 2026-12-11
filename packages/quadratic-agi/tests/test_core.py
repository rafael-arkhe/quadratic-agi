import pytest
from quadratic_agi.core.quadratic_audit_v7 import (
    is_affine_subspace_or_coset,
    popcount,
    span_of_diffs,
)


def test_popcount():
    assert popcount(0) == 0
    assert popcount(7) == 3


def test_span_of_diffs():
    assert span_of_diffs({0, 1}) == frozenset({0, 1})
    assert span_of_diffs({0, 1, 2, 3}) == frozenset({0, 1, 2, 3})


def test_affine_subspace():
    assert is_affine_subspace_or_coset({0, 1, 2, 3})
    assert not is_affine_subspace_or_coset({0, 1, 2})

@pytest.mark.slow
@pytest.mark.very_slow
def test_k5_terminates():
    """
    k=5 com o bound derivativo deve retornar dentro de 300s.
    Não pina contagem — os counts k=5 são lower bounds sob timeout.

    Dois asserts de segurança:
      1. Produz pelo menos uma solução (bound não é demasiado restritivo).
      2. Se terminou sem timeout, produz mais de 1000 soluções
         (verifica que o bound não introduziu um filtro incorrecto).
    """
    from quadratic_agi.core.quadratic_audit_v7 import enumerate_quadratic_h
    sols, timed_out = enumerate_quadratic_h(
        5, timeout=300, max_solutions=100_000, verbose=False
    )
    assert len(sols) > 0, (
        "k=5 sem soluções — bound pode estar demasiado restritivo"
    )
    if not timed_out:
        assert len(sols) > 1000, (
            f"k=5 terminou mas com apenas {len(sols)} soluções — "
            "verificar se o bound introduziu um filtro incorrecto"
        )

def test_derivative_bound_preserves_counts():
    """
    O bound derivativo |a_i| + Σ|a_ij| ≤ 4 é consequência da
    restrição h4 ∈ {-4,0,4}, logo não pode excluir soluções válidas.
    Verificação: k=3/k=4 devem reproduzir os counts validados.
    """
    from quadratic_agi.core.quadratic_audit_v7 import audit
    r3 = audit(3, timeout=120, verbose=False)
    assert r3["total"] == 1107, (
        f"k=3 total={r3['total']}, esperado 1107 — bound incorrecto?"
    )
    r4 = audit(4, timeout=600, verbose=False)
    assert r4["total"] == 13699, (
        f"k=4 total={r4['total']}, esperado 13699 — bound incorrecto?"
    )

def test_timed_out_flag_semantics():
    """
    A flag timed_out é True quando o solver é interrompido por
    tempo ou por cap; False apenas com OPTIMAL e sem cap.

    Regressão do bug: com enumerate_all_solutions=True, o CP-SAT
    devolve FEASIBLE quando interrompido, não UNKNOWN.

    Correção v7.3: o caso (1) usava timeout=1 em k=4, que é flaky
    em máquinas rápidas (k=4 completa em <1s). Substituído por
    max_solutions=10, que força o cap de forma determinística.
    """
    from quadratic_agi.core.quadratic_audit_v7 import enumerate_quadratic_h

    # (1) Cap baixo → incompleto por cap (determinístico)
    _, timed_out = enumerate_quadratic_h(
        4, timeout=120, max_solutions=10, verbose=False
    )
    assert timed_out is True

    # (2) Timeout apertado em k=5 → incompleto por tempo
    _, timed_out = enumerate_quadratic_h(
        5, timeout=1, max_solutions=1_000_000, verbose=False
    )
    assert timed_out is True

    # (3) Completude em k=3 → timed_out=False
    sols, timed_out = enumerate_quadratic_h(
        3, timeout=120, max_solutions=100_000, verbose=False
    )
    assert timed_out is False
    assert len(sols) == 1107


def test_audit_emits_bound_violations(monkeypatch):
    import quadratic_agi.core.quadratic_audit_v7 as audit_mod

    valid_sol = {"a0": 0, "a": [4, 0, 0], "aij": {(0, 1): 0, (0, 2): 0, (1, 2): 0}}
    violating_sol = {"a0": 0, "a": [5, 0, 0], "aij": {(0, 1): 0, (0, 2): 0, (1, 2): 0}}

    monkeypatch.setattr(audit_mod, "HAS_ORTOOLS", True)
    monkeypatch.setattr(
        audit_mod,
        "enumerate_quadratic_h",
        lambda *args, **kwargs: ([valid_sol, violating_sol], False),
    )

    result = audit_mod.audit(3, timeout=10, verbose=False)
    assert result["bound_violations"] == 1
