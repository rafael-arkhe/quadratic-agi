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


def test_audit_k5_fail_closed_without_boolcrypt(capsys):
    from quadratic_agi.core.quadratic_audit_v7 import HAS_BOOLCRYPT, audit

    if HAS_BOOLCRYPT:
        pytest.skip("Teste específico para ambiente sem boolcrypt")

    r5 = audit(5, timeout=2, max_solutions=200, verbose=False)
    out = capsys.readouterr().out
    assert "✓ Sem contraexemplos AGL" not in out
    assert r5["agl_certified"] is False
    assert r5["indeterminados"] > 0
    assert r5["agl_status"] == "indeterminate"


def test_audit_certified_and_incomplete_semantics(capsys):
    from quadratic_agi.core.quadratic_audit_v7 import audit

    r3 = audit(3, timeout=120, verbose=False)
    out3 = capsys.readouterr().out
    assert r3["total"] == 1107
    assert r3["timed_out"] is False
    assert r3["indeterminados"] == 0
    assert r3["agl_certified"] is True
    assert r3["agl_status"] == "certified"
    assert "✓ Sem contraexemplos AGL" in out3

    r3_cap = audit(3, timeout=120, max_solutions=100, verbose=False)
    out3_cap = capsys.readouterr().out
    assert r3_cap["timed_out"] is True
    assert r3_cap["escapes_agl"] == 0
    assert r3_cap["agl_certified"] is False
    assert r3_cap["agl_status"] == "incomplete"
    assert "✓ Sem contraexemplos AGL" not in out3_cap

    r4_cap = audit(4, timeout=120, max_solutions=100, verbose=False)
    out4_cap = capsys.readouterr().out
    assert r4_cap["timed_out"] is True
    assert r4_cap["agl_certified"] is False
    assert r4_cap["agl_status"] in ("incomplete", "counterexample")
    assert "✓ Sem contraexemplos AGL" not in out4_cap


def test_classify_h_graph_cycles_and_order_independence():
    from quadratic_agi.core.quadratic_audit_v7 import (
        classify_h_graph,
        enumerate_quadratic_h,
    )

    # Ciclo simples puro (triângulo)
    sol_tri = {"a0": 0, "a": [0, 0, 0], "aij": {(0, 1): 1, (1, 2): 1, (0, 2): 1}}
    assert classify_h_graph(sol_tri, 3) == ("cycle_3", [3])

    # Ciclo simples + aresta extra: nunca deve emitir multi_cycle_1
    sol_tri_ext = {
        "a0": 0,
        "a": [0, 0, 0, 0],
        "aij": {(0, 1): 1, (1, 2): 1, (0, 2): 1, (2, 3): 1},
    }
    gtype, cycles = classify_h_graph(sol_tri_ext, 4)
    assert gtype == "cycle_3_with_edges"
    assert gtype != "multi_cycle_1"
    assert cycles == [3]

    # Dois triângulos compartilhando um vértice (gravata / bowtie)
    sol_bowtie = {
        "a0": 0,
        "a": [0] * 5,
        "aij": {
            (0, 1): 1,
            (1, 2): 1,
            (0, 2): 1,
            (2, 3): 1,
            (3, 4): 1,
            (2, 4): 1,
        },
    }
    assert classify_h_graph(sol_bowtie, 5) == ("multi_cycle_2", [3, 3])

    # Diamante (dois triângulos compartilhando uma aresta): 2 triângulos + 1 ciclo de tamanho 4
    sol_diamond = {
        "a0": 0,
        "a": [0] * 4,
        "aij": {(0, 1): 1, (1, 2): 1, (0, 2): 1, (1, 3): 1, (2, 3): 1},
    }
    assert classify_h_graph(sol_diamond, 4) == ("multi_cycle_3", [3, 3, 4])

    # Independência de ordem de inserção das arestas e permutação de vértices
    perm = [2, 0, 3, 1]
    sol_diamond_perm = {
        "a0": 0,
        "a": [0] * 4,
        "aij": {
            (min(perm[i], perm[j]), max(perm[i], perm[j])): v
            for (i, j), v in reversed(list(sol_diamond["aij"].items()))
        },
    }
    assert classify_h_graph(sol_diamond_perm, 4) == ("multi_cycle_3", [3, 3, 4])

    # K4: quatro 3-ciclos e três 4-ciclos
    sol_k4 = {
        "a0": 0,
        "a": [0] * 4,
        "aij": {
            (0, 1): 1,
            (0, 2): 1,
            (0, 3): 1,
            (1, 2): 1,
            (1, 3): 1,
            (2, 3): 1,
        },
    }
    assert classify_h_graph(sol_k4, 4) == ("multi_cycle_7", [3, 3, 3, 3, 4, 4, 4])

    # Nenhum grafo enumerado em k=3 recebe rótulo multi_cycle_1
    sols_k3, timed_out = enumerate_quadratic_h(3, timeout=60, verbose=False)
    assert not timed_out
    for sol in sols_k3:
        gt, _ = classify_h_graph(sol, 3)
        assert gt != "multi_cycle_1"


def test_compute_arf_binary_degenerate_balanced():
    from quadratic_agi.core.quadratic_audit_v7 import compute_arf_binary

    # Forma degenerada balanceada em k=3: zeros == half (4 == 4) -> (2, None)
    sol_deg = {
        "a0": -3,
        "a": [0, 0, 0],
        "aij": {(0, 1): 1, (0, 2): 1, (1, 2): 1},
    }
    assert compute_arf_binary(sol_deg, 3) == (2, None)

    # Forma não degenerada em k=2: zeros == 3 > 2 -> (2, 0)
    sol_arf0 = {"a0": 0, "a": [0, 0], "aij": {(0, 1): 1}}
    assert compute_arf_binary(sol_arf0, 2) == (2, 0)

    # Forma K4 em k=4: rank=4, zeros == 6 < 8 -> (4, 1)
    sol_arf1 = {
        "a0": 0,
        "a": [0, 0, 0, 0],
        "aij": {
            (0, 1): 1,
            (0, 2): 1,
            (0, 3): 1,
            (1, 2): 1,
            (1, 3): 1,
            (2, 3): 1,
        },
    }
    assert compute_arf_binary(sol_arf1, 4) == (4, 1)


def test_enumerate_quadratic_h_rejects_model_invalid_and_infeasible(monkeypatch):
    from types import SimpleNamespace

    from quadratic_agi.core import quadratic_audit_v7 as qa

    class FakeSolver:
        def __init__(self, status):
            self._status = status
            self.parameters = SimpleNamespace()

        def Solve(self, model, collector):
            return self._status

        def StatusName(self, status):
            return {
                qa.cp_model.MODEL_INVALID: "MODEL_INVALID",
                qa.cp_model.INFEASIBLE: "INFEASIBLE",
            }.get(status, f"STATUS_{status}")

    class InvalidModel(qa.cp_model.CpModel):
        def Validate(self):
            return "variável fora do domínio"

        validate = Validate

    # MODEL_INVALID deve incluir StatusName e diagnóstico de model.Validate()
    monkeypatch.setattr(
        qa.cp_model, "CpSolver", lambda: FakeSolver(qa.cp_model.MODEL_INVALID)
    )
    monkeypatch.setattr(qa.cp_model, "CpModel", InvalidModel)
    with pytest.raises(RuntimeError) as exc_invalid:
        qa.enumerate_quadratic_h(2, verbose=False)
    assert "MODEL_INVALID" in str(exc_invalid.value)
    assert "variável fora do domínio" in str(exc_invalid.value)

    # INFEASIBLE deve levantar RuntimeError com StatusName
    monkeypatch.setattr(
        qa.cp_model, "CpSolver", lambda: FakeSolver(qa.cp_model.INFEASIBLE)
    )
    with pytest.raises(RuntimeError) as exc_infeasible:
        qa.enumerate_quadratic_h(2, verbose=False)
    assert "INFEASIBLE" in str(exc_infeasible.value)

    # Status desconhecido fora de OPTIMAL/FEASIBLE/UNKNOWN também falha fechado
    monkeypatch.setattr(qa.cp_model, "CpSolver", lambda: FakeSolver(999))
    with pytest.raises(RuntimeError) as exc_other:
        qa.enumerate_quadratic_h(2, verbose=False)
    assert "STATUS_999" in str(exc_other.value)


def test_audit_emits_bound_violations_and_blocks_certification(monkeypatch, capsys):
    from quadratic_agi.core import quadratic_audit_v7 as qa

    violating_sol = {
        "a0": 0,
        "a": [5, 0, 0],
        "aij": {(0, 1): 0, (0, 2): 0, (1, 2): 0},
    }
    monkeypatch.setattr(
        qa,
        "enumerate_quadratic_h",
        lambda k, timeout=3600, max_solutions=1_000_000, verbose=True: (
            [violating_sol],
            False,
        ),
    )

    res = qa.audit(3, verbose=False)
    out = capsys.readouterr().out
    assert res["bound_violations"] == 1
    assert res["agl_status"] == "bound_violation"
    assert res["agl_certified"] is False
    assert "✓ Sem contraexemplos AGL" not in out
    assert "FALHA" in out
    assert "bound derivativo" in out


def test_audit_blocks_certification_on_empty_solutions(monkeypatch, capsys):
    from quadratic_agi.core import quadratic_audit_v7 as qa

    monkeypatch.setattr(
        qa,
        "enumerate_quadratic_h",
        lambda k, timeout=3600, max_solutions=1_000_000, verbose=True: (
            [],
            False,
        ),
    )

    res = qa.audit(3, verbose=False)
    out = capsys.readouterr().out
    assert res["total"] == 0
    assert res["agl_status"] == "incomplete"
    assert res["agl_certified"] is False
    assert "✓ Sem contraexemplos AGL" not in out


def test_cli_audit_exit_codes_and_json_output(monkeypatch, tmp_path, capsys):
    import json

    from quadratic_agi import cli

    # (1) Execução certificada retorna 0 e grava JSON
    ok_result = {
        "k": 3,
        "total": 1107,
        "agl_certified": True,
        "agl_status": "certified",
        "bound_violations": 0,
    }
    monkeypatch.setattr(cli, "audit", lambda k, **kwargs: ok_result)
    out_ok = tmp_path / "ok.json"
    code = cli.main(["audit", "--k", "3", "--json", str(out_ok), "--quiet"])
    assert code == 0
    assert json.loads(out_ok.read_text(encoding="utf-8")) == [ok_result]

    # (2) Execução não certificada retorna 1 e grava JSON
    uncert_result = {
        "k": 3,
        "total": 10,
        "agl_certified": False,
        "agl_status": "incomplete",
        "bound_violations": 0,
    }
    monkeypatch.setattr(cli, "audit", lambda k, **kwargs: uncert_result)
    out_uncert = tmp_path / "uncert.json"
    code = cli.main(["audit", "--k", "3", "--json", str(out_uncert), "--quiet"])
    assert code == 1
    assert json.loads(out_uncert.read_text(encoding="utf-8")) == [uncert_result]

    # (3) Violação de bound retorna 1 mesmo com agl_certified=True
    bv_result = {
        "k": 3,
        "total": 1,
        "agl_certified": True,
        "agl_status": "certified",
        "bound_violations": 2,
    }
    monkeypatch.setattr(cli, "audit", lambda k, **kwargs: bv_result)
    code = cli.main(["audit", "--k", "3", "--quiet"])
    assert code == 1

    # (4) Retorno None de audit retorna 1
    monkeypatch.setattr(cli, "audit", lambda k, **kwargs: None)
    code = cli.main(["audit", "--k", "3", "--quiet"])
    assert code == 1

    # (5) Múltiplas dimensões com RuntimeError em uma delas: grava resultados coletados e retorna 1
    def mixed_audit(k, **kwargs):
        if k == 3:
            return ok_result
        raise RuntimeError("CP-SAT falhou para k=5 com status MODEL_INVALID")

    monkeypatch.setattr(cli, "audit", mixed_audit)
    out_mixed = tmp_path / "mixed.json"
    capsys.readouterr()
    code = cli.main(
        [
            "audit",
            "--k",
            "3",
            "5",
            "--allow-indeterminate",
            "--json",
            str(out_mixed),
            "--quiet",
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "MODEL_INVALID" in captured.err
    assert json.loads(out_mixed.read_text(encoding="utf-8")) == [ok_result]

