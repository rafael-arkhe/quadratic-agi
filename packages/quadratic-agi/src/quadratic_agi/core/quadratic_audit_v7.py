#!/usr/bin/env python3
"""
quadratic_audit_v7.py

Auditoria de h: {±1}^k -> {-1,0,1} quadráticas.

CORREÇÕES ACUMULADAS (v4 → v7):
  1. ARF: regra `zeros == half` → `None` (degenerada balanceada);
     `zeros > half` → Arf 0; `zeros < half` → Arf 1.
  2. Docstring de compute_arf_binary: B_ij = a_ij mod 2 (não 4·a_ij).
  3. is_agl_equivalent devolve None (não RuntimeError) se BoolCrypt ausente.
  4. h_to_g valida h4 ∈ {-4, 0, 4} com raise ValueError.
  5. precompute_agl_canonical agrupa por tamanho (invariante AGL).
  6. audit() reporta indeterminados separadamente.
  7. classify_h_graph: DFS com path local, guard `depth` removido.
  8. span_of_diffs usa eliminação gaussiana.
  9. DOI corrigido: 10.1007/s12095-023-00652-4.
 10. walsh_signature (indicadora) separada do phase transform.
 11. Bound derivativo |a_i| + Σ|a_ij| ≤ 4 integrado em
     enumerate_quadratic_h. Exacto para todo k; redundante em k≤4;
     torna k≥5 tratável. O bloco AddForbiddenAssignments que excluía
     h≡0 permanece ausente (preserva 1107/13699).

REFERÊNCIAS:
  - Filmus (2022): Quadratic Boolean functions on the cube
  - Gillot, Langevin (2023): Cryptography and Communications, 15(6):1129-1137
    DOI: 10.1007/s12095-023-00652-4
  - Carlet (2010): Boolean Functions for Cryptography and Coding Theory
"""
import sys
import json
import time
import argparse
from itertools import combinations
from collections import defaultdict, Counter

try:
    from ortools.sat.python import cp_model
    HAS_ORTOOLS = True
except ImportError:
    HAS_ORTOOLS = False

try:
    from boolcrypt.equivalence import are_affine_equivalent
    HAS_BOOLCRYPT = True
except ImportError:
    HAS_BOOLCRYPT = False


# =====================================================================
# 1. UTILIDADES F_2
# =====================================================================

def popcount(x):
    return bin(x).count('1')


def span_of_diffs(S):
    if len(S) <= 1:
        return frozenset({0})
    Sl = list(S)
    diffs = [Sl[i] ^ Sl[j] for i in range(len(Sl))
             for j in range(i + 1, len(Sl))]
    basis = []
    for d in diffs:
        x = d
        for b in basis:
            x = min(x, x ^ b)
        if x:
            basis.append(x)
            basis.sort(reverse=True)
    span = {0}
    for b in basis:
        span |= {x ^ b for x in span}
    return frozenset(span)


def is_affine_subspace_or_coset(X):
    if not X:
        return True
    return len(span_of_diffs(X)) == len(X)


def is_coset_pair(X, Y):
    if not X or not Y:
        ne = X if X else Y
        return is_affine_subspace_or_coset(ne)
    U = span_of_diffs(X)
    if len(U) != len(X):
        return False
    y0 = next(iter(Y))
    return frozenset(y0 ^ u for u in U) == Y


def find_xor_translation(X, Y):
    if len(X) != len(Y):
        return None
    if not X:
        return 0
    x0 = next(iter(X))
    y0 = next(iter(Y))
    t = x0 ^ y0
    if frozenset(x ^ t for x in X) == frozenset(Y):
        return t
    return None


# =====================================================================
# 2. TABELA AGL — agrupada por tamanho
# =====================================================================

def _agl_generators(k):
    n = 1 << k
    gens = [('t', t) for t in range(1, n)]
    for i in range(k):
        for j in range(k):
            if i != j:
                gens.append(('m', i, j))
    return gens


def _apply_gen(mask, gen, k):
    if gen[0] == 't':
        t = gen[1]
        out = 0
        for x in range(1 << k):
            if (mask >> x) & 1:
                out |= 1 << (x ^ t)
        return out
    _, i, j = gen
    out = 0
    for x in range(1 << k):
        if (mask >> x) & 1:
            y = x ^ (((x >> i) & 1) << j)
            out |= 1 << y
    return out


def precompute_agl_canonical(k, verbose=True):
    n = 1 << k
    total = 1 << n
    canonical = {}
    gens = _agl_generators(k)

    if verbose:
        print(f"    pré-computando tabela AGL({k},2) "
              f"({total} máscaras, agrupadas por tamanho)...")
    t0 = time.time()

    by_size = defaultdict(list)
    for mask in range(total):
        by_size[popcount(mask)].append(mask)

    for size, masks in sorted(by_size.items()):
        remaining = set(masks)
        while remaining:
            start = remaining.pop()
            orbit = {start}
            queue = [start]
            while queue:
                cur = queue.pop()
                for gen in gens:
                    nxt = _apply_gen(cur, gen, k)
                    if nxt not in orbit:
                        orbit.add(nxt)
                        queue.append(nxt)
                        remaining.discard(nxt)
            rep = min(orbit)
            for m in orbit:
                canonical[m] = rep

    if verbose:
        print(f"    tabela pronta em {time.time()-t0:.1f}s, "
              f"{len(set(canonical.values()))} classes")
    return canonical


_AGL_TABLE = {}


def _get_agl_table(k):
    if k not in _AGL_TABLE:
        _AGL_TABLE[k] = precompute_agl_canonical(k)
    return _AGL_TABLE[k]


def _set_to_bitmask(X, k):
    mask = 0
    for x in X:
        mask |= 1 << x
    return mask


# =====================================================================
# 3. EQUIVALÊNCIA AGL
# =====================================================================

def is_agl_equivalent(X, Y, k):
    if len(X) != len(Y):
        return False
    if find_xor_translation(X, Y) is not None:
        return True
    if k <= 4:
        table = _get_agl_table(k)
        mx = _set_to_bitmask(X, k)
        my = _set_to_bitmask(Y, k)
        return table[mx] == table[my]
    if not HAS_BOOLCRYPT:
        return None
    tt_X = [1 if x in X else 0 for x in range(1 << k)]
    tt_Y = [1 if x in Y else 0 for x in range(1 << k)]
    return are_affine_equivalent(tt_X, tt_Y)


# =====================================================================
# 4. ENUMERAÇÃO CP-SAT (com bound derivativo)
# =====================================================================

def enumerate_quadratic_h(k, timeout=3600, max_solutions=1_000_000,
                          verbose=True):
    """
    Enumera h quadráticas {0,±1}-valoradas via CP-SAT.

    Modelo: P(y) = a_0 + Σ a_i y_i + Σ_{i<j} a_ij y_i y_j
            com y_i = 1 - 2 x_i e h = P/4.
    Restrição: h(y) ∈ {-1, 0, 1} para todo y ∈ {±1}^k.

    BOUND DERIVATIVO (consequência da restrição h4, não suposição):
        |a_i| + Σ_{j≠i} |a_ij| ≤ 4    para cada i.

    Derivação: ao inverter y_i → -y_i, obtém-se
        h(y) - h(y⊕e_i) = (y_i/2)(a_i + Σ_{j≠i} a_ij y_j).
    Como h ∈ {-1,0,1}, o módulo do lado esquerdo é ≤ 2, logo
        |a_i + Σ_{j≠i} a_ij y_j| ≤ 4.
    Escolhendo y_j = sign(a_ij), o majorante independente de y é
        |a_i| + Σ_{j≠i} |a_ij| ≤ 4.

    O bound é exacto (nenhuma solução válida é excluída por construção),
    redundante em k≤4 (verificado por igualdade de conjuntos), e
    essencial para tornar k≥5 tratável.

    NOTA: o bloco AddForbiddenAssignments que excluía h≡0 foi removido
    em v6. Reintroduzi-lo baixaria os counts para 1106/13698.
    Os testes test_k3_counts/test_k4_counts detectam a reintrodução.
    """
    if not HAS_ORTOOLS:
        raise RuntimeError("ortools não instalado. pip install ortools")

    n = 1 << k
    model = cp_model.CpModel()

    a0 = model.NewIntVar(-4, 4, "a0")
    a = [model.NewIntVar(-4, 4, f"a_{i}") for i in range(k)]
    aij = {}
    for i, j in combinations(range(k), 2):
        aij[(i, j)] = model.NewIntVar(-4, 4, f"a_{i}_{j}")

    # -----------------------------------------------------------------
    # Bound derivativo: |a_i| + Σ_{j≠i} |a_ij| ≤ 4
    # -----------------------------------------------------------------
    # Variáveis de valor absoluto para os coeficientes lineares.
    abs_a = []
    for i in range(k):
        av = model.NewIntVar(0, 4, f"abs_a_{i}")
        model.AddAbsEquality(av, a[i])
        abs_a.append(av)

    # Variáveis de valor absoluto para os coeficientes quadráticos
    # (uma por par não ordenado; reutilizada nas duas linhas i e j).
    abs_aij = {}
    for (i, j), var in aij.items():
        av = model.NewIntVar(0, 4, f"abs_a_{i}_{j}")
        model.AddAbsEquality(av, var)
        abs_aij[(i, j)] = av

    # Constraint por linha i: |a_i| + Σ_{j≠i} |a_ij| ≤ 4.
    for i in range(k):
        terms = [abs_a[i]]
        for j in range(k):
            if i == j:
                continue
            key = (min(i, j), max(i, j))
            terms.append(abs_aij[key])
        model.Add(sum(terms) <= 4)

    # -----------------------------------------------------------------
    # Restrições h4 ∈ {-4, 0, 4} para cada máscara.
    # -----------------------------------------------------------------
    for mask in range(n):
        terms = [a0]
        for i in range(k):
            sign = 1 if ((mask >> i) & 1) == 0 else -1
            terms.append(sign * a[i])
        for (i, j), var in aij.items():
            si = 1 if ((mask >> i) & 1) == 0 else -1
            sj = 1 if ((mask >> j) & 1) == 0 else -1
            terms.append(si * sj * var)
        h4 = model.NewIntVar(-4, 4, f"h4_{mask}")
        model.Add(sum(terms) == h4)
        model.AddAllowedAssignments([h4], [(v,) for v in (-4, 0, 4)])

    # NOTA: AddForbiddenAssignments([a0] + a + aij, [(0,)*n_vars])
    # foi removido em v6 para preservar o count 1107/13699.

    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = timeout
    solver.parameters.enumerate_all_solutions = True

    class Collector(cp_model.CpSolverSolutionCallback):
        def __init__(self):
            super().__init__()
            self.solutions = []
            self.timed_out = False

        def on_solution_callback(self):
            sol = {
                "a0": self.Value(a0),
                "a": [self.Value(a[i]) for i in range(k)],
                "aij": {key: self.Value(var) for key, var in aij.items()},
            }
            self.solutions.append(sol)
            if len(self.solutions) >= max_solutions:
                self.StopSearch()

    collector = Collector()
    status = solver.Solve(model, collector)

    if status not in (cp_model.OPTIMAL, cp_model.FEASIBLE, cp_model.UNKNOWN):
        status_name = solver.StatusName(status)
        detail = ""
        if status == cp_model.MODEL_INVALID and hasattr(model, "Validate"):
            validation = model.Validate()
            if validation:
                detail = f": {validation}"
        raise RuntimeError(
            f"CP-SAT falhou para k={k} com status {status_name}{detail}"
        )

    # Interrompido por cap de soluções (status pode ser FEASIBLE) ou por
    # timeout (status UNKNOWN ou FEASIBLE). Apenas OPTIMAL sem cap é completo.
    capped = len(collector.solutions) >= max_solutions
    collector.timed_out = (status != cp_model.OPTIMAL) or capped

    if verbose:
        print(f"  CP-SAT: {len(collector.solutions)} soluções "
              f"({'timeout' if collector.timed_out else 'completo'})")
    return collector.solutions, collector.timed_out


# =====================================================================
# 5. CONVERSÃO h -> g
# =====================================================================

def h_to_g(sol, k):
    n = 1 << k
    g = {}
    a0 = sol["a0"]
    a = sol["a"]
    aij = sol["aij"]

    for x in range(n):
        h4 = a0
        for i in range(k):
            h4 += -a[i] if (x >> i) & 1 else a[i]
        for (i, j), v in aij.items():
            si = -1 if (x >> i) & 1 else 1
            sj = -1 if (x >> j) & 1 else 1
            h4 += si * sj * v
        if h4 not in (-4, 0, 4):
            raise ValueError(f"h4={h4} inválido para x={x}")
        h_int = h4 // 4
        sign = -1 if popcount(x) & 1 else 1
        g[x] = sign * h_int
    return g


# =====================================================================
# 6. CLASSIFICAÇÃO DE FILMUS POR GRAFO
# =====================================================================

def classify_h_graph(sol, k):
    edges = sorted(
        {
            (min(i, j), max(i, j))
            for (i, j), v in sol["aij"].items()
            if v != 0 and i != j
        }
    )
    if not edges:
        return "empty", []

    adj = defaultdict(set)
    for i, j in edges:
        adj[i].add(j)
        adj[j].add(i)

    # Enumera todos os ciclos simples distintos no grafo não-direcionado,
    # de forma independente da ordem de visita DFS: cada ciclo tem vértice
    # mínimo único `start` e orientação canónica `path[1] < path[-1]`.
    cycles = []
    vertices = sorted(adj.keys())

    for start in vertices:
        def dfs(curr, path, in_path):
            for nxt in sorted(adj[curr]):
                if nxt < start:
                    continue
                if nxt == start:
                    if len(path) >= 3 and path[1] < path[-1]:
                        cycles.append(len(path))
                elif nxt not in in_path:
                    in_path.add(nxt)
                    path.append(nxt)
                    dfs(nxt, path, in_path)
                    path.pop()
                    in_path.remove(nxt)

        dfs(start, [start], {start})

    cycles.sort()
    if len(edges) == 1:
        return "edge", cycles
    if cycles:
        if len(cycles) == 1:
            if len(edges) == cycles[0]:
                return f"cycle_{cycles[0]}", cycles
            return f"cycle_{cycles[0]}_with_edges", cycles
        return f"multi_cycle_{len(cycles)}", cycles
    return f"edges_{len(edges)}", cycles


# =====================================================================
# 7. ARF — REGRA DE DESEMPATE CORRIGIDA
# =====================================================================

def compute_arf_binary(sol, k):
    """
    Arf via forma binária B_ij = a_ij mod 2.

    O coeficiente inteiro de x_i x_j em P(x) é 4·a_ij (com y_i = 1-2x_i).
    Reduzir 4·a_ij mod 2 dá 0 trivialmente. A forma quadrática F₂
    não-trivial opera sobre a_ij, não sobre 4·a_ij. O filtro `v % 2 != 0`
    implementa esta redução.

    Regra de balanceamento:
      - zeros == half → (rank, None) (forma degenerada balanceada)
      - zeros > half  → (rank, 0)
      - zeros < half  → (rank, 1)
    Exemplo degenerado balanceado:
        sol = {"a0": -3, "a": [0,0,0],
               "aij": {(0,1):1, (0,2):1, (1,2):1}}
        rank, arf = compute_arf_binary(sol, 3)  # (2, None)

    Retorna (rank, arf) ou (rank, None) se degenerada/rank ímpar.
    """
    aij_bin = {key: 1 for key, v in sol["aij"].items() if v % 2 != 0}
    if not aij_bin:
        return 0, None

    B = [[0] * k for _ in range(k)]
    for (i, j) in aij_bin:
        B[i][j] = 1
        B[j][i] = 1

    Bc = [row[:] for row in B]
    rank = 0
    for col in range(k):
        piv = None
        for row in range(rank, k):
            if Bc[row][col] == 1:
                piv = row
                break
        if piv is None:
            continue
        Bc[rank], Bc[piv] = Bc[piv], Bc[rank]
        for row in range(k):
            if row != rank and Bc[row][col] == 1:
                for c in range(k):
                    Bc[row][c] ^= Bc[rank][c]
        rank += 1

    if rank == 0 or rank % 2 != 0:
        return rank, None

    n = 1 << k
    zeros = 0
    for x in range(n):
        val = 0
        for (i, j) in aij_bin:
            if ((x >> i) & 1) and ((x >> j) & 1):
                val ^= 1
        if val == 0:
            zeros += 1

    half = n // 2
    if zeros == half:
        return rank, None
    return rank, (0 if zeros > half else 1)


# =====================================================================
# 8. AUDITORIA PRINCIPAL
# =====================================================================

def audit(k, timeout=3600, max_solutions=1_000_000, verbose=True):
    print(f"\n{'=' * 64}")
    print(f"  AUDITORIA k = {k}")
    print(f"{'=' * 64}")

    if not HAS_ORTOOLS:
        print("  [ERRO] ortools não instalado. pip install ortools")
        return None

    sols, timed_out = enumerate_quadratic_h(
        k, timeout=timeout, max_solutions=max_solutions, verbose=verbose
    )
    print(f"  Total: {len(sols)}")
    if timed_out:
        print("  ⚠ timeout — enumeração INCOMPLETA")

    n_aff = sum(1 for c in sols if all(v == 0 for v in c["aij"].values()))
    print(f"  Afins: {n_aff}")
    print(f"  Grau 2: {len(sols) - n_aff}")

    stats_cat = defaultdict(int)
    arf_stats = defaultdict(int)
    escapes_agl = []
    escapes_coset = []
    indeterminados = 0
    bound_violations = 0
    agl_computed = True
    agl_error = None

    for idx, sol in enumerate(sols):
        a = sol["a"]
        aij = sol["aij"]
        if any(
            abs(a[i]) + sum(
                abs(aij.get((min(i, j), max(i, j)), 0))
                for j in range(k)
                if j != i
            ) > 4
            for i in range(k)
        ):
            bound_violations += 1

        if all(v == 0 for v in sol["aij"].values()):
            stats_cat["affine"] += 1
            continue

        gtype, cycles = classify_h_graph(sol, k)
        stats_cat[gtype] += 1

        rank, arf = compute_arf_binary(sol, k)
        arf_stats[(rank, arf)] += 1

        g = h_to_g(sol, k)
        X = frozenset(x for x, v in g.items() if v == 1)
        Y = frozenset(x for x, v in g.items() if v == -1)

        if not is_coset_pair(X, Y):
            escapes_coset.append((sol, gtype, cycles, len(X), len(Y)))

        if agl_computed:
            try:
                eq = is_agl_equivalent(X, Y, k)
                if eq is False:
                    escapes_agl.append((sol, gtype, cycles, len(X), len(Y)))
                elif eq is None:
                    indeterminados += 1
            except Exception as e:
                agl_computed = False
                agl_error = str(e)

        if verbose and (idx + 1) % 1000 == 0:
            print(f"    processadas {idx+1}/{len(sols)}", flush=True)

    print(f"\n  Categorias:")
    for key, val in sorted(stats_cat.items()):
        print(f"    {key}: {val}")

    if arf_stats:
        print(f"\n  Arf (rank, arf):")
        for (r, a), c in sorted(
            arf_stats.items(),
            key=lambda item: (item[0][0], -1 if item[0][1] is None else item[0][1]),
        ):
            print(f"    rank={r}, arf={a}: {c}")

    if bound_violations > 0:
        agl_status = "bound_violation"
    elif not agl_computed:
        agl_status = "incomplete"
    elif escapes_agl:
        agl_status = "counterexample"
    elif indeterminados > 0:
        agl_status = "indeterminate"
    elif timed_out or not sols:
        agl_status = "incomplete"
    else:
        agl_status = "certified"
    agl_certified = (agl_status == "certified")

    print(f"\n  ESCAPES COSET: {len(escapes_coset)}")
    if bound_violations:
        print(f"  VIOLAÇÕES DE BOUND: {bound_violations}")
    if agl_computed:
        print(f"  ESCAPES AGL: {len(escapes_agl)}")
        if indeterminados:
            print(f"  INDETERMINADOS: {indeterminados}")
        if agl_status == "bound_violation":
            print(
                f"  ✗ FALHA: {bound_violations} violação(ões) do bound derivativo — não certificado"
            )
        elif agl_status == "counterexample":
            print("  ⚠ CONTRAEXEMPLOS GENUÍNOS")
        elif agl_certified:
            print("  ✓ Sem contraexemplos AGL")
        elif agl_status == "indeterminate":
            print(
                f"  ⚠ Verificação AGL INCOMPLETA ({indeterminados} indeterminados — não certificado)"
            )
            if k >= 5 and not HAS_BOOLCRYPT:
                print(
                    '  Dica: instale o extra opcional para habilitar verificação AGL em k>=5: '
                    'pip install "quadratic-agi[boolcrypt]"'
                )
        elif not sols:
            print(
                "  ⚠ Verificação AGL INCOMPLETA (nenhuma solução enumerada — não certificado)"
            )
        else:
            print(
                "  ⚠ Verificação AGL INCOMPLETA (enumeração interrompida — não certificado)"
            )
    else:
        print(f"  ESCAPES AGL: NÃO CALCULADO ({agl_error})")
        if agl_status == "bound_violation":
            print(
                f"  ✗ FALHA: {bound_violations} violação(ões) do bound derivativo — não certificado"
            )

    if agl_computed and escapes_agl:
        print(f"\n  FUGAS AGL por tipo de grafo:")
        esc_types = Counter(e[1] for e in escapes_agl)
        total_esc = len(escapes_agl)
        for t, cnt in esc_types.most_common(10):
            total_t = stats_cat.get(t, 0)
            pct_t = 100 * cnt / total_t if total_t > 0 else 0
            pct_e = 100 * cnt / total_esc
            print(f"    {t:30s} {cnt:5d}/{total_t:5d} "
                  f"({pct_t:.1f}% do tipo, {pct_e:.1f}% das fugas)")

    return {
        "k": k,
        "total": len(sols),
        "affine": n_aff,
        "degree2": len(sols) - n_aff,
        "timed_out": timed_out,
        "bound_violations": bound_violations,
        "categorias": dict(stats_cat),
        "arf_stats": {f"rank{r}_arf{a}": v
                      for (r, a), v in arf_stats.items()},
        "escapes_coset": len(escapes_coset),
        "escapes_agl": len(escapes_agl) if agl_computed else None,
        "indeterminados": indeterminados,
        "agl_computed": agl_computed,
        "agl_certified": agl_certified,
        "agl_status": agl_status,
    }


# =====================================================================
# 9. REFERÊNCIA GILLOT–LANGEVIN
# =====================================================================

def gillot_langevin_reference():
    print("\n  [Gillot–Langevin 2023]")
    print("  V. Gillot, P. Langevin.")
    print("  'Classification of some cosets of the Reed-Muller code'")
    print("  Cryptography and Communications, 15(6):1129-1137, 2023.")
    print("  DOI: 10.1007/s12095-023-00652-4")
    print("  Resultado: 68443 classes em RM(4,7)/RM(2,7) sob AGL(7,2)")
    print("  Dados: http://langevin.univ-tln.fr/project/agl7/aglclass.html")


# =====================================================================
# 10. PONTO DE ENTRADA
# =====================================================================

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Auditoria quadrática v7.")
    parser.add_argument("--k", type=int, nargs="+", default=[4])
    parser.add_argument("--timeout", type=int, default=3600)
    parser.add_argument("--json", type=str, default=None)
    parser.add_argument("--max-solutions", type=int, default=1_000_000)
    parser.add_argument("--gl", action="store_true")
    args = parser.parse_args()

    if args.gl:
        gillot_langevin_reference()
        sys.exit(0)

    all_results = []
    for k in args.k:
        result = audit(k, timeout=args.timeout,
                       max_solutions=args.max_solutions)
        if result:
            all_results.append(result)

    if args.json:
        with open(args.json, "w") as f:
            json.dump(all_results, f, indent=2)
        print(f"\nResultados exportados para {args.json}")

    print("\n" + "=" * 64)
    print("RESUMO FINAL")
    print("=" * 64)
    for r in all_results:
        print(f"k = {r['k']}")
        print(f"  Total: {r['total']}"
              + (" (TIMEOUT)" if r['timed_out'] else ""))
        print(f"  Afins: {r['affine']}, Grau 2: {r['degree2']}")
        print(f"  Escapes coset: {r['escapes_coset']}")
        if r['agl_computed']:
            print(f"  Escapes AGL: {r['escapes_agl']}")
            print(f"  Indeterminados: {r['indeterminados']}")
        else:
            print(f"  Escapes AGL: NÃO CALCULADO")
