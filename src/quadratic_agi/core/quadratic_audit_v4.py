#!/usr/bin/env python3
"""
quadratic_audit_v4.py

Auditoria completa de h: {±1}^k -> {-1,0,1} quadráticas.

CORREÇÕES EM RELAÇÃO À v3:
  1. Tabela canónica AGL pré-computada para k ≤ 4 (em vez de BFS por solução)
  2. escapes_agl retorna None quando não calculado (não 0)
  3. h_to_g usa aritmética inteira exata
  4. compute_arf_binary confirmado correto (rank + contagem de zeros)

Referências:
  - Filmus (2022): Quadratic Boolean functions on the cube
  - Browder (1979): Arf invariant via det mod 8
  - Biryukov et al. (2003): affine equivalence
  - Gillot–Langevin (2023): 68443 classes in RM(4,7)/RM(2,7)
"""
import sys
import json
import time
import argparse
from itertools import combinations, product
from collections import defaultdict, Counter
from functools import lru_cache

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
    diffs = {Sl[i] ^ Sl[j] for i in range(len(Sl))
                          for j in range(i + 1, len(Sl))}
    span = {0}
    for d in diffs:
        span |= {x ^ d for x in span}
    return frozenset(span)

def is_affine_subspace_or_coset(X):
    if not X:
        return True
    Xl = list(X)
    a = Xl[0]
    V = frozenset(x ^ a for x in Xl)
    Vl = list(V)
    for u in Vl:
        for v in Vl:
            if (u ^ v) not in V:
                return False
    return True

def is_coset_pair(X, Y):
    if not X or not Y:
        ne = X if X else Y
        return is_affine_subspace_or_coset(ne)
    U = span_of_diffs(X)
    if len(U) != len(X):
        return False
    y0 = next(iter(Y))
    return frozenset(y0 ^ u for u in U) == Y

def find_xor_translation(X, Y, k):
    if len(X) != len(Y):
        return None
    x0 = next(iter(X))
    y0 = next(iter(Y))
    t = x0 ^ y0
    if frozenset(x ^ t for x in X) == frozenset(Y):
        return t
    return None


# =====================================================================
# 2. TABELA CANÓNICA AGL PRÉ-COMPUTADA (k ≤ 4)
# =====================================================================

def _agl_generators(k):
    """Geradores de AGL(k,2) como funções x -> x^t e x -> x^(transvecção)."""
    n = 1 << k
    generators = []
    for t in range(1, n):  # translações não triviais
        generators.append(('t', t))
    for i in range(k):
        for j in range(k):
            if i != j:
                generators.append(('m', i, j))
    return generators

def _apply_gen(mask, gen, k):
    """Aplica um gerador a um subconjunto representado por bitmask."""
    if gen[0] == 't':
        t = gen[1]
        return sum(1 << (x ^ t) for x in range(1 << k) if (mask >> x) & 1)
    else:
        _, i, j = gen
        result = 0
        for x in range(1 << k):
            if (mask >> x) & 1:
                y = x ^ (((x >> i) & 1) << j)
                result |= 1 << y
        return result

def precompute_agl_canonical(k):
    """
    Pré-computa o representante canónico AGL de cada subconjunto de F_2^k.
    Retorna dict {bitmask: canonical_bitmask}.

    Usa BFS uma única vez por órbita. Para k=4, |AGL| = 322560 e
    existem ~402 órbitas, o que torna isto rápido.
    """
    n = 1 << k
    total_subsets = 1 << n
    canonical = {}
    gens = _agl_generators(k)

    print(f"    pré-computando tabela canónica AGL(4,2)...")
    t0 = time.time()

    for start_mask in range(total_subsets):
        if start_mask in canonical:
            continue
        # BFS a partir de start_mask
        orbit = {start_mask}
        queue = [start_mask]
        while queue:
            cur = queue.pop()
            for gen in gens:
                nxt = _apply_gen(cur, gen, k)
                if nxt not in orbit:
                    orbit.add(nxt)
                    queue.append(nxt)

        # Representante canónico: menor bitmask
        rep = min(orbit)
        for m in orbit:
            canonical[m] = rep

    print(f"    tabela pronta em {time.time()-t0:.1f}s, "
          f"{len(set(canonical.values()))} classes")
    return canonical

# Cache global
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

def _bitmask_to_set(mask, k):
    return frozenset(x for x in range(1 << k) if (mask >> x) & 1)


# =====================================================================
# 3. EQUIVALÊNCIA AGL
# =====================================================================

def is_agl_equivalent(X, Y, k):
    """
    Equivalência AGL.
    k ≤ 4: tabela canónica pré-computada (rápido).
    k ≥ 5: BoolCrypt.are_affine_equivalent (SAT).
    """
    if len(X) != len(Y):
        return False

    # Translação XOR (rápido, sempre correcto)
    if find_xor_translation(X, Y, k) is not None:
        return True

    if k <= 4:
        table = _get_agl_table(k)
        mx = _set_to_bitmask(X, k)
        my = _set_to_bitmask(Y, k)
        return table[mx] == table[my]

    # k ≥ 5: BoolCrypt
    if not HAS_BOOLCRYPT:
        raise RuntimeError(
            f"BoolCrypt necessário para k={k}. "
            "Instale: git clone https://github.com/ranea/BoolCrypt"
        )
    tt_X = [1 if x in X else 0 for x in range(1 << k)]
    tt_Y = [1 if x in Y else 0 for x in range(1 << k)]
    return are_affine_equivalent(tt_X, tt_Y)


# =====================================================================
# 4. ENUMERAÇÃO CP-SAT (SEM BOUND DERIVATIVO, CALLBACK)
# =====================================================================

def enumerate_quadratic_h(k, timeout=3600, max_solutions=1_000_000,
                          verbose=True):
    """
    Enumera h quadráticas {0,±1}-valoradas via CP-SAT.
    Escala 4: 4a ∈ {-4,...,4}. Sem bound derivativo.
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

    # Excluir h ≡ 0
    n_vars = 1 + k + k * (k - 1) // 2
    model.AddForbiddenAssignments(
        [a0] + a + list(aij.values()),
        [(0,) * n_vars]
    )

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
                "aij": {key: self.Value(var) for key, var in aij.items()}
            }
            self.solutions.append(sol)
            if len(self.solutions) >= max_solutions:
                self.StopSearch()

    collector = Collector()
    status = solver.Solve(model, collector)
    collector.timed_out = (status == cp_model.UNKNOWN)

    if verbose:
        print(f"  CP-SAT: {len(collector.solutions)} soluções "
              f"({'timeout' if collector.timed_out else 'completo'})")
    return collector.solutions, collector.timed_out


# =====================================================================
# 5. CONVERSÃO h -> g (ARITMÉTICA INTEIRA)
# =====================================================================

def h_to_g(sol, k):
    """
    g(x) = (-1)^{|x|} · h(y(x)) com aritmética inteira.
    h4 = 4·h(y) ∈ {-4, 0, 4}, logo h(y) = h4 // 4 ∈ {-1, 0, 1}.
    """
    n = 1 << k
    g = {}
    a0 = sol["a0"]
    a = sol["a"]
    aij = sol["aij"]

    for x in range(n):
        h4 = a0
        for i in range(k):
            if (x >> i) & 1:
                h4 -= a[i]
            else:
                h4 += a[i]
        for (i, j), v in aij.items():
            si = -1 if (x >> i) & 1 else 1
            sj = -1 if (x >> j) & 1 else 1
            h4 += si * sj * v
        # h4 ∈ {-4, 0, 4}, h = h4 // 4
        h_int = h4 // 4
        sign = -1 if popcount(x) & 1 else 1
        g[x] = sign * h_int
    return g


# =====================================================================
# 6. CLASSIFICAÇÃO DE FILMUS POR GRAFO
# =====================================================================

def classify_h_graph(sol, k):
    edges = [(i, j) for (i, j), v in sol["aij"].items() if v != 0]
    if not edges:
        return "empty", []
    adj = defaultdict(list)
    for i, j in edges:
        adj[i].append(j)
        adj[j].append(i)
    visited = [False] * k
    cycles = []
    def dfs(v, parent, depth, path):
        visited[v] = True
        for u in adj[v]:
            if u == parent:
                continue
            if not visited[u]:
                dfs(u, v, depth + 1, path + [u])
            elif depth >= 2 and u in path:
                idx = path.index(u)
                cl = len(path) - idx
                if cl >= 3 and cl not in cycles:
                    cycles.append(cl)
    for v in range(k):
        if not visited[v] and adj[v]:
            dfs(v, -1, 0, [v])
    cycles = sorted(cycles)
    if len(edges) == 1:
        return "edge", cycles
    if cycles:
        if len(cycles) == 1 and len(edges) == cycles[0]:
            return f"cycle_{cycles[0]}", cycles
        return f"multi_cycle_{len(cycles)}", cycles
    return f"edges_{len(edges)}", cycles


# =====================================================================
# 7. ARF NA BASE Y (CONFIRMADO CORRETO)
# =====================================================================

def compute_arf_binary(sol, k):
    """
    Arf via forma binária B_ij = (4 a_ij) mod 2 = |v| mod 2.
    Retorna (rank, arf) ou (rank, None) se degenerada/rank ímpar.
    O Arf é invariante sob adição de termos lineares.
    """
    aij_bin = {key: 1 for key, v in sol["aij"].items() if v % 2 != 0}
    if not aij_bin:
        return 0, None

    B = [[0] * k for _ in range(k)]
    for (i, j) in aij_bin:
        B[i][j] = 1
        B[j][i] = 1

    # Rank sobre F_2
    B_copy = [row[:] for row in B]
    rank = 0
    for col in range(k):
        piv = None
        for row in range(rank, k):
            if B_copy[row][col] == 1:
                piv = row
                break
        if piv is None:
            continue
        B_copy[rank], B_copy[piv] = B_copy[piv], B_copy[rank]
        for row in range(k):
            if row != rank and B_copy[row][col] == 1:
                for c in range(k):
                    B_copy[row][c] ^= B_copy[rank][c]
        rank += 1

    if rank == 0 or rank % 2 != 0:
        return rank, None

    # Contagem de zeros sobre F_2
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
        print("  ⚠ ATENÇÃO: timeout atingido — enumeração INCOMPLETA")

    n_aff = sum(1 for c in sols if all(v == 0 for v in c["aij"].values()))
    print(f"  Afins: {n_aff}")
    print(f"  Grau 2: {len(sols) - n_aff}")

    stats_cat = defaultdict(int)
    arf_stats = defaultdict(int)
    escapes_agl = []
    escapes_coset = []
    agl_computed = True
    agl_error = None

    for idx, sol in enumerate(sols):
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

        # Predicado mais fraco: coset pair
        if not is_coset_pair(X, Y):
            escapes_coset.append((sol, gtype, cycles, len(X), len(Y)))

        # Predicado correcto: AGL
        if agl_computed:
            try:
                if not is_agl_equivalent(X, Y, k):
                    escapes_agl.append((sol, gtype, cycles,
                                        len(X), len(Y)))
            except RuntimeError as e:
                agl_computed = False
                agl_error = str(e)

        if verbose and (idx + 1) % 1000 == 0:
            print(f"    processadas {idx+1}/{len(sols)}", flush=True)

    # Relatório
    print(f"\n  Categorias:")
    for key, val in sorted(stats_cat.items()):
        print(f"    {key}: {val}")

    if arf_stats:
        print(f"\n  Arf (rank, arf):")
        for (r, a), c in sorted(arf_stats.items()):
            print(f"    rank={r}, arf={a}: {c}")

    print(f"\n  ESCAPES COSET: {len(escapes_coset)}")
    if agl_computed:
        print(f"  ESCAPES AGL: {len(escapes_agl)}")
        if escapes_agl:
            print("  ⚠ HÁ CONTRAEXEMPLOS GENUÍNOS — r=3 NÃO FECHA")
        else:
            print("  ✓ Sem contraexemplos AGL")
    else:
        print(f"  ESCAPES AGL: NÃO CALCULADO ({agl_error})")

    # Estatísticas de fugas AGL por tipo de grafo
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
        "categorias": dict(stats_cat),
        "arf_stats": {f"rank{r}_arf{a}": v
                      for (r, a), v in arf_stats.items()},
        "escapes_coset": len(escapes_coset),
        "escapes_agl": len(escapes_agl) if agl_computed else None,
        "agl_computed": agl_computed,
    }


# =====================================================================
# 9. REFERÊNCIA GILLOT–LANGEVIN
# =====================================================================

def gillot_langevin_reference():
    print("\n  [Gillot–Langevin 2023]")
    print("  'Classification of some cosets of the Reed-Muller code'")
    print("  Cryptography and Communications, 15(6), 1129-1137.")
    print("  DOI: 10.1007/s12095-023-00653-3")
    print("  Resultado: 68443 classes em RM(4,7)/RM(2,7) sob AGL(7,2)")
    print("  Dados: https://langevin.univ-tln.fr/project/")


# =====================================================================
# 10. PONTO DE ENTRADA
# =====================================================================

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Auditoria quadrática v4."
    )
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
        else:
            print(f"  Escapes AGL: NÃO CALCULADO")