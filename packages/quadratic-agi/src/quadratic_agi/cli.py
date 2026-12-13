#!/usr/bin/env python3
"""
quadratic_agi.cli — interface de linha de comando.

Uso:
    quadratic-agi audit --k 3 4
    quadratic-agi audit --k 4 --json results.json
    quadratic-agi gl
"""

import argparse
import json
import sys

from .core.quadratic_audit_v7 import audit, gillot_langevin_reference


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="quadratic-agi",
        description="Auditoria de h: {±1}^k -> {-1,0,1} quadráticas.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Enumera e audita h quadráticas")
    p_audit.add_argument(
        "--k",
        type=int,
        nargs="+",
        default=[4],
        help="Dimensões a auditar (default: 4)",
    )
    p_audit.add_argument(
        "--timeout",
        type=int,
        default=3600,
        help="Timeout do CP-SAT em segundos (default: 3600)",
    )
    p_audit.add_argument(
        "--max-solutions",
        type=int,
        default=1_000_000,
        help="Cap de soluções (default: 1_000_000)",
    )
    p_audit.add_argument(
        "--json",
        type=str,
        default=None,
        help="Exportar resultados para JSON",
    )
    p_audit.add_argument(
        "--quiet",
        action="store_true",
        help="Suprimir progresso",
    )

    sub.add_parser("gl", help="Referência Gillot–Langevin 2023")

    args = parser.parse_args(argv)

    if args.command == "gl":
        gillot_langevin_reference()
        return 0

    if args.command == "audit":
        results = []
        failed = False
        for k in args.k:
            try:
                r = audit(
                    k,
                    timeout=args.timeout,
                    max_solutions=args.max_solutions,
                    verbose=not args.quiet,
                )
            except RuntimeError as exc:
                print(
                    f"[ERRO] Falha na auditoria para k={k}: {exc}",
                    file=sys.stderr,
                )
                failed = True
                continue

            if r is None:
                failed = True
                continue

            results.append(r)
            if not r.get("agl_certified", False) or r.get("bound_violations", 0) > 0:
                failed = True

        if args.json:
            with open(args.json, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=2)
            print(f"\nResultados exportados para {args.json}")
        return 1 if failed else 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
