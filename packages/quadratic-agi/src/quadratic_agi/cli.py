#!/usr/bin/env python3
"""
quadratic_agi.cli — interface de linha de comando.

Uso:
    quadratic-agi audit --k 3 4
    quadratic-agi audit --k 4 --json results.json
    quadratic-agi gate --bundle evidence.json --checkpoint-digest <hex>
    quadratic-agi gl
    quadratic-agi gate --bundle evidence.json --checkpoint-digest <hex> [--policy strict|lab]
"""

import argparse
import json
import sys
from pathlib import Path

from .core.quadratic_audit_v7 import HAS_BOOLCRYPT, audit, gillot_langevin_reference
from .governance import (
    CognitionBridgeClient,
    CognitionBridgeConfig,
    GovernanceError,
    MetacognitiveProfile,
    VerificationOutcome,
)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="quadratic-agi",
        description="Auditoria de h: {±1}^k -> {-1,0,1} quadráticas e portão de governança RSI.",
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
    p_audit.add_argument(
        "--allow-indeterminate",
        action="store_true",
        help="Permitir auditoria com equivalência AGL indeterminada para k >= 5 sem boolcrypt",
    )

    p_gate = sub.add_parser(
        "gate",
        help="Verifica pacote de evidências RSI via ponte de governança cognitiva",
    )
    p_gate.add_argument(
        "--bundle",
        type=str,
        required=True,
        help="Caminho para o arquivo JSON do pacote de evidências RSI",
    )
    p_gate.add_argument(
        "--checkpoint-digest",
        type=str,
        required=True,
        help="Resumo hexadecimal do checkpoint a validar",
    )
    p_gate.add_argument(
        "--runtime-id",
        type=str,
        default="quadratic-agi",
        help="Identificador do runtime para a ponte cognitiva (default: quadratic-agi)",
    )
    p_gate.add_argument(
        "--external-goal",
        type=str,
        default=None,
        help="Objetivo externo opcional enviado à ponte cognitiva",
    )
    p_gate.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Imprimir veredito estruturado em JSON",
    )

    sub.add_parser("gl", help="Referência Gillot–Langevin 2023")

    p_gate = sub.add_parser(
        "gate",
        help="Verifica pacote de evidências RSI e executa o portão de governança cognitiva",
    )
    p_gate.add_argument(
        "--bundle",
        type=str,
        required=True,
        help="Caminho para o arquivo JSON do pacote de evidências RSI v2",
    )
    p_gate.add_argument(
        "--checkpoint-digest",
        type=str,
        required=True,
        help="Resumo hexadecimal do checkpoint a ser validado pelo portão",
    )
    p_gate.add_argument(
        "--policy",
        choices=("strict", "lab"),
        default="strict",
        help="Perfil de política de verificação: strict (padrão) ou lab",
    )
    p_gate.add_argument(
        "--runtime-id",
        type=str,
        default="quadratic-agi",
        help="Identificador do runtime cognitivo (padrão: quadratic-agi)",
    )
    p_gate.add_argument(
        "--runtime-dir",
        type=str,
        default=None,
        help="Diretório opcional do arkhe-runtime (sobrescreve ARKHE_RUNTIME_DIR)",
    )
    p_gate.add_argument(
        "--external-goal",
        type=str,
        default=None,
        help="Meta externa opcional enviada ao worker cognitivo",
    )
    p_gate.add_argument(
        "--json",
        type=str,
        default=None,
        help="Exportar resultado estruturado do portão para arquivo JSON",
    )

    args = parser.parse_args(argv)

    if args.command == "gl":
        gillot_langevin_reference()
        return 0

    if args.command == "gate":
        bundle_path = Path(args.bundle)
        try:
            raw_bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(
                f"[ERRO] Não foi possível ler o pacote de evidências '{bundle_path}': {exc}",
                file=sys.stderr,
            )
            return 1

        if not isinstance(raw_bundle, dict):
            print(
                f"[ERRO] Pacote de evidências '{bundle_path}' deve ser um objeto JSON.",
                file=sys.stderr,
            )
            return 1

        checkpoint_digest = args.checkpoint_digest.strip()
        if not checkpoint_digest:
            print(
                "[ERRO] --checkpoint-digest deve ser uma string hexadecimal não vazia.",
                file=sys.stderr,
            )
            return 1

        config = CognitionBridgeConfig.from_env(runtime_id=args.runtime_id)
        client = CognitionBridgeClient(config)
        try:
            res = client.verify_and_gate(
                checkpoint_digest=checkpoint_digest,
                profile=MetacognitiveProfile(),
                constraint_outcomes={"cli_gate": VerificationOutcome.PASS},
                evidence_bundle=raw_bundle,
                external_goal=args.external_goal,
            )
        except GovernanceError as exc:
            if args.json_output:
                print(
                    json.dumps(
                        {
                            "allowed": False,
                            "checkpoint_digest": checkpoint_digest,
                            "error": str(exc),
                        },
                        indent=2,
                    )
                )
            else:
                print(
                    f"[NEGADO] Portão de governança rejeitou a verificação: {exc}",
                    file=sys.stderr,
                )
            return 1

        if args.json_output:
            print(
                json.dumps(
                    {
                        "allowed": res.allowed,
                        "lease_id": res.lease_id,
                        "checkpoint_digest": res.checkpoint_digest,
                        "accumulator_hash": res.accumulator_hash,
                        "winding_index": res.winding_index,
                        "ledger_entry_hash": res.ledger_entry_hash,
                        "policy_digest": res.policy_digest,
                        "anchor": res.cognitive_decision.anchor,
                        "action": res.cognitive_decision.action,
                    },
                    indent=2,
                )
            )
        else:
            print(
                f"[APROVADO] lease_id={res.lease_id} "
                f"accumulator_hash={res.accumulator_hash} "
                f"anchor={res.cognitive_decision.anchor} "
                f"action={res.cognitive_decision.action}"
            )
        return 0

    if args.command == "audit":
        k_ge_5 = [k for k in args.k if k >= 5]
        if k_ge_5 and not HAS_BOOLCRYPT and not args.allow_indeterminate:
            print(
                f"[ERRO] Auditoria para k={k_ge_5} requer a dependência opcional `boolcrypt` "
                "para certificação de equivalência AGL exata (HAS_BOOLCRYPT=False). "
                "Instale com `pip install 'quadratic-agi[boolcrypt]'` "
                "(ou `uv pip install 'quadratic-agi[boolcrypt]'`), ou informe "
                "`--allow-indeterminate` para prosseguir explicitamente sem certificação AGL.",
                file=sys.stderr,
            )
            return 1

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
