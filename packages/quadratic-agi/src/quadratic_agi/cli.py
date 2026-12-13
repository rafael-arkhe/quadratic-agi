#!/usr/bin/env python3
"""
quadratic_agi.cli — interface de linha de comando.

Uso:
    quadratic-agi audit --k 3 4
    quadratic-agi audit --k 4 --json results.json
    quadratic-agi gl
    quadratic-agi gate --bundle evidence.json --checkpoint-digest <hex> [--policy strict|lab]
"""
import argparse
from dataclasses import asdict, replace
import json
from pathlib import Path
import sys

from .core.quadratic_audit_v7 import audit, gillot_langevin_reference
from .governance import (
    CognitionBridgeClient,
    CognitionBridgeConfig,
    GovernanceError,
    MetacognitiveProfile,
    VerificationOutcome,
)
from .policy import VerificationPolicy


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="quadratic-agi",
        description="Auditoria de h: {±1}^k -> {-1,0,1} quadráticas e portão de governança RSI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Enumera e audita h quadráticas")
    p_audit.add_argument(
        "--k", type=int, nargs="+", default=[4],
        help="Dimensões a auditar (default: 4)",
    )
    p_audit.add_argument(
        "--timeout", type=int, default=3600,
        help="Timeout do CP-SAT em segundos (default: 3600)",
    )
    p_audit.add_argument(
        "--max-solutions", type=int, default=1_000_000,
        help="Cap de soluções (default: 1_000_000)",
    )
    p_audit.add_argument(
        "--json", type=str, default=None,
        help="Exportar resultados para JSON",
    )
    p_audit.add_argument(
        "--quiet", action="store_true",
        help="Suprimir progresso",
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
        if not args.checkpoint_digest or not args.checkpoint_digest.strip():
            print(
                "[ERRO] --checkpoint-digest deve ser uma string não vazia.",
                file=sys.stderr,
            )
            return 1

        bundle_path = Path(args.bundle)
        try:
            raw_bundle = bundle_path.read_text(encoding="utf-8")
            evidence_bundle = json.loads(raw_bundle)
        except (OSError, json.JSONDecodeError) as exc:
            print(
                f"[ERRO] Falha ao ler pacote de evidências em '{bundle_path}': {exc}",
                file=sys.stderr,
            )
            return 1

        if not isinstance(evidence_bundle, dict):
            print(
                "[ERRO] Pacote de evidências deve ser um objeto JSON.",
                file=sys.stderr,
            )
            return 1

        policy = (
            VerificationPolicy.strict()
            if args.policy == "strict"
            else VerificationPolicy.lab()
        )
        cfg = CognitionBridgeConfig.from_env(
            runtime_id=args.runtime_id,
            policy=policy,
        )
        if args.runtime_dir is not None:
            cfg = replace(cfg, runtime_dir=args.runtime_dir)

        client = CognitionBridgeClient(config=cfg)
        try:
            result = client.verify_and_gate(
                checkpoint_digest=args.checkpoint_digest.strip(),
                profile=MetacognitiveProfile(),
                constraint_outcomes={"rsi_evidence": VerificationOutcome.PASS},
                evidence_bundle=evidence_bundle,
                external_goal=args.external_goal,
            )
        except GovernanceError as exc:
            print(
                f"[ERRO] Portão de governança rejeitado: {exc}",
                file=sys.stderr,
            )
            return 1

        structured = {
            "allowed": result.allowed,
            "checkpoint_digest": result.checkpoint_digest,
            "accumulator_hash": result.accumulator_hash,
            "winding_index": result.winding_index,
            "lease_id": result.lease_id,
            "ledger_entry_hash": result.ledger_entry_hash,
            "policy_digest": result.policy_digest,
            "policy_profile": policy.profile_name,
            "cognitive_decision": asdict(result.cognitive_decision),
        }
        serialized = json.dumps(structured, indent=2, ensure_ascii=False)
        print(serialized)
        if args.json:
            Path(args.json).write_text(serialized + "\n", encoding="utf-8")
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
            if (
                not r.get("agl_certified", False)
                or r.get("bound_violations", 0) > 0
            ):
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
