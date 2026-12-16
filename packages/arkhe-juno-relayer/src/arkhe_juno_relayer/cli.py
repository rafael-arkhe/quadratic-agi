"""Ponto de entrada CLI canônico (`arkhe-anchor-relayer`) para ancoragem Arkhe -> Juno."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from .relayer import anchor_receipt
from .transport import (
    DEFAULT_BROADCAST_MODE,
    DEFAULT_CHAIN_ID,
    DEFAULT_GAS,
    DEFAULT_JUNOD_BIN,
    DEFAULT_MAX_RETRIES,
    DEFAULT_NODE,
    DEFAULT_RETRY_BACKOFF_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    CommandRunner,
)
from .trust import validate_axelar_trust_declaration


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="arkhe-anchor-relayer",
        description=(
            "Relayer off-chain canônico de recibos EVM ActionGate para Juno ReceiptAnchor "
            "(x/feepay wallet_limit=100, --fees 0ujuno, padrão uni-7)."
        ),
    )
    parser.add_argument(
        "--validate-axelar-manifest",
        type=Path,
        default=None,
        help="Valida o manifesto JSON da declaração de confiança Axelar (50 validadores, QV, 2/3).",
    )
    parser.add_argument(
        "--contract",
        default=None,
        help="Endereço do contrato ReceiptAnchor na Juno.",
    )
    parser.add_argument(
        "--from-key",
        default=None,
        help="Nome ou endereço da chave signatária no keyring.",
    )
    parser.add_argument(
        "--source-chain",
        default=None,
        help="Identificador da cadeia de origem do recibo.",
    )
    parser.add_argument(
        "--receipt-hash",
        default=None,
        help="Hash criptográfico do recibo a ancorar.",
    )
    parser.add_argument(
        "--timestamp",
        type=int,
        default=None,
        help="Timestamp Unix (inteiro) do recibo.",
    )
    parser.add_argument(
        "--emitter-address",
        default=None,
        help="Chave pública secp256k1 em hexadecimal do ActionGate emissor.",
    )
    parser.add_argument(
        "--signature",
        default=None,
        help=(
            "Assinatura compacta ECDSA_SECP256K1 de 64 bytes (r || s, low-s) em "
            "base64 sobre sha256(f'{source_chain}:{receipt_hash}:{timestamp}')."
        ),
    )
    parser.add_argument(
        "--chain-id",
        default=DEFAULT_CHAIN_ID,
        help=f"Chain ID da Juno (padrão: {DEFAULT_CHAIN_ID}).",
    )
    parser.add_argument(
        "--node",
        default=DEFAULT_NODE,
        help=f"Endpoint RPC da Juno (padrão: {DEFAULT_NODE}).",
    )
    parser.add_argument(
        "--junod-bin",
        default=DEFAULT_JUNOD_BIN,
        help=f"Binário CLI junod (padrão: {DEFAULT_JUNOD_BIN}).",
    )
    parser.add_argument(
        "--gas",
        default=DEFAULT_GAS,
        help=f"Configuração de gas (padrão: {DEFAULT_GAS}).",
    )
    parser.add_argument(
        "--broadcast-mode",
        default=DEFAULT_BROADCAST_MODE,
        help=f"Modo de broadcast da transação (padrão: {DEFAULT_BROADCAST_MODE}).",
    )
    parser.add_argument(
        "--keyring-backend",
        default=None,
        help="Backend de keyring opcional do junod.",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=DEFAULT_MAX_RETRIES,
        help=f"Número máximo de retries para erros transitórios (padrão: {DEFAULT_MAX_RETRIES}).",
    )
    parser.add_argument(
        "--retry-backoff-seconds",
        type=float,
        default=DEFAULT_RETRY_BACKOFF_SECONDS,
        help=f"Atraso base em segundos entre retries (padrão: {DEFAULT_RETRY_BACKOFF_SECONDS}).",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Timeout por tentativa em segundos (padrão: {DEFAULT_TIMEOUT_SECONDS}).",
    )
    parser.add_argument(
        "--strict-low-s",
        action="store_true",
        default=False,
        help=(
            "Rejeita assinaturas high-S antes do broadcast em vez de normalizá-las "
            "automaticamente para low-S."
        ),
    )
    return parser


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    runner: CommandRunner | None = None,
) -> int:
    """Executa a CLI unificada `arkhe-anchor-relayer`."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    parser = _build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.validate_axelar_manifest is not None:
        manifest = json.loads(args.validate_axelar_manifest.read_text(encoding="utf-8"))
        validate_axelar_trust_declaration(manifest)
        print(
            f"OK: manifesto Axelar validado ({args.validate_axelar_manifest}): "
            "50 validadores, votação quadrática, limiar 2/3, x/feepay wallet_limit=100."
        )
        return 0

    submit_fields = (
        args.contract,
        args.from_key,
        args.source_chain,
        args.receipt_hash,
        args.timestamp,
        args.emitter_address,
        args.signature,
    )
    if all(value is None for value in submit_fields):
        parser.print_help()
        return 0

    if (
        args.contract is None
        or args.from_key is None
        or args.source_chain is None
        or args.receipt_hash is None
        or args.timestamp is None
    ):
        parser.error(
            "--contract, --from-key, --source-chain, --receipt-hash e --timestamp são obrigatórios para submissão."
        )

    ok = anchor_receipt(
        contract_address=args.contract,
        from_key=args.from_key,
        source_chain=args.source_chain,
        receipt_hash=args.receipt_hash,
        timestamp=args.timestamp,
        emitter_address=args.emitter_address,
        signature=args.signature,
        chain_id=args.chain_id,
        node=args.node,
        junod_bin=args.junod_bin,
        gas=args.gas,
        broadcast_mode=args.broadcast_mode,
        keyring_backend=args.keyring_backend,
        max_retries=args.max_retries,
        retry_backoff_seconds=args.retry_backoff_seconds,
        timeout_seconds=args.timeout_seconds,
        normalize_signature=not args.strict_low_s,
        runner=runner,
    )
    return 0 if ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada console script `arkhe-anchor-relayer`."""
    return run_cli(argv)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
