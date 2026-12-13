#!/usr/bin/env python3
"""Verifica paridade entre arkhe-chain/p2p e quadratic-agi/arkhe-agi-p2p."""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import sys

PARITY_FILES = [
    "crates/l1-distribution/arkhe-hyperspace-sdk/src/payment.rs",
    "crates/common/arkhe-zkvm-guest/Cargo.toml",
    "crates/common/arkhe-zkvm-guest/Cargo.lock",
    "crates/common/arkhe-zkvm-guest/src/lib.rs",
    "crates/common/arkhe-zkvm-guest/src/main.rs",
    "crates/common/arkhe-zkvm-guest/tests/zkvm_guest_integration.rs",
    "scripts/verify_zkvm_guest_elf.sh",
    "scripts/check_p2p_parity.py",
]

CANONICAL_CONTRACTS = [
    "contracts/IZkVerifier.sol",
    "contracts/ArkheZkVerifier.sol",
    "contracts/Governance.sol",
    "contracts/PaymentChannel.sol",
    "contracts/InferenceAttestation.sol",
    "contracts/foundry.toml",
]


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_quadratic_no_duplicate_contracts(quadratic_p2p: pathlib.Path) -> list[str]:
    errors: list[str] = []
    contracts_dir = quadratic_p2p / "contracts"
    if contracts_dir.exists():
        sol_files = sorted(contracts_dir.rglob("*.sol"))
        if sol_files:
            listed = ", ".join(str(p.relative_to(quadratic_p2p)) for p in sol_files)
            errors.append(
                f"Contratos Solidity duplicados encontrados em quadratic-agi/arkhe-agi-p2p: {listed}"
            )
    return errors


def check_canonical_contracts(arkhe_chain_p2p: pathlib.Path) -> list[str]:
    errors: list[str] = []
    for rel in CANONICAL_CONTRACTS:
        if not (arkhe_chain_p2p / rel).is_file():
            errors.append(f"Contrato canônico ausente em arkhe-chain/p2p: {rel}")
    return errors


def check_file_parity(arkhe_chain_p2p: pathlib.Path, quadratic_p2p: pathlib.Path) -> list[str]:
    errors: list[str] = []
    for rel in PARITY_FILES:
        a = arkhe_chain_p2p / rel
        b = quadratic_p2p / rel
        if not a.is_file():
            errors.append(f"Arquivo ausente em arkhe-chain/p2p: {rel}")
            continue
        if not b.is_file():
            errors.append(f"Arquivo ausente em quadratic-agi/arkhe-agi-p2p: {rel}")
            continue
        if sha256_file(a) != sha256_file(b):
            errors.append(f"Divergência de paridade em {rel}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Valida consolidação de contratos e paridade entre arkhe-chain/p2p e quadratic-agi/arkhe-agi-p2p."
    )
    parser.add_argument("--arkhe-chain-p2p", type=pathlib.Path, default=None)
    parser.add_argument("--quadratic-agi-p2p", type=pathlib.Path, default=None)
    args = parser.parse_args()

    errors: list[str] = []
    if args.arkhe_chain_p2p is not None:
        errors.extend(check_canonical_contracts(args.arkhe_chain_p2p))
    if args.quadratic_agi_p2p is not None:
        errors.extend(check_quadratic_no_duplicate_contracts(args.quadratic_agi_p2p))
    if args.arkhe_chain_p2p is not None and args.quadratic_agi_p2p is not None:
        errors.extend(check_file_parity(args.arkhe_chain_p2p, args.quadratic_agi_p2p))

    if errors:
        for err in errors:
            print(f"ERRO: {err}", file=sys.stderr)
        return 1

    print("Paridade e consolidação de contratos verificadas com sucesso.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
