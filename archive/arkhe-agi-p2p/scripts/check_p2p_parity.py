#!/usr/bin/env python3
"""Verifica consolidação de contratos e crates P2P entre arkhe-chain/p2p e quadratic-agi/archive/arkhe-agi-p2p."""

from __future__ import annotations

import argparse
import pathlib
import sys

CANONICAL_FILES = [
    "contracts/IZkVerifier.sol",
    "contracts/ArkheZkVerifier.sol",
    "contracts/Governance.sol",
    "contracts/PaymentChannel.sol",
    "contracts/InferenceAttestation.sol",
    "contracts/foundry.toml",
    "crates/l1-distribution/arkhe-hyperspace-sdk/src/payment.rs",
    "crates/common/arkhe-zkvm-guest/Cargo.toml",
    "crates/common/arkhe-zkvm-guest/Cargo.lock",
    "crates/common/arkhe-zkvm-guest/src/lib.rs",
    "crates/common/arkhe-zkvm-guest/src/main.rs",
    "crates/common/arkhe-zkvm-guest/tests/zkvm_guest_integration.rs",
    "scripts/verify_zkvm_guest_elf.sh",
]


def check_quadratic_consolidated(quadratic_p2p: pathlib.Path) -> list[str]:
    errors: list[str] = []
    contracts_dir = quadratic_p2p / "contracts"
    if contracts_dir.exists():
        sol_files = sorted(contracts_dir.rglob("*.sol"))
        if sol_files:
            listed = ", ".join(str(p.relative_to(quadratic_p2p)) for p in sol_files)
            errors.append(
                f"Contratos Solidity duplicados encontrados em quadratic-agi/archive/arkhe-agi-p2p: {listed}"
            )
    if not (contracts_dir / "README.md").is_file():
        errors.append("Documentação de redirecionamento ausente: contracts/README.md")

    crates_dir = quadratic_p2p / "crates"
    if crates_dir.exists():
        cargo_files = sorted(crates_dir.rglob("Cargo.toml"))
        if cargo_files:
            listed = ", ".join(str(p.relative_to(quadratic_p2p)) for p in cargo_files)
            errors.append(
                f"Crates Rust P2P duplicados encontrados em quadratic-agi/archive/arkhe-agi-p2p: {listed}"
            )
    return errors


def check_canonical_files(arkhe_chain_p2p: pathlib.Path) -> list[str]:
    errors: list[str] = []
    for rel in CANONICAL_FILES:
        if not (arkhe_chain_p2p / rel).is_file():
            errors.append(f"Arquivo canônico ausente em arkhe-chain/p2p: {rel}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Valida consolidação de contratos e crates P2P entre arkhe-chain/p2p e quadratic-agi/archive/arkhe-agi-p2p."
    )
    parser.add_argument("--arkhe-chain-p2p", type=pathlib.Path, default=None)
    parser.add_argument("--quadratic-agi-p2p", type=pathlib.Path, default=None)
    args = parser.parse_args()

    errors: list[str] = []
    if args.arkhe_chain_p2p is not None:
        errors.extend(check_canonical_files(args.arkhe_chain_p2p))
    if args.quadratic_agi_p2p is not None:
        errors.extend(check_quadratic_consolidated(args.quadratic_agi_p2p))

    if errors:
        for err in errors:
            print(f"ERRO: {err}", file=sys.stderr)
        return 1

    print("Consolidação de contratos e crates P2P verificada com sucesso.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
