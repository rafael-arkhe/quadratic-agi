#!/usr/bin/env python3
"""Verifica consolidação dos contratos EVM e crates P2P em arkhe-chain/p2p."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

CANONICAL_PEER_FILES = [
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
]


def verify_root(base_dir: Path) -> list[str]:
    errors: list[str] = []
    contracts_dir = base_dir / "contracts"
    if contracts_dir.exists():
        sol_files = sorted(contracts_dir.rglob("*.sol"))
        if sol_files:
            listed = ", ".join(str(p.relative_to(base_dir)) for p in sol_files)
            errors.append(
                f"Contratos Solidity duplicados encontrados (fonte canônica é arkhe-chain/p2p/contracts): {listed}"
            )
    readme = contracts_dir / "README.md"
    if not readme.is_file():
        errors.append(f"Documentação de redirecionamento ausente: {readme}")

    crates_dir = base_dir / "crates"
    if crates_dir.exists():
        cargo_files = sorted(crates_dir.rglob("Cargo.toml"))
        if cargo_files:
            listed = ", ".join(str(p.relative_to(base_dir)) for p in cargo_files)
            errors.append(
                f"Crates Rust P2P duplicados encontrados (fonte canônica é arkhe-chain/p2p/crates): {listed}"
            )
    return errors


def verify_peer(peer_dir: Path) -> list[str]:
    errors: list[str] = []
    for rel_path in CANONICAL_PEER_FILES:
        peer_file = peer_dir / rel_path
        if not peer_file.is_file():
            errors.append(f"Arquivo canônico ausente em {peer_dir}: {rel_path}")
    return errors


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    default_base = repo_root / "archive" / "arkhe-agi-p2p"

    parser = argparse.ArgumentParser(
        description="Valida consolidação de contratos EVM e crates P2P em arkhe-chain/p2p."
    )
    parser.add_argument("--base-dir", type=Path, default=default_base)
    parser.add_argument("--peer-root", type=Path, default=None)
    args = parser.parse_args()

    errors = verify_root(args.base_dir)
    if args.peer_root is not None:
        errors.extend(verify_peer(args.peer_root))

    if errors:
        for err in errors:
            print(f"erro: {err}", file=sys.stderr)
        return 1

    peer_note = f" + verificação canônica em {args.peer_root}" if args.peer_root else ""
    print(f"ok: consolidação EVM e crates P2P em arkhe-chain/p2p aprovada{peer_note}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
