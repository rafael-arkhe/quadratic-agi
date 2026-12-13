#!/usr/bin/env python3
"""Verifica consolidação dos contratos EVM em arkhe-chain e paridade de payment.rs."""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

PARITY_FILES = [
    "crates/l1-distribution/arkhe-hyperspace-sdk/src/payment.rs",
    "crates/common/arkhe-zkvm-guest/Cargo.toml",
    "crates/common/arkhe-zkvm-guest/Cargo.lock",
    "crates/common/arkhe-zkvm-guest/src/lib.rs",
    "crates/common/arkhe-zkvm-guest/src/main.rs",
    "crates/common/arkhe-zkvm-guest/tests/zkvm_guest_integration.rs",
]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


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

    for rel_path in PARITY_FILES:
        file_path = base_dir / rel_path
        if not file_path.is_file():
            errors.append(f"Arquivo ausente: {file_path}")
    return errors


def verify_peer(base_dir: Path, peer_dir: Path) -> list[str]:
    errors: list[str] = []
    for rel_path in PARITY_FILES:
        local_file = base_dir / rel_path
        peer_file = peer_dir / rel_path
        if not local_file.is_file():
            errors.append(f"Arquivo local ausente: {local_file}")
            continue
        if not peer_file.is_file():
            errors.append(f"Arquivo no repositório canônico ausente: {peer_file}")
            continue
        if sha256_file(local_file) != sha256_file(peer_file):
            errors.append(f"Divergência byte-a-byte entre {local_file} e {peer_file}.")
    return errors


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    default_base = repo_root / "arkhe-agi-p2p"

    parser = argparse.ArgumentParser(
        description="Valida consolidação de contratos EVM em arkhe-chain e paridade de payment.rs/arkhe-zkvm-guest."
    )
    parser.add_argument("--base-dir", type=Path, default=default_base)
    parser.add_argument("--peer-root", type=Path, default=None)
    args = parser.parse_args()

    errors = verify_root(args.base_dir)
    if args.peer_root is not None:
        errors.extend(verify_peer(args.base_dir, args.peer_root))

    if errors:
        for err in errors:
            print(f"erro: {err}", file=sys.stderr)
        return 1

    peer_note = f" + paridade byte-a-byte com {args.peer_root}" if args.peer_root else ""
    print(
        f"ok: consolidação EVM + paridade payment.rs/arkhe-zkvm-guest aprovada ({len(PARITY_FILES)} arquivos{peer_note})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
