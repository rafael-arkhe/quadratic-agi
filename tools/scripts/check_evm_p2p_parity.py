#!/usr/bin/env python3
"""Verifica paridade byte-a-byte dos contratos EVM e de payment.rs entre quadratic-agi/arkhe-agi-p2p e arkhe-chain/p2p."""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

CANONICAL_FILES = [
    "contracts/Governance.sol",
    "contracts/PaymentChannel.sol",
    "contracts/InferenceAttestation.sol",
    "contracts/test/Governance.t.sol",
    "contracts/test/PaymentChannel.t.sol",
    "contracts/test/InferenceAttestation.t.sol",
    "crates/l1-distribution/arkhe-hyperspace-sdk/src/payment.rs",
]

MANIFEST_REL_PATH = "contracts/parity-manifest.sha256"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_manifest(manifest_path: Path) -> dict[str, str]:
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifesto de paridade não encontrado: {manifest_path}")
    entries: dict[str, str] = {}
    for line_no, raw in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ValueError(f"Linha inválida ({line_no}) em {manifest_path}: {raw}")
        digest, rel_path = parts
        entries[rel_path] = digest
    return entries


def verify_root(base_dir: Path) -> list[str]:
    errors: list[str] = []
    manifest_path = base_dir / MANIFEST_REL_PATH
    try:
        manifest = load_manifest(manifest_path)
    except Exception as exc:  # noqa: BLE001
        return [str(exc)]

    expected_set = set(CANONICAL_FILES)
    manifest_set = set(manifest.keys())
    if expected_set != manifest_set:
        missing = sorted(expected_set - manifest_set)
        extra = sorted(manifest_set - expected_set)
        errors.append(
            f"Conjunto de arquivos no manifesto diverge do esperado (ausentes={missing}, extras={extra})."
        )

    for rel_path in CANONICAL_FILES:
        file_path = base_dir / rel_path
        if not file_path.is_file():
            errors.append(f"Arquivo ausente: {file_path}")
            continue
        actual = sha256_file(file_path)
        expected = manifest.get(rel_path)
        if expected != actual:
            errors.append(
                f"Divergência SHA-256 em {rel_path}: esperado {expected}, encontrado {actual}."
            )
    return errors


def verify_peer(base_dir: Path, peer_dir: Path) -> list[str]:
    errors: list[str] = []
    for rel_path in [*CANONICAL_FILES, MANIFEST_REL_PATH]:
        local_file = base_dir / rel_path
        peer_file = peer_dir / rel_path
        if not local_file.is_file():
            errors.append(f"Arquivo local ausente: {local_file}")
            continue
        if not peer_file.is_file():
            errors.append(f"Arquivo no repositório canônico ausente: {peer_file}")
            continue
        if local_file.read_bytes() != peer_file.read_bytes():
            errors.append(f"Divergência byte-a-byte entre {local_file} e {peer_file}.")
    return errors


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    default_base = repo_root / "arkhe-agi-p2p"

    parser = argparse.ArgumentParser(
        description="Valida paridade SHA-256 e byte-a-byte entre quadratic-agi/arkhe-agi-p2p e arkhe-chain/p2p."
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
    print(f"ok: paridade EVM + payment.rs aprovada ({len(CANONICAL_FILES)} arquivos{peer_note}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
