import argparse
import difflib
import json
from pathlib import Path
import struct
import sys

import blake3

try:
    from scripts.arkhe_l10n import t, t_fmt
except ImportError:
    from arkhe_l10n import t, t_fmt

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_VECTORS_PATH = REPO_ROOT / "tests" / "golden_vectors.json"




def _encode_major_and_arg(major: int, val: int) -> bytes:
    if val < 0:
        raise ValueError("O argumento CBOR deve ser não negativo")
    mt = major << 5
    if val < 24:
        return bytes([mt | val])
    if val <= 0xFF:
        return bytes([mt | 24, val])
    if val <= 0xFFFF:
        return bytes([mt | 25]) + struct.pack(">H", val)
    if val <= 0xFFFFFFFF:
        return bytes([mt | 26]) + struct.pack(">I", val)
    if val <= 0xFFFFFFFFFFFFFFFF:
        return bytes([mt | 27]) + struct.pack(">Q", val)
    raise ValueError(f"Inteiro CBOR fora do intervalo de 64 bits: {val}")


def encode_canonical_cbor(value) -> bytes:
    """Deterministic RFC 8949 / AKG-CBOR-v1 canonical CBOR encoder.

    Follows AKG-CBOR-v1 rules:
    - Shortest-form integer and length encodings (RFC 8949 §4.2.1).
    - Bytewise lexicographical map key ordering (RFC 8949 §4.2.1).
    - Floating-point values are forbidden.
    """
    if value is None:
        return b"\xf6"
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        if value >= 0:
            return _encode_major_and_arg(0, value)
        return _encode_major_and_arg(1, -1 - value)
    if isinstance(value, float):
        raise ValueError("Números de ponto flutuante são proibidos em AKG-CBOR-v1")
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        return _encode_major_and_arg(2, len(raw)) + raw
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        return _encode_major_and_arg(3, len(encoded)) + encoded
    if isinstance(value, (list, tuple)):
        parts = [_encode_major_and_arg(4, len(value))]
        for item in value:
            parts.append(encode_canonical_cbor(item))
        return b"".join(parts)
    if isinstance(value, dict):
        encoded_entries = [
            (encode_canonical_cbor(k), encode_canonical_cbor(v))
            for k, v in value.items()
        ]
        encoded_entries.sort(key=lambda pair: pair[0])
        parts = [_encode_major_and_arg(5, len(encoded_entries))]
        for ek, ev in encoded_entries:
            parts.append(ek)
            parts.append(ev)
        return b"".join(parts)
    raise TypeError(f"Tipo não suportado para codificação AKG-CBOR-v1: {type(value).__name__}")


PROFILE_ID = "AKG-MMR-v2"


def blake3_hash(data: bytes) -> bytes:
    return blake3.blake3(data).digest()


def leaf_hash(leaf_data: bytes) -> bytes:
    return blake3_hash(b"\x00" + leaf_data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return blake3_hash(b"\x01" + left + right)


def bag_hash(size: int, right_peak: bytes, left_acc: bytes) -> bytes:
    size_prefix = struct.pack("<Q", size)
    return blake3_hash(b"\x02" + size_prefix + right_peak + left_acc)


def mountain_layout(n: int):
    layout = []
    current_idx = 0
    remaining = n
    while remaining > 0:
        height = remaining.bit_length() - 1
        size = 1 << height
        layout.append((current_idx, size, height))
        current_idx += size
        remaining -= size
    return layout


def perfect_tree_root(leaf_hashes):
    level = list(leaf_hashes)
    while len(level) > 1:
        level = [node_hash(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def mmr_peaks(leaves):
    n = len(leaves)
    if n == 0:
        return []
    hashed = [leaf_hash(bytes.fromhex(x)) for x in leaves]
    return [perfect_tree_root(hashed[start:start + size]) for start, size, _ in mountain_layout(n)]


def mmr_root(leaves):
    peaks = mmr_peaks(leaves)
    if not peaks:
        return blake3_hash(b"")

    if len(peaks) == 1:
        return peaks[0]
    acc = peaks[-1]
    for i in range(len(peaks) - 2, -1, -1):
        acc = bag_hash(len(leaves), acc, peaks[i])
    return acc


def mmr_inclusion_proof(leaves, target_index):
    n = len(leaves)
    layout = mountain_layout(n)

    target_peak_idx = -1
    target_start = -1
    target_size = -1
    for i, (start_idx, size, _) in enumerate(layout):
        if start_idx <= target_index < start_idx + size:
            target_peak_idx = i
            target_start = start_idx
            target_size = size
            break

    proof_hashes = []
    proof_directions = []

    level_hashes = [
        leaf_hash(bytes.fromhex(leaves[i]))
        for i in range(target_start, target_start + target_size)
    ]
    current_pos = target_index - target_start

    while len(level_hashes) > 1:
        sibling_pos = current_pos ^ 1
        proof_hashes.append(level_hashes[sibling_pos].hex())
        if current_pos % 2 == 0:
            proof_directions.append("right")
        else:
            proof_directions.append("left")

        next_level = []
        for i in range(0, len(level_hashes), 2):
            next_level.append(node_hash(level_hashes[i], level_hashes[i + 1]))

        level_hashes = next_level
        current_pos //= 2

    peaks = mmr_peaks(leaves)
    for i, peak in enumerate(peaks):
        if i != target_peak_idx:
            proof_hashes.append(peak.hex())
            proof_directions.append(f"bag_peak_{i}")

    return proof_hashes, proof_directions


def mmr_consistency_proof(leaves, old_size):
    new_size = len(leaves)
    assert 0 <= old_size <= new_size
    if old_size == 0 or old_size == new_size:
        return [], [], []

    old_layout = mountain_layout(old_size)
    new_layout = mountain_layout(new_size)
    hashed = [leaf_hash(bytes.fromhex(x)) for x in leaves]
    all_new_peaks = mmr_peaks(leaves)

    common = 0
    while (
        common < len(old_layout)
        and common < len(new_layout)
        and old_layout[common] == new_layout[common]
    ):
        common += 1

    old_peaks = [all_new_peaks[i].hex() for i in range(common)]
    right_siblings = []

    if common == len(old_layout):
        new_peaks = [p.hex() for p in all_new_peaks[common:]]
    else:
        qc_leaf_start, _, qc_height = new_layout[common]
        for p_start, p_size, _ in old_layout[common:]:
            old_peaks.append(perfect_tree_root(hashed[p_start:p_start + p_size]).hex())

        last_start, last_size, last_height = old_layout[-1]
        cur_start = last_start - qc_leaf_start
        h = last_height

        sib_abs = qc_leaf_start + cur_start + last_size
        right_siblings.append(perfect_tree_root(hashed[sib_abs:sib_abs + (1 << h)]).hex())
        h += 1

        while h < qc_height:
            if (cur_start >> h) & 1:
                cur_start -= 1 << h
            else:
                sib_abs = qc_leaf_start + cur_start + (1 << h)
                right_siblings.append(
                    perfect_tree_root(hashed[sib_abs:sib_abs + (1 << h)]).hex()
                )
            h += 1

        new_peaks = [p.hex() for p in all_new_peaks[common + 1:]]

    return old_peaks, right_siblings, new_peaks


def seq_leaves(size: int):
    return [str(i + 1).zfill(64) for i in range(size)]


def generate_golden_vectors():
    vectors = []

    vectors.append(
        {
            "id": "BLAKE3-001",
            "component": "BLAKE3",
            "normative_source": "BLAKE3 Official Test Vectors (empty input)",
            "description": "BLAKE3 hash of empty input (32-byte output)",
            "input": {"data_hex": "", "domain": "none"},
            "expected_output": {"hash_hex": blake3_hash(b"").hex()},
        }
    )

    vectors.append(
        {
            "id": "BLAKE3-002",
            "component": "BLAKE3",
            "normative_source": "BLAKE3 Official Test Vectors (input 'abc')",
            "description": "BLAKE3 hash of ASCII 'abc'",
            "input": {"data_hex": "616263", "domain": "none"},
            "expected_output": {"hash_hex": blake3_hash(b"abc").hex()},
        }
    )

    gguf_metadata = {
        "architecture": "llama",
        "context_length": 4096,
        "license": "MIT",
    }
    gguf_cbor_bytes = encode_canonical_cbor(gguf_metadata)
    vectors.append(
        {
            "id": "GGUF-CANON-001",
            "component": "GGUF Canonicalization",
            "normative_source": "AKG-CBOR-v1 (RFC 8949 §4.2.1)",
            "description": "Canonical CBOR encoding of GGUF metadata map",
            "input": {"metadata": gguf_metadata},
            "expected_output": {
                "canonical_cbor_hex": gguf_cbor_bytes.hex(),
                "canonical_hash_hex": blake3_hash(gguf_cbor_bytes).hex(),
            },
        }
    )

    # Empty tree vector (MMR-000)
    vectors.append(
        {
            "id": "MMR-000",
            "component": "WormGraph MMR Empty",
            "normative_source": "spec/mmr-profile-v2.md (AKG-MMR-v2)",
            "description": "Empty Merkle Mountain Range (0 leaves) deterministic root BLAKE3('')",
            "input": {
                "profile": PROFILE_ID,
                "leaves": [],
                "hash_function": "BLAKE3",
            },
            "expected_output": {
                "root_hash_hex": mmr_root([]).hex(),
            },
        }
    )

    # Inclusion proofs covering power-of-two (1, 2, 4, 8) and non-power-of-two (3, 5, 7) trees
    for size in [1, 2, 3, 4, 5, 7, 8]:
        leaves = seq_leaves(size)
        target_index = min(2, size - 1)

        root = mmr_root(leaves)
        proof_hashes, proof_directions = mmr_inclusion_proof(leaves, target_index)

        vectors.append(
            {
                "id": f"MMR-{size:03d}",
                "component": "WormGraph MMR",
                "normative_source": "spec/mmr-profile-v2.md (AKG-MMR-v2)",
                "description": (
                    f"Merkle Mountain Range of {size} leaves, "
                    f"inclusion proof for leaf index {target_index}"
                ),
                "input": {
                    "profile": PROFILE_ID,
                    "leaves": leaves,
                    "target_index": target_index,
                    "hash_function": "BLAKE3",
                    "leaf_prefix": "00",
                    "node_prefix": "01",
                    "bag_prefix": "02",
                },
                "expected_output": {
                    "profile": PROFILE_ID,
                    "root_hash_hex": root.hex(),
                    "inclusion_proof_hashes": proof_hashes,
                    "inclusion_proof_directions": proof_directions,
                },
            }
        )

    # M-to-N Consistency proof vectors
    for old_size, new_size in [(0, 5), (3, 7), (4, 7), (5, 7), (4, 4)]:
        leaves = seq_leaves(new_size)
        old_root = mmr_root(leaves[:old_size])
        new_root = mmr_root(leaves)
        old_peaks, right_siblings, new_peaks = mmr_consistency_proof(leaves, old_size)
        vectors.append(
            {
                "id": f"MMR-CONS-{old_size:03d}-{new_size:03d}",
                "component": "WormGraph MMR Consistency",
                "normative_source": "spec/mmr-profile-v2.md (AKG-MMR-v2)",
                "description": f"Append-only consistency proof from M={old_size} to N={new_size}",
                "input": {
                    "profile": PROFILE_ID,
                    "leaves": leaves,
                    "old_size": old_size,
                    "new_size": new_size,
                },
                "expected_output": {
                    "profile": PROFILE_ID,
                    "old_root_hex": old_root.hex(),
                    "new_root_hex": new_root.hex(),
                    "old_peaks": old_peaks,
                    "right_siblings": right_siblings,
                    "new_peaks": new_peaks,
                },
            }
        )

    # Negative tamper cases for MMR inclusion & consistency
    leaves_7 = seq_leaves(7)
    root_7 = mmr_root(leaves_7).hex()
    hashes_7, dirs_7 = mmr_inclusion_proof(leaves_7, 2)
    tampered_leaf = "ff" + leaves_7[2][2:]
    vectors.append(
        {
            "id": "MMR-NEG-001",
            "component": "WormGraph MMR Negative",
            "normative_source": "spec/mmr-profile-v2.md (AKG-MMR-v2)",
            "description": "Tampered leaf hash must be rejected by inclusion verifier",
            "input": {
                "kind": "inclusion",
                "profile": PROFILE_ID,
                "leaf_hex": tampered_leaf,
                "leaf_index": 2,
                "total_leaves": 7,
                "hashes": hashes_7,
                "directions": dirs_7,
                "expected_root_hex": root_7,
            },
            "expected_output": {"valid": False},
        }
    )

    vectors.append(
        {
            "id": "MMR-NEG-002",
            "component": "WormGraph MMR Negative",
            "normative_source": "spec/mmr-profile-v2.md (AKG-MMR-v2)",
            "description": "Out-of-bounds leaf index must be rejected without panicking",
            "input": {
                "kind": "inclusion",
                "profile": PROFILE_ID,
                "leaf_hex": leaves_7[2],
                "leaf_index": 99,
                "total_leaves": 7,
                "hashes": hashes_7,
                "directions": dirs_7,
                "expected_root_hex": root_7,
            },
            "expected_output": {"valid": False},
        }
    )

    old_peaks_3_7, right_sibs_3_7, new_peaks_3_7 = mmr_consistency_proof(leaves_7, 3)
    tampered_right_sibs = ["00" * 32 for _ in right_sibs_3_7]
    vectors.append(
        {
            "id": "MMR-NEG-003",
            "component": "WormGraph MMR Negative",
            "normative_source": "spec/mmr-profile-v2.md (AKG-MMR-v2)",
            "description": "Tampered consistency right_siblings must be rejected",
            "input": {
                "kind": "consistency",
                "profile": PROFILE_ID,
                "old_size": 3,
                "new_size": 7,
                "old_root_hex": mmr_root(leaves_7[:3]).hex(),
                "new_root_hex": root_7,
                "old_peaks": old_peaks_3_7,
                "right_siblings": tampered_right_sibs,
                "new_peaks": new_peaks_3_7,
            },
            "expected_output": {"valid": False},
        }
    )

    vectors.append(
        {
            "id": "MMR-NEG-004",
            "component": "WormGraph MMR Negative",
            "normative_source": "spec/mmr-profile-v2.md (AKG-MMR-v2)",
            "description": "Legacy AKG-MMR-v1 profile must be rejected by AKG-MMR-v2 verifiers",
            "input": {
                "kind": "inclusion",
                "profile": "AKG-MMR-v1",
                "leaf_hex": leaves_7[2],
                "leaf_index": 2,
                "total_leaves": 7,
                "hashes": hashes_7,
                "directions": dirs_7,
                "expected_root_hex": root_7,
            },
            "expected_output": {"valid": False},
        }
    )

    c2pa_claim = {
        "claim_generator_info": [{"name": "Arkhe", "version": "1.0"}],
        "instanceID": "urn:uuid:dummy",
        "signature": "sig_dummy",
        "alg": "sha256",
    }
    c2pa_cbor_bytes = encode_canonical_cbor(c2pa_claim)
    vectors.append(
        {
            "id": "C2PA-001",
            "component": "C2PA Manifest Parsing",
            "normative_source": "C2PA Spec 2.3 (Claim Canonicalization)",
            "description": "Extraction and canonicalization of C2PA claim-map-v2 fields",
            "input": {"claim_json": c2pa_claim},
            "expected_output": {
                "canonical_cbor_hex": c2pa_cbor_bytes.hex(),
                "claim_hash_hex": blake3_hash(c2pa_cbor_bytes).hex(),
            },
        }
    )

    vectors.append(
        {
            "id": "C2PA-NEG-001",
            "component": "C2PA Manifest Parsing",
            "normative_source": "C2PA Spec 2.3 (Claim Canonicalization)",
            "description": "Malformed C2PA claim missing required fields, should be rejected",
            "input": {
                "claim_json": {
                    "claim_generator": "Arkhe/1.0",
                    "title": "test_asset.jpg",
                    "format": "image/jpeg",
                    "alg": "Ed25519",
                }
            },
            "expected_output": {
                "canonical_cbor_hex": "",
                "claim_hash_hex": "",
            },
        }
    )

    return {
        "$schema": "https://arkhe.dev/schemas/golden-vectors-v1.json",
        "version": "AKG-CBOR-v1",
        "generated_by": "scripts/generate_vectors.py",
        "vectors": vectors,
    }


def render_golden_vectors() -> str:
    return json.dumps(generate_golden_vectors(), indent=2) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Gerador determinístico e verificador de divergência para os golden vectors do Arkhe."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="Verifica se o arquivo golden_vectors.json de destino corresponde à saída gerada.",
    )
    mode.add_argument(
        "--write",
        action="store_true",
        help="Grava os golden vectors determinísticos diretamente no caminho de destino.",
    )
    parser.add_argument(
        "--target",
        type=Path,
        default=DEFAULT_VECTORS_PATH,
        help="Caminho para golden_vectors.json (padrão: tests/golden_vectors.json).",
    )
    args = parser.parse_args(argv)

    rendered = render_golden_vectors()

    if args.check:
        if not args.target.exists():
            print(f"ERRO: Arquivo de golden vectors ausente: {args.target}", file=sys.stderr)
            return 1
        actual = args.target.read_text(encoding="utf-8")
        if actual != rendered:
            diff = difflib.unified_diff(
                actual.splitlines(keepends=True),
                rendered.splitlines(keepends=True),
                fromfile=str(args.target),
                tofile="gerado",
            )
            sys.stderr.writelines(diff)
            return 1
        return 0

    if args.write:
        args.target.parent.mkdir(parents=True, exist_ok=True)
        args.target.write_text(rendered, encoding="utf-8")
        return 0

    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
