"""Gerador determinístico de referência para os golden vectors do Arkhe (golden-vectors-v2).

AVISO DE DESCONTINUAÇÃO: `tests/golden_vectors.json` e este ponto de entrada estão em
período de transição para consumidores legados. Utilize o ponto de entrada unificado
`python3 scripts/sync_vectors.py --write|--check` e o índice v2 em `tests/vectors/index.json`.

Cobre BLAKE3, GGUF (AKG-CBOR-v1), WormGraph MMR (AKG-MMR-v2), C2PA, recibos AFiR
(perfis 0x01 e 0x03 com ML-DSA-65 / FIPS 204), decisões de colateral TEE e casos de
conformidade RFC-0002 (Appendix B.1).
"""

import argparse
import difflib
import json
import struct
import subprocess
import sys
from pathlib import Path

try:
    import blake3 as _blake3_mod
except ImportError:
    _blake3_mod = None

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_VECTORS_PATH = REPO_ROOT / "tests" / "golden_vectors.json"
PROFILE_ID = "AKG-MMR-v2"

# --- Referência pura em Python do BLAKE3 (saída de 32 bytes, fallback sem dependência) ---
_IV = [
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
]
_MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
_CHUNK_START = 1 << 0
_CHUNK_END = 1 << 1
_PARENT = 1 << 2
_ROOT = 1 << 3
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _MASK32)) & _MASK32


def _g(state, a, b, c, d, mx, my):
    state[a] = (state[a] + state[b] + mx) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _round(state, m):
    _g(state, 0, 4, 8, 12, m[0], m[1])
    _g(state, 1, 5, 9, 13, m[2], m[3])
    _g(state, 2, 6, 10, 14, m[4], m[5])
    _g(state, 3, 7, 11, 15, m[6], m[7])
    _g(state, 0, 5, 10, 15, m[8], m[9])
    _g(state, 1, 6, 11, 12, m[10], m[11])
    _g(state, 2, 7, 8, 13, m[12], m[13])
    _g(state, 3, 4, 9, 14, m[14], m[15])


def _compress(cv, block_words, counter, block_len, flags):
    state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        _IV[0],
        _IV[1],
        _IV[2],
        _IV[3],
        counter & _MASK32,
        (counter >> 32) & _MASK32,
        block_len,
        flags,
    ]
    m = list(block_words)
    for r in range(7):
        _round(state, m)
        if r < 6:
            m = [m[i] for i in _MSG_PERM]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return state


def _words_from_le_bytes(b: bytes):
    return list(struct.unpack("<16I", b.ljust(64, b"\x00")))


def _pure_blake3(data: bytes) -> bytes:
    def chunk_output(chunk_bytes: bytes, chunk_counter: int):
        cv = list(_IV)
        if not chunk_bytes:
            return (cv, [0] * 16, chunk_counter, 0, _CHUNK_START | _CHUNK_END)
        offset = 0
        blocks_compressed = 0
        while True:
            block = chunk_bytes[offset : offset + 64]
            is_first = blocks_compressed == 0
            is_last = offset + 64 >= len(chunk_bytes)
            flags = (_CHUNK_START if is_first else 0) | (_CHUNK_END if is_last else 0)
            words = _words_from_le_bytes(block)
            if is_last:
                return (cv, words, chunk_counter, len(block), flags)
            cv = _compress(cv, words, chunk_counter, len(block), flags)[:8]
            offset += 64
            blocks_compressed += 1

    def parent_output(left_cv, right_cv):
        return (list(_IV), left_cv + right_cv, 0, 64, _PARENT)

    def output_cv(out):
        return _compress(*out)[:8]

    def output_root_bytes(out):
        cv, words, counter, block_len, flags = out
        res = _compress(cv, words, counter, block_len, flags | _ROOT)
        return struct.pack("<8I", *res[:8])

    if len(data) <= 1024:
        return output_root_bytes(chunk_output(data, 0))

    cv_stack = []
    chunk_counter = 0
    offset = 0
    while offset + 1024 < len(data):
        cv = output_cv(chunk_output(data[offset : offset + 1024], chunk_counter))
        chunk_counter += 1
        total_chunks = chunk_counter
        while (total_chunks & 1) == 0:
            cv = output_cv(parent_output(cv_stack.pop(), cv))
            total_chunks >>= 1
        cv_stack.append(cv)
        offset += 1024

    out = chunk_output(data[offset:], chunk_counter)
    while cv_stack:
        out = parent_output(cv_stack.pop(), output_cv(out))
    return output_root_bytes(out)


def blake3_hash(data: bytes) -> bytes:
    if _blake3_mod is not None:
        return _blake3_mod.blake3(data).digest()
    return _pure_blake3(data)


# --- Codificador canônico AKG-CBOR-v1 (RFC 8949 §4.2.1) ---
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
    """Codificador CBOR canônico determinístico RFC 8949 / AKG-CBOR-v1."""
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
            (encode_canonical_cbor(k), encode_canonical_cbor(v)) for k, v in value.items()
        ]
        encoded_entries.sort(key=lambda pair: pair[0])
        parts = [_encode_major_and_arg(5, len(encoded_entries))]
        for ek, ev in encoded_entries:
            parts.append(ek)
            parts.append(ev)
        return b"".join(parts)
    raise TypeError(f"Tipo não suportado para codificação AKG-CBOR-v1: {type(value).__name__}")


# --- WormGraph MMR (AKG-MMR-v2) ---
def leaf_hash(leaf_data: bytes) -> bytes:
    return blake3_hash(b"\x00" + leaf_data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return blake3_hash(b"\x01" + left + right)


def bag_hash(size: int, right_peak: bytes, left_acc: bytes) -> bytes:
    size_prefix = struct.pack("<Q", size)
    return blake3_hash(b"\x02" + size_prefix + right_peak + left_acc)


def mountain_layout(n: int) -> list[tuple[int, int, int]]:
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


def perfect_tree_root(leaf_hashes: list[bytes]) -> bytes:
    level = list(leaf_hashes)
    while len(level) > 1:
        next_level = []
        for i in range(0, len(level), 2):
            next_level.append(node_hash(level[i], level[i + 1]))
        level = next_level
    return level[0]


def seq_leaves(size: int) -> list[str]:
    return [f"{i + 1:064x}" for i in range(size)]


def mmr_peaks(leaves):
    n = len(leaves)
    if n == 0:
        return []
    hashed = [leaf_hash(bytes.fromhex(x)) for x in leaves]
    return [
        perfect_tree_root(hashed[start : start + size]) for start, size, _ in mountain_layout(n)
    ]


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
        leaf_hash(bytes.fromhex(leaves[i])) for i in range(target_start, target_start + target_size)
    ]
    current_pos = target_index - target_start

    while len(level_hashes) > 1:
        sibling_pos = current_pos ^ 1
        proof_hashes.append(level_hashes[sibling_pos].hex())
        proof_directions.append("right" if current_pos % 2 == 0 else "left")
        level_hashes = [
            node_hash(level_hashes[i], level_hashes[i + 1]) for i in range(0, len(level_hashes), 2)
        ]
        current_pos //= 2

    peaks = mmr_peaks(leaves)
    for i, peak in enumerate(peaks):
        if i != target_peak_idx:
            proof_hashes.append(peak.hex())
            proof_directions.append(f"bag_peak_{i}")

    return proof_hashes, proof_directions


def mmr_consistency_proof(
    leaves: list[str], old_size: int
) -> tuple[list[str], list[str], list[str]]:
    new_size = len(leaves)
    if old_size == 0 or old_size == new_size:
        return [], [], []

    hashed = [leaf_hash(bytes.fromhex(x)) for x in leaves]
    old_peaks = [
        perfect_tree_root(hashed[start : start + size]).hex()
        for start, size, _ in mountain_layout(old_size)
    ]
    right_siblings = []
    new_peaks = []

    for new_start, new_size_m, _ in mountain_layout(new_size):
        new_end = new_start + new_size_m
        if new_end <= old_size:
            continue
        if new_start >= old_size:
            new_peaks.append(perfect_tree_root(hashed[new_start:new_end]).hex())
            continue
        cursor = old_size
        while cursor < new_end:
            step = cursor & -cursor
            right_siblings.append(perfect_tree_root(hashed[cursor : cursor + step]).hex())
            cursor += step

    return old_peaks, right_siblings, new_peaks


# --- Assinatura determinística ML-DSA-65 (FIPS 204) via binário auxiliar Rust ---
_MLDSA65_CACHE: dict[tuple[str, str, str, str], dict] = {}


def _resolve_mldsa65_helper() -> list[str]:
    debug_bin = REPO_ROOT / "arkhe" / "target" / "debug" / "mldsa65_vector_gen"
    if debug_bin.is_file():
        return [str(debug_bin)]
    release_bin = REPO_ROOT / "arkhe" / "target" / "release" / "mldsa65_vector_gen"
    if release_bin.is_file():
        return [str(release_bin)]
    return [
        "cargo",
        "run",
        "--quiet",
        "--manifest-path",
        str(REPO_ROOT / "arkhe" / "Cargo.toml"),
        "-p",
        "arkhe-crypto",
        "--bin",
        "mldsa65_vector_gen",
        "--",
    ]


def sign_ml_dsa_65_deterministic(
    keygen_seed_hex: str,
    sign_seed_hex: str,
    message_bytes: bytes,
    context_bytes: bytes,
) -> dict:
    msg_hex = message_bytes.hex()
    ctx_hex = context_bytes.hex()
    key = (keygen_seed_hex, sign_seed_hex, msg_hex, ctx_hex)
    if key in _MLDSA65_CACHE:
        return _MLDSA65_CACHE[key]

    cmd = _resolve_mldsa65_helper() + [keygen_seed_hex, sign_seed_hex, msg_hex, ctx_hex]
    proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
    result = json.loads(proc.stdout.strip())
    _MLDSA65_CACHE[key] = result
    return result


def _flip_first_hex_byte(hex_str: str) -> str:
    first = int(hex_str[:2], 16) ^ 0xFF
    return f"{first:02x}{hex_str[2:]}"


def _build_afir_vectors() -> list[dict]:
    afir_ctx = b"arkhe-afir-v2"
    wrong_ctx = b"arkhe-evidential-v2"
    keygen_seed_01 = "11" * 32
    sign_seed_01 = "22" * 32
    keygen_seed_03 = "33" * 32
    sign_seed_03 = "44" * 32

    receipt_01 = {
        "profile": 1,
        "receipt_id": "afir-rec-0x01-0001",
        "agent_id": "agent:arkhe-alpha",
        "action_hash": blake3_hash(b"action:infer:v1").hex(),
        "timestamp_us": 1_735_689_600_000_000,
    }
    payload_01 = bytes([0x01]) + encode_canonical_cbor(receipt_01)
    sig_01 = sign_ml_dsa_65_deterministic(keygen_seed_01, sign_seed_01, payload_01, afir_ctx)

    receipt_03 = {
        "profile": 3,
        "receipt_id": "afir-rec-0x03-0001",
        "agent_id": "agent:arkhe-tdx-enclave",
        "action_hash": blake3_hash(b"action:attest-infer:v3").hex(),
        "tee_quote_hash": blake3_hash(b"tdx-quote-v4:sample").hex(),
        "timestamp_us": 1_735_689_660_000_000,
    }
    payload_03 = bytes([0x03]) + encode_canonical_cbor(receipt_03)
    sig_03 = sign_ml_dsa_65_deterministic(keygen_seed_03, sign_seed_03, payload_03, afir_ctx)

    return [
        {
            "id": "AFIR-001",
            "component": "AFiR Receipt ML-DSA-65",
            "normative_source": "FIPS 204 ML-DSA-65 + AFiR Profile 0x01",
            "description": "Valid AFiR profile 0x01 receipt signed with ML-DSA-65 under context arkhe-afir-v2",
            "input": {
                "profile_byte": "01",
                "receipt": receipt_01,
                "payload_hex": payload_01.hex(),
                "payload_blake3_hex": blake3_hash(payload_01).hex(),
                "algorithm": "ML-DSA-65",
                "fips204_context": afir_ctx.decode("ascii"),
                "fips204_context_hex": afir_ctx.hex(),
                "keygen_seed_hex": keygen_seed_01,
                "sign_seed_hex": sign_seed_01,
                "public_key_hex": sig_01["public_key_hex"],
                "signature_hex": sig_01["signature_hex"],
            },
            "expected_output": {
                "valid": True,
                "reason": None,
            },
        },
        {
            "id": "AFIR-003",
            "component": "AFiR Receipt ML-DSA-65",
            "normative_source": "FIPS 204 ML-DSA-65 + AFiR Profile 0x03",
            "description": "Valid AFiR profile 0x03 TEE-bound receipt signed with ML-DSA-65 under context arkhe-afir-v2",
            "input": {
                "profile_byte": "03",
                "receipt": receipt_03,
                "payload_hex": payload_03.hex(),
                "payload_blake3_hex": blake3_hash(payload_03).hex(),
                "algorithm": "ML-DSA-65",
                "fips204_context": afir_ctx.decode("ascii"),
                "fips204_context_hex": afir_ctx.hex(),
                "keygen_seed_hex": keygen_seed_03,
                "sign_seed_hex": sign_seed_03,
                "public_key_hex": sig_03["public_key_hex"],
                "signature_hex": sig_03["signature_hex"],
            },
            "expected_output": {
                "valid": True,
                "reason": None,
            },
        },
        {
            "id": "AFIR-NEG-001",
            "component": "AFiR Receipt ML-DSA-65",
            "normative_source": "FIPS 204 ML-DSA-65 + AFiR Profile 0x01",
            "description": "Tampered AFiR profile 0x01 payload must be rejected by ML-DSA-65 verifier",
            "input": {
                "profile_byte": "01",
                "payload_hex": _flip_first_hex_byte(payload_01.hex()),
                "algorithm": "ML-DSA-65",
                "fips204_context": afir_ctx.decode("ascii"),
                "fips204_context_hex": afir_ctx.hex(),
                "public_key_hex": sig_01["public_key_hex"],
                "signature_hex": sig_01["signature_hex"],
            },
            "expected_output": {
                "valid": False,
                "reason": "signature_mismatch",
            },
        },
        {
            "id": "AFIR-NEG-002",
            "component": "AFiR Receipt ML-DSA-65",
            "normative_source": "FIPS 204 ML-DSA-65 Domain Separation",
            "description": "AFiR signature verified under wrong FIPS 204 context (arkhe-evidential-v2) must be rejected",
            "input": {
                "profile_byte": "03",
                "payload_hex": payload_03.hex(),
                "algorithm": "ML-DSA-65",
                "fips204_context": wrong_ctx.decode("ascii"),
                "fips204_context_hex": wrong_ctx.hex(),
                "public_key_hex": sig_03["public_key_hex"],
                "signature_hex": sig_03["signature_hex"],
            },
            "expected_output": {
                "valid": False,
                "reason": "context_mismatch",
            },
        },
    ]


def _build_tee_vectors() -> list[dict]:
    return [
        {
            "id": "TEE-001",
            "component": "TEE Collateral Decision",
            "normative_source": "arkhe-tee TEE-03 + CollateralPolicy::FailClosedOnStale",
            "description": "Live PCCS collateral fetch yields Fresh and non-degraded decision",
            "input": {
                "pccs_available": True,
                "cache_present": True,
                "cache_age_secs": 30,
                "ttl_secs": 3600,
                "policy": "FailClosedOnStale",
            },
            "expected_output": {
                "accepted": True,
                "validity": "Fresh",
                "degraded": False,
                "error": None,
            },
        },
        {
            "id": "TEE-002",
            "component": "TEE Collateral Decision",
            "normative_source": "arkhe-tee TEE-03 + CollateralPolicy::FailClosedOnStale",
            "description": "PCCS offline with fresh local cache within TTL yields degraded LocalCache (never Fresh)",
            "input": {
                "pccs_available": False,
                "cache_present": True,
                "cache_age_secs": 60,
                "ttl_secs": 3600,
                "policy": "FailClosedOnStale",
            },
            "expected_output": {
                "accepted": True,
                "validity": "LocalCache",
                "degraded": True,
                "error": None,
            },
        },
        {
            "id": "TEE-NEG-001",
            "component": "TEE Collateral Decision",
            "normative_source": "arkhe-tee CollateralPolicy::FailClosedOnStale",
            "description": "PCCS offline with expired local cache fails closed by default with StaleCollateralRejected",
            "input": {
                "pccs_available": False,
                "cache_present": True,
                "cache_age_secs": 3601,
                "ttl_secs": 3600,
                "policy": "FailClosedOnStale",
            },
            "expected_output": {
                "accepted": False,
                "validity": None,
                "degraded": None,
                "error": "StaleCollateralRejected",
            },
        },
        {
            "id": "TEE-003",
            "component": "TEE Collateral Decision",
            "normative_source": "arkhe-tee TEE-03 + CollateralPolicy::AllowStaleDegraded",
            "description": "PCCS offline with expired local cache succeeds as degraded StaleCache only with explicit AllowStaleDegraded opt-in",
            "input": {
                "pccs_available": False,
                "cache_present": True,
                "cache_age_secs": 3601,
                "ttl_secs": 3600,
                "policy": "AllowStaleDegraded",
            },
            "expected_output": {
                "accepted": True,
                "validity": "StaleCache",
                "degraded": True,
                "error": None,
            },
        },
        {
            "id": "TEE-NEG-002",
            "component": "TEE Collateral Decision",
            "normative_source": "arkhe-tee fail-closed offline",
            "description": "PCCS offline without local cache fails closed with NoCollateralAvailable",
            "input": {
                "pccs_available": False,
                "cache_present": False,
                "cache_age_secs": None,
                "ttl_secs": 3600,
                "policy": "FailClosedOnStale",
            },
            "expected_output": {
                "accepted": False,
                "validity": None,
                "degraded": None,
                "error": "NoCollateralAvailable",
            },
        },
    ]


def _build_rfc0002_vectors() -> list[dict]:
    domain_specs = [
        ("DomainIntent", b"AKG:INTENT:v1\x00"),
        ("DomainIntentSig", b"AKG:INTENT-SIG:v1\x00"),
        ("DomainVerify", b"AKG:VERIFY:v1\x00"),
        ("DomainVerifySig", b"AKG:VERIFY-SIG:v1\x00"),
        ("DomainAssess", b"AKG:ASSESS:v1\x00"),
        ("DomainAssessSig", b"AKG:ASSESS-SIG:v1\x00"),
        ("DomainBranch", b"AKG:BRANCH:v1\x00"),
        ("DomainBranchSig", b"AKG:BRANCH-SIG:v1\x00"),
    ]
    sample_body = encode_canonical_cbor({"record": "rfc0002-domain-check", "version": 1})
    separators_out = {
        name: {
            "hex": raw.hex(),
            "byte_len": len(raw),
            "sample_blake3_hex": blake3_hash(raw + sample_body).hex(),
        }
        for name, raw in domain_specs
    }

    rfc_ctx = b"arkhe-rfc0002-v1"
    domain_verify_sig = b"AKG:VERIFY-SIG:v1\x00"
    keygen_seed = "55" * 32
    sign_seed = "66" * 32

    record_c01 = {
        "author": "principal:alice",
        "claim_ref": "claim:sha256:aaaa0001",
        "environment": "production",
        "evidence_class": "certified",
        "max_age_secs": 3600,
        "status": "CERTIFIED",
        "verified_at": 1_735_689_600,
        "verifier": "principal:bob",
    }
    signing_bytes_c01 = domain_verify_sig + encode_canonical_cbor(record_c01)
    sig_c01 = sign_ml_dsa_65_deterministic(keygen_seed, sign_seed, signing_bytes_c01, rfc_ctx)

    record_c02 = dict(record_c01)
    record_c02["claim_ref"] = "claim:sha256:bbbb9999"
    signing_bytes_c02 = domain_verify_sig + encode_canonical_cbor(record_c02)

    record_c21_falsified = dict(record_c01)
    record_c21_falsified["status"] = "FALSIFIED"
    record_c21_falsified["verifier"] = "principal:mallory"
    signing_bytes_c21_bad = domain_verify_sig + encode_canonical_cbor(record_c21_falsified)

    return [
        {
            "id": "RFC0002-DOM-001",
            "component": "RFC-0002 Conformance",
            "normative_source": "AKG-RFC-0002 Appendix B.1 (Domain Separators)",
            "description": "Exact normative domain separator byte encodings and domain-separated BLAKE3 digests",
            "input": {
                "case": "DOM-001",
                "sample_body_cbor_hex": sample_body.hex(),
            },
            "expected_output": {
                "separators": separators_out,
            },
        },
        {
            "id": "RFC0002-C01",
            "component": "RFC-0002 Conformance",
            "normative_source": "AKG-RFC-0002 Appendix B.1 (C01)",
            "description": "C01: Valid VerificationRecord with ML-DSA-65 signature over DomainVerifySig || CBOR(record)",
            "input": {
                "case": "C01",
                "record": record_c01,
                "domain_separator_hex": domain_verify_sig.hex(),
                "signing_payload_hex": signing_bytes_c01.hex(),
                "algorithm": "ML-DSA-65",
                "fips204_context": rfc_ctx.decode("ascii"),
                "fips204_context_hex": rfc_ctx.hex(),
                "public_key_hex": sig_c01["public_key_hex"],
                "signature_hex": sig_c01["signature_hex"],
                "now": 1_735_690_000,
            },
            "expected_output": {
                "decision": "VALID",
                "signature_valid": True,
            },
        },
        {
            "id": "RFC0002-C02",
            "component": "RFC-0002 Conformance",
            "normative_source": "AKG-RFC-0002 Appendix B.1 (C02)",
            "description": "C02: claim_ref mutated after signing must fail ML-DSA-65 signature verification",
            "input": {
                "case": "C02",
                "record": record_c02,
                "domain_separator_hex": domain_verify_sig.hex(),
                "signing_payload_hex": signing_bytes_c02.hex(),
                "algorithm": "ML-DSA-65",
                "fips204_context": rfc_ctx.decode("ascii"),
                "fips204_context_hex": rfc_ctx.hex(),
                "public_key_hex": sig_c01["public_key_hex"],
                "signature_hex": sig_c01["signature_hex"],
                "now": 1_735_690_000,
            },
            "expected_output": {
                "decision": "SIGNATURE_INVALID",
                "signature_valid": False,
            },
        },
        {
            "id": "RFC0002-C04",
            "component": "RFC-0002 Conformance",
            "normative_source": "AKG-RFC-0002 Appendix B.1 (C04)",
            "description": "C04: author and verifier being the same principal must be REJECTED",
            "input": {
                "case": "C04",
                "author": "principal:alice",
                "verifier": "principal:alice",
            },
            "expected_output": {
                "decision": "REJECTED",
                "reason": "same_principal",
            },
        },
        {
            "id": "RFC0002-C07",
            "component": "RFC-0002 Conformance",
            "normative_source": "AKG-RFC-0002 Appendix B.1 (C07)",
            "description": "C07: Freshness window exceeded must yield INSUFFICIENT",
            "input": {
                "case": "C07",
                "verified_at": 1_735_689_600,
                "max_age_secs": 3600,
                "now": 1_735_693_201,
            },
            "expected_output": {
                "decision": "INSUFFICIENT",
                "reason": "freshness_failed",
            },
        },
        {
            "id": "RFC0002-C16",
            "component": "RFC-0002 Conformance",
            "normative_source": "AKG-RFC-0002 Appendix B.1 (C16)",
            "description": "C16: Bootstrap evidence presented in production environment must be REJECTED",
            "input": {
                "case": "C16",
                "environment": "production",
                "evidence_class": "bootstrap",
            },
            "expected_output": {
                "decision": "REJECTED",
                "reason": "bootstrap_in_production",
            },
        },
        {
            "id": "RFC0002-C20",
            "component": "RFC-0002 Conformance",
            "normative_source": "AKG-RFC-0002 Appendix B.1 (C20)",
            "description": "C20: Independent CERTIFIED and FALSIFIED records without resolution rule yield DISPUTED (CE-4a)",
            "input": {
                "case": "C20",
                "records": [
                    {"verifier": "principal:bob", "status": "CERTIFIED", "signature_valid": True},
                    {"verifier": "principal:carol", "status": "FALSIFIED", "signature_valid": True},
                ],
                "resolution_rule": None,
            },
            "expected_output": {
                "decision": "DISPUTED",
                "reason": "CE-4a",
            },
        },
        {
            "id": "RFC0002-C21",
            "component": "RFC-0002 Conformance",
            "normative_source": "AKG-RFC-0002 Appendix B.1 (C21)",
            "description": "C21: FALSIFIED record with invalid signature is discarded and remaining valid CERTIFIED record prevails",
            "input": {
                "case": "C21",
                "certified_record": {
                    "signing_payload_hex": signing_bytes_c01.hex(),
                    "public_key_hex": sig_c01["public_key_hex"],
                    "signature_hex": sig_c01["signature_hex"],
                    "fips204_context_hex": rfc_ctx.hex(),
                },
                "falsified_record": {
                    "signing_payload_hex": signing_bytes_c21_bad.hex(),
                    "public_key_hex": sig_c01["public_key_hex"],
                    "signature_hex": _flip_first_hex_byte(sig_c01["signature_hex"]),
                    "fips204_context_hex": rfc_ctx.hex(),
                },
            },
            "expected_output": {
                "decision": "CERTIFIED",
                "discarded_invalid_records": 1,
            },
        },
    ]


def generate_golden_vectors():
    vectors = []

    # --- 22 vetores legados preservados integralmente ---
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

    leaves_7 = seq_leaves(7)
    root_7 = mmr_root(leaves_7).hex()
    proof_hashes_7, proof_dirs_7 = mmr_inclusion_proof(leaves_7, 2)
    old_root_3 = mmr_root(leaves_7[:3]).hex()
    old_peaks_3_7, _, new_peaks_3_7 = mmr_consistency_proof(leaves_7, 3)

    vectors.append(
        {
            "id": "MMR-NEG-001",
            "component": "WormGraph MMR Negative",
            "normative_source": "spec/mmr-profile-v2.md (AKG-MMR-v2)",
            "description": "Tampered leaf hash must be rejected by inclusion verifier",
            "input": {
                "kind": "inclusion",
                "profile": PROFILE_ID,
                "leaf_hex": "ff" + leaves_7[2][2:],
                "leaf_index": 2,
                "total_leaves": 7,
                "hashes": proof_hashes_7,
                "directions": proof_dirs_7,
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
                "hashes": proof_hashes_7,
                "directions": proof_dirs_7,
                "expected_root_hex": root_7,
            },
            "expected_output": {"valid": False},
        }
    )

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
                "old_root_hex": old_root_3,
                "new_root_hex": root_7,
                "old_peaks": old_peaks_3_7,
                "right_siblings": ["0" * 64],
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
                "hashes": proof_hashes_7,
                "directions": proof_dirs_7,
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

    # --- Novos vetores normativos v2: AFiR, TEE e RFC-0002 ---
    vectors.extend(_build_afir_vectors())
    vectors.extend(_build_tee_vectors())
    vectors.extend(_build_rfc0002_vectors())

    return {
        "$schema": "https://arkhe.dev/schemas/golden-vectors-v2.json",
        "version": "golden-vectors-v2",
        "generated_by": "scripts/generate_vectors.py",
        "vectors": vectors,
    }


def render_golden_vectors() -> str:
    return json.dumps(generate_golden_vectors(), indent=2) + "\n"


def _load_vector_index_module():
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import generate_vector_index

    return generate_vector_index


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Gerador determinístico e verificador de divergência para os golden vectors v2 do Arkhe."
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
    is_default_target = args.target.resolve() == DEFAULT_VECTORS_PATH.resolve()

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
        if is_default_target:
            idx_mod = _load_vector_index_module()
            if not idx_mod.INDEX_FILE.exists():
                print(
                    f"ERRO: índice federado ausente: {idx_mod.INDEX_FILE.relative_to(REPO_ROOT)}",
                    file=sys.stderr,
                )
                return 1
            expected_index = idx_mod.generate_content()
            actual_index = idx_mod.INDEX_FILE.read_text(encoding="utf-8")
            if actual_index != expected_index:
                print(
                    f"ERRO: divergência detectada em {idx_mod.INDEX_FILE.relative_to(REPO_ROOT)}. "
                    "Execute `python3 scripts/generate_vectors.py --write` ou "
                    "`python3 scripts/generate_vector_index.py --write`.",
                    file=sys.stderr,
                )
                return 1
        return 0

    if args.write:
        args.target.parent.mkdir(parents=True, exist_ok=True)
        args.target.write_text(rendered, encoding="utf-8")
        if is_default_target:
            idx_mod = _load_vector_index_module()
            idx_mod.INDEX_FILE.parent.mkdir(parents=True, exist_ok=True)
            idx_mod.INDEX_FILE.write_text(idx_mod.generate_content(), encoding="utf-8")
        return 0

    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
