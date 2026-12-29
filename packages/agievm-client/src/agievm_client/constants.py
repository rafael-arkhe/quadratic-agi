"""Constantes canônicas do protocolo AGIEVM (Stages 0 a 3)."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from enum import IntEnum

from web3 import Web3

# Ordem do grupo secp256k1 e metade inferior exigida por OpenZeppelin ECDSA / ECDSAVerifier.sol.
SECP256K1_N: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N: int = SECP256K1_N // 2

ARBITRUM_SEPOLIA_CHAIN_ID: int = 421614
ANVIL_DEFAULT_CHAIN_ID: int = 31337


class ActionType(IntEnum):
    """Espelho canônico do enum `ActionGate.ActionType`."""

    CHAT = 0
    TOOL_CALL = 1
    STATE_TRANSITION = 2


class SeamS6Verdict(IntEnum):
    """Espelho canônico do enum `ISeamS6.SeamS6Verdict` (Camada L7 constitucional)."""

    ALLOW = 0
    HOLD = 1
    REJECT = 2


class EnvelopeVerdict(IntEnum):
    """Espelho canônico do enum `ISeamS7OperationalEnvelope.EnvelopeVerdict`."""

    APPROVED = 0
    HOLD = 1
    REVOKE = 2


class EpQuorumRiskTier(IntEnum):
    """Espelho canônico do enum `ISafetyPlaneV4.EpQuorumRiskTier` (2-HIGH / 3-CRITICAL)."""

    NONE = 0
    HIGH = 1
    CRITICAL = 2


EP_QUORUM_HIGH_THRESHOLD: int = 2
EP_QUORUM_CRITICAL_THRESHOLD: int = 3
EP_QUORUM_MIN_WINDOW_SECS: int = 24 * 3600
EP_QUORUM_MAX_WINDOW_SECS: int = 72 * 3600


# Raiz SHA-256 canônica de `formal/constitutional_invariants.json` (INV-ARKHE-01..18).
CANONICAL_CONSTITUTIONAL_ROOT: bytes = bytes.fromhex(
    "c5106310c5b7c1320bd88d6a0204aa25107d18bfc0c7b3214cf74aff054edc4e"
)


def _keccak_str(value: str) -> bytes:
    return bytes(Web3.keccak(text=value))


class ReasonCodes:
    """Códigos de decisão e esquemas de assinatura idênticos a `ReasonCodes.sol`."""

    APPROVED: bytes = _keccak_str("APPROVED")
    SAFETY_VETO: bytes = _keccak_str("SAFETY_VETO")
    SAFETY_HOLD: bytes = _keccak_str("SAFETY_HOLD")
    REJECTED_SAFETY_PLANE: bytes = _keccak_str("REJECTED_SAFETY_PLANE")
    REJECTED_GUARDIAN_PAUSED: bytes = _keccak_str("REJECTED_GUARDIAN_PAUSED")
    REJECTED_RATE_LIMIT: bytes = _keccak_str("REJECTED_RATE_LIMIT")
    REJECTED_POLICY_VIOLATION: bytes = _keccak_str("REJECTED_POLICY_VIOLATION")
    REJECTED_MODEL_NOT_ALLOWED: bytes = _keccak_str("REJECTED_MODEL_NOT_ALLOWED")
    REJECTED_UNSUPPORTED_SIGNATURE_SCHEME: bytes = _keccak_str(
        "REJECTED_UNSUPPORTED_SIGNATURE_SCHEME"
    )
    REJECTED_INVALID_SIGNATURE: bytes = _keccak_str("REJECTED_INVALID_SIGNATURE")
    REJECTED_HIGH_S_SIGNATURE: bytes = _keccak_str("REJECTED_HIGH_S_SIGNATURE")
    REJECTED_REPLAY_NONCE: bytes = _keccak_str("REJECTED_REPLAY_NONCE")
    REJECTED_UNKNOWN_MODEL: bytes = _keccak_str("REJECTED_UNKNOWN_MODEL")

    # Códigos Stage 3 (SafetyPlane + AegisPolicyRegistry + AGI-N1 fail-closed)
    REJECTED_CIRCUIT_BREAKER: bytes = _keccak_str("REJECTED_CIRCUIT_BREAKER")
    REJECTED_UNKNOWN_POLICY: bytes = _keccak_str("REJECTED_UNKNOWN_POLICY")
    REJECTED_POLICY_EXPIRED: bytes = _keccak_str("REJECTED_POLICY_EXPIRED")
    REJECTED_POLICY_REVOKED: bytes = _keccak_str("REJECTED_POLICY_REVOKED")
    REJECTED_POLICY_MODEL_MISMATCH: bytes = _keccak_str("REJECTED_POLICY_MODEL_MISMATCH")
    REJECTED_STALE_POLICY_EPOCH: bytes = _keccak_str("REJECTED_STALE_POLICY_EPOCH")
    REJECTED_GAS_LIMIT_EXCEEDED: bytes = _keccak_str("REJECTED_GAS_LIMIT_EXCEEDED")
    REJECTED_WORKLOAD_ID_MISMATCH: bytes = _keccak_str("REJECTED_WORKLOAD_ID_MISMATCH")
    REJECTED_INSUFFICIENT_EVIDENCE: bytes = _keccak_str("REJECTED_INSUFFICIENT_EVIDENCE")
    REJECTED_INDETERMINATE: bytes = _keccak_str("REJECTED_INDETERMINATE")
    REJECTED_UNPINNED_SKILL: bytes = _keccak_str("REJECTED_UNPINNED_SKILL")
    REJECTED_REVOKED_SKILL: bytes = _keccak_str("REJECTED_REVOKED_SKILL")
    REJECTED_SKILL_HASH_MISMATCH: bytes = _keccak_str("REJECTED_SKILL_HASH_MISMATCH")
    WARDEN_HOLD: bytes = _keccak_str("WARDEN_HOLD")
    REJECTED_AXIOMATIC_INVARIANT: bytes = _keccak_str("REJECTED_AXIOMATIC_INVARIANT")
    REJECTED_SEAM_S6_UNAVAILABLE: bytes = _keccak_str("REJECTED_SEAM_S6_UNAVAILABLE")

    # Códigos canônicos do Seam S7 e estado terminal de curto-circuito G_FAIL.
    G_FAIL: bytes = _keccak_str("G_FAIL")
    REJECTED_SEAM_S7_MISSING: bytes = _keccak_str("REJECTED_SEAM_S7_MISSING")
    REJECTED_SEAM_S7_FAILED: bytes = _keccak_str("REJECTED_SEAM_S7_FAILED")
    REJECTED_SEAM_S7_REVOKED: bytes = _keccak_str("REJECTED_SEAM_S7_REVOKED")
    REJECTED_SEAM_S7_ENVELOPE_UNBOUND: bytes = _keccak_str("REJECTED_SEAM_S7_ENVELOPE_UNBOUND")
    REJECTED_SEAM_S7_ENVELOPE_MODEL_MISMATCH: bytes = _keccak_str(
        "REJECTED_SEAM_S7_ENVELOPE_MODEL_MISMATCH"
    )
    REJECTED_SEAM_S7_ENVELOPE_CHAIN_MISMATCH: bytes = _keccak_str(
        "REJECTED_SEAM_S7_ENVELOPE_CHAIN_MISMATCH"
    )
    HOLD_SEAM_S7_ENVELOPE_LATENCY_EXCEEDED: bytes = _keccak_str(
        "HOLD_SEAM_S7_ENVELOPE_LATENCY_EXCEEDED"
    )
    REJECTED_SEAM_S7_ENVELOPE_HARDWARE_MISMATCH: bytes = _keccak_str(
        "REJECTED_SEAM_S7_ENVELOPE_HARDWARE_MISMATCH"
    )

    # Códigos canônicos da extensão EP-QUORUM (SafetyPlane ISafetyPlaneV4 / ISafetyPlaneV5 R-I36..R-I37).
    REJECTED_EP_QUORUM_NOT_FOUND: bytes = _keccak_str("REJECTED_EP_QUORUM_NOT_FOUND")
    REJECTED_EP_QUORUM_REVOKED: bytes = _keccak_str("REJECTED_EP_QUORUM_REVOKED")
    REJECTED_EP_QUORUM_INVALID_WINDOW: bytes = _keccak_str("REJECTED_EP_QUORUM_INVALID_WINDOW")
    REJECTED_EP_QUORUM_EXPIRED: bytes = _keccak_str("REJECTED_EP_QUORUM_EXPIRED")
    REJECTED_EP_QUORUM_INSUFFICIENT: bytes = _keccak_str("REJECTED_EP_QUORUM_INSUFFICIENT")
    REJECTED_EP_QUORUM_OUT_OF_ORDER: bytes = _keccak_str("REJECTED_EP_QUORUM_OUT_OF_ORDER")
    REJECTED_EP_QUORUM_RISK_MISMATCH: bytes = _keccak_str("REJECTED_EP_QUORUM_RISK_MISMATCH")
    REJECTED_EP_QUORUM_LEASH_REQUIRED: bytes = _keccak_str("REJECTED_EP_QUORUM_LEASH_REQUIRED")
    REJECTED_EP_QUORUM_LEASH_INVALID: bytes = _keccak_str("REJECTED_EP_QUORUM_LEASH_INVALID")
    REJECTED_EP_QUORUM_LEASH_EXPIRED: bytes = _keccak_str("REJECTED_EP_QUORUM_LEASH_EXPIRED")
    REJECTED_EP_QUORUM_ZOMBIE_BOUND_VIOLATION: bytes = _keccak_str(
        "REJECTED_EP_QUORUM_ZOMBIE_BOUND_VIOLATION"
    )

    SCHEME_ECDSA_SECP256K1: bytes = _keccak_str("ECDSA_SECP256K1")
    SCHEME_EIP1271: bytes = _keccak_str("EIP1271")
    SCHEME_P256_SECP256R1: bytes = _keccak_str("P256_SECP256R1")
    SCHEME_ED25519: bytes = _keccak_str("ED25519")


_REASON_CODE_NAMES: dict[bytes, str] = {
    value: name
    for name, value in vars(ReasonCodes).items()
    if not name.startswith("_") and isinstance(value, bytes)
}


_STRICT_HEX_RE = re.compile(r"[0-9a-fA-F]+")


def _decode_strict_hex(
    clean_hex: str,
    *,
    expected_len: int | None = None,
    allow_empty: bool = False,
    field_name: str = "hex",
) -> bytes:
    """Valida dígitos hexadecimais ASCII estritos em O(L) antes de `bytes.fromhex()`."""
    if not clean_hex:
        if not allow_empty:
            raise ValueError(f"{field_name} hexadecimal vazio")
        raw = b""
    else:
        if len(clean_hex) % 2 != 0 or _STRICT_HEX_RE.fullmatch(clean_hex) is None:
            raise ValueError(f"{field_name} hexadecimal inválido: {clean_hex!r}")
        raw = bytes.fromhex(clean_hex)
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(
            f"{field_name} deve ter exatamente {expected_len} bytes (obtido {len(raw)})"
        )
    return raw


def decode_reason_code(reason_code: bytes | str) -> str:
    """Decodifica um hash `bytes32` (ou string hexadecimal) de `ReasonCodes` para seu nome simbólico.

    Retorna `"UNKNOWN(0x...)"` para valores `bytes32` válidos que não constem em `ReasonCodes`.
    Levanta `ValueError` quando a entrada não for um `bytes32` hexadecimal válido.
    """
    if isinstance(reason_code, (bytes, bytearray)):
        raw = bytes(reason_code)
    elif isinstance(reason_code, str):
        cleaned = reason_code.strip()
        if cleaned.startswith(("0x", "0X")):
            cleaned = cleaned[2:]
        try:
            raw = _decode_strict_hex(cleaned, field_name="reason_code")
        except ValueError as exc:
            raise ValueError(f"reason_code hexadecimal inválido: {reason_code!r}") from exc
    else:
        raise ValueError(
            f"reason_code deve ser bytes ou str hexadecimal, obtido {type(reason_code).__name__}"
        )

    if len(raw) != 32:
        raise ValueError(f"reason_code deve ter exatamente 32 bytes (recebido {len(raw)} bytes)")

    known = _REASON_CODE_NAMES.get(raw)
    if known is not None:
        return known
    return f"UNKNOWN(0x{raw.hex()})"


DEFAULT_GATE_VERSION: bytes = _keccak_str("agievm-stage3-v1.5.0")
DEFAULT_POLICY_ID: bytes = _keccak_str("policy-stage3-default")
DEFAULT_MODEL_ID: bytes = _keccak_str("chatevm-mock-v0")

# Flags de capacidade de `ActionGate.executeRequestV2` (alinhadas a `ActionGate.sol`).
CAP_SKILL_PIN: int = 1 << 0
CAP_TYPED_ACTION: int = 1 << 1
CAP_PROOF_ENVELOPE: int = 1 << 2
CAP_DUAL_FACTOR_BN254_TEE: int = 1 << 3

# Variáveis de ambiente suportadas como fallback pelas CLIs AGIEVM (paridade com Foundry `cast`).
RPC_URL_ENV_VARS: tuple[str, ...] = ("AGIEVM_RPC_URL", "ETH_RPC_URL")
SAFETY_PLANE_ENV_VAR: str = "AGIEVM_SAFETY_PLANE"
GATE_ADDRESS_ENV_VAR: str = "AGIEVM_GATE_ADDRESS"


def resolve_env_option(
    explicit_value: str | None,
    env_vars: Sequence[str],
    *,
    environ: Mapping[str, str] | None = None,
) -> str | None:
    """Resolve uma opção CLI dando precedência à flag explícita sobre variáveis de ambiente."""
    if explicit_value is not None:
        cleaned = explicit_value.strip()
        if cleaned:
            return cleaned
    env = os.environ if environ is None else environ
    for var_name in env_vars:
        raw = env.get(var_name)
        if raw is not None:
            cleaned = raw.strip()
            if cleaned:
                return cleaned
    return None


def resolve_rpc_url(
    explicit_rpc_url: str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> str | None:
    """Resolve a URL JSON-RPC na ordem `--rpc-url` > `AGIEVM_RPC_URL` > `ETH_RPC_URL`."""
    return resolve_env_option(explicit_rpc_url, RPC_URL_ENV_VARS, environ=environ)
