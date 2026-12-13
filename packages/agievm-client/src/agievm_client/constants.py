"""Constantes canônicas do protocolo AGIEVM Stage 0."""

from __future__ import annotations

from web3 import Web3

# Ordem do grupo secp256k1 e metade inferior exigida por OpenZeppelin ECDSA / ECDSAVerifier.sol.
SECP256K1_N: int = (
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
)
SECP256K1_HALF_N: int = SECP256K1_N // 2

ARBITRUM_SEPOLIA_CHAIN_ID: int = 421614
ANVIL_DEFAULT_CHAIN_ID: int = 31337


def _keccak_str(value: str) -> bytes:
    return bytes(Web3.keccak(text=value))


class ReasonCodes:
    """Códigos de decisão e esquemas de assinatura idênticos a ReasonCodes.sol."""

    APPROVED: bytes = _keccak_str("APPROVED")
    REJECTED_SAFETY_PLANE: bytes = _keccak_str("REJECTED_SAFETY_PLANE")
    REJECTED_UNSUPPORTED_SIGNATURE_SCHEME: bytes = _keccak_str(
        "REJECTED_UNSUPPORTED_SIGNATURE_SCHEME"
    )
    REJECTED_INVALID_SIGNATURE: bytes = _keccak_str("REJECTED_INVALID_SIGNATURE")
    REJECTED_REPLAY_NONCE: bytes = _keccak_str("REJECTED_REPLAY_NONCE")
    REJECTED_UNKNOWN_MODEL: bytes = _keccak_str("REJECTED_UNKNOWN_MODEL")

    SCHEME_ECDSA_SECP256K1: bytes = _keccak_str("ECDSA_SECP256K1")
    SCHEME_ED25519: bytes = _keccak_str("ED25519")


DEFAULT_GATE_VERSION: bytes = _keccak_str("agievm-stage0-v0.1.0")
DEFAULT_POLICY_ID: bytes = _keccak_str("policy-stage0-default")
DEFAULT_MODEL_ID: bytes = _keccak_str("chatevm-mock-v0")
