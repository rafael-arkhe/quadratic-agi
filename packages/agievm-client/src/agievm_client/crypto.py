"""Primitivas criptográficas S1/S3 compatíveis com ActionGate.sol e ECDSAVerifier.sol."""

from __future__ import annotations

from eth_abi import encode as abi_encode
from eth_account import Account
from web3 import Web3

from agievm_client.constants import (
    SECP256K1_HALF_N,
    SECP256K1_N,
    ReasonCodes,
    _decode_strict_hex,
)


def _as_bytes32(value: bytes | str, field_name: str) -> bytes:
    if isinstance(value, str):
        cleaned = value[2:] if value.startswith(("0x", "0X")) else value
        raw = _decode_strict_hex(cleaned, field_name=field_name)
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    else:
        raise TypeError(f"{field_name} deve ser bytes ou hex str")
    if len(raw) != 32:
        raise ValueError(f"{field_name} deve ter exatamente 32 bytes (obtido {len(raw)})")
    return raw


def _as_address_bytes(address: str | bytes) -> bytes:
    if isinstance(address, str):
        checksum = Web3.to_checksum_address(address)
        return _decode_strict_hex(checksum[2:], expected_len=20, field_name="address")
    if isinstance(address, (bytes, bytearray)) and len(address) == 20:
        return bytes(address)
    raise ValueError("Endereço EVM inválido: esperado endereço de 20 bytes ou hex")


def compute_message_hash(
    *,
    chain_id: int,
    gate_address: str,
    gate_version: bytes | str,
    policy_id: bytes | str,
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    prompt: bytes,
    policy_epoch: int = 0,
) -> bytes:
    """Calcula o digest separado por domínio idêntico a `ActionGate.computeMessageHash`."""
    if chain_id < 0:
        raise ValueError("chain_id deve ser não negativo")
    if nonce < 0:
        raise ValueError("nonce deve ser não negativo")
    if isinstance(policy_epoch, bool) or policy_epoch < 0 or policy_epoch >= (1 << 64):
        raise ValueError("policy_epoch deve ser um uint64 válido (0 <= policy_epoch < 2^64)")

    encoded = abi_encode(
        [
            "uint256",
            "address",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
            "uint256",
            "bytes32",
            "uint64",
        ],
        [
            chain_id,
            Web3.to_checksum_address(gate_address),
            _as_bytes32(gate_version, "gate_version"),
            _as_bytes32(policy_id, "policy_id"),
            _as_bytes32(proposal_hash, "proposal_hash"),
            _as_bytes32(model_id, "model_id"),
            nonce,
            bytes(Web3.keccak(prompt)),
            policy_epoch,
        ],
    )
    return bytes(Web3.keccak(encoded))


def compute_skill_bound_message_hash(
    *,
    chain_id: int,
    gate_address: str,
    gate_version: bytes | str,
    policy_id: bytes | str,
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    prompt: bytes,
    skill_id: bytes | str,
    skill_hash: bytes | str,
) -> bytes:
    """Calcula o digest separado por domínio de `ActionGate.computeMessageHash` (10 campos com skill)."""
    if chain_id < 0:
        raise ValueError("chain_id deve ser não negativo")
    if nonce < 0:
        raise ValueError("nonce deve ser não negativo")

    encoded = abi_encode(
        [
            "uint256",
            "address",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
            "uint256",
            "bytes32",
            "bytes32",
            "bytes32",
        ],
        [
            chain_id,
            Web3.to_checksum_address(gate_address),
            _as_bytes32(gate_version, "gate_version"),
            _as_bytes32(policy_id, "policy_id"),
            _as_bytes32(proposal_hash, "proposal_hash"),
            _as_bytes32(model_id, "model_id"),
            nonce,
            bytes(Web3.keccak(prompt)),
            _as_bytes32(skill_id, "skill_id"),
            _as_bytes32(skill_hash, "skill_hash"),
        ],
    )
    return bytes(Web3.keccak(encoded))


def compute_typed_message_hash(
    *,
    chain_id: int,
    gate_address: str,
    gate_version: bytes | str,
    policy_id: bytes | str,
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    prompt: bytes,
    action_type: int,
    dapp_name: str,
    skill_hash: bytes | str,
) -> bytes:
    """Calcula o digest separado por domínio de `ActionGate.computeTypedMessageHash` (11 campos)."""
    if chain_id < 0:
        raise ValueError("chain_id deve ser não negativo")
    if nonce < 0:
        raise ValueError("nonce deve ser não negativo")

    encoded = abi_encode(
        [
            "uint256",
            "address",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
            "uint256",
            "bytes32",
            "uint8",
            "bytes32",
            "bytes32",
        ],
        [
            chain_id,
            Web3.to_checksum_address(gate_address),
            _as_bytes32(gate_version, "gate_version"),
            _as_bytes32(policy_id, "policy_id"),
            _as_bytes32(proposal_hash, "proposal_hash"),
            _as_bytes32(model_id, "model_id"),
            nonce,
            bytes(Web3.keccak(prompt)),
            int(action_type),
            bytes(Web3.keccak(dapp_name.encode("utf-8"))),
            _as_bytes32(skill_hash, "skill_hash"),
        ],
    )
    return bytes(Web3.keccak(encoded))


def compute_receipt_hash(
    *,
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    chat_seed: bytes | str,
    reply_hash: bytes | str,
    gate_version: bytes | str,
    policy_id: bytes | str,
    signature_scheme: bytes | str,
) -> bytes:
    """Calcula o `receiptHash` de 8 campos ancorado em `ActionGate.executeAction`."""
    encoded = abi_encode(
        [
            "bytes32",
            "bytes32",
            "uint256",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
        ],
        [
            _as_bytes32(proposal_hash, "proposal_hash"),
            _as_bytes32(model_id, "model_id"),
            nonce,
            _as_bytes32(chat_seed, "chat_seed"),
            _as_bytes32(reply_hash, "reply_hash"),
            _as_bytes32(gate_version, "gate_version"),
            _as_bytes32(policy_id, "policy_id"),
            _as_bytes32(signature_scheme, "signature_scheme"),
        ],
    )
    return bytes(Web3.keccak(encoded))


def compute_skill_bound_receipt_hash(
    *,
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    chat_seed: bytes | str,
    reply_hash: bytes | str,
    gate_version: bytes | str,
    policy_id: bytes | str,
    signature_scheme: bytes | str,
    skill_id: bytes | str,
    skill_hash: bytes | str,
) -> bytes:
    """Calcula o `receiptHash` de 10 campos (skill-bound) de `ActionGate.executeAction`."""
    encoded = abi_encode(
        [
            "bytes32",
            "bytes32",
            "uint256",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
        ],
        [
            _as_bytes32(proposal_hash, "proposal_hash"),
            _as_bytes32(model_id, "model_id"),
            nonce,
            _as_bytes32(chat_seed, "chat_seed"),
            _as_bytes32(reply_hash, "reply_hash"),
            _as_bytes32(gate_version, "gate_version"),
            _as_bytes32(policy_id, "policy_id"),
            _as_bytes32(signature_scheme, "signature_scheme"),
            _as_bytes32(skill_id, "skill_id"),
            _as_bytes32(skill_hash, "skill_hash"),
        ],
    )
    return bytes(Web3.keccak(encoded))


def compute_typed_receipt_hash(
    *,
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    chat_seed: bytes | str,
    reply_hash: bytes | str,
    gate_version: bytes | str,
    policy_id: bytes | str,
    signature_scheme: bytes | str,
    action_type: int,
    dapp_name: str,
    skill_hash: bytes | str,
) -> bytes:
    """Calcula o `receiptHash` de 11 campos de `ActionGate.executeTypedAction`."""
    encoded = abi_encode(
        [
            "bytes32",
            "bytes32",
            "uint256",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
            "uint8",
            "bytes32",
            "bytes32",
        ],
        [
            _as_bytes32(proposal_hash, "proposal_hash"),
            _as_bytes32(model_id, "model_id"),
            nonce,
            _as_bytes32(chat_seed, "chat_seed"),
            _as_bytes32(reply_hash, "reply_hash"),
            _as_bytes32(gate_version, "gate_version"),
            _as_bytes32(policy_id, "policy_id"),
            _as_bytes32(signature_scheme, "signature_scheme"),
            int(action_type),
            bytes(Web3.keccak(dapp_name.encode("utf-8"))),
            _as_bytes32(skill_hash, "skill_hash"),
        ],
    )
    return bytes(Web3.keccak(encoded))


def compute_signed_veto_digest(
    *,
    chain_id: int,
    safety_plane_address: str,
    proposal_hash: bytes | str,
    reason_code: bytes | str = ReasonCodes.SAFETY_VETO,
) -> bytes:
    """Calcula o digest separado por domínio de `SafetyPlane.computeSignedVetoDigest`."""
    if chain_id < 0:
        raise ValueError("chain_id deve ser não negativo")
    reason_bytes = _as_bytes32(reason_code, "reason_code")
    effective_reason = ReasonCodes.SAFETY_VETO if reason_bytes == b"\x00" * 32 else reason_bytes
    encoded = abi_encode(
        ["string", "uint256", "address", "bytes32", "bytes32"],
        [
            "SAFETY_VETO",
            chain_id,
            Web3.to_checksum_address(safety_plane_address),
            _as_bytes32(proposal_hash, "proposal_hash"),
            effective_reason,
        ],
    )
    return bytes(Web3.keccak(encoded))


def compute_request_v2_message_hash(
    *,
    chain_id: int,
    gate_address: str,
    gate_version: bytes | str,
    policy_id: bytes | str,
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    prompt: bytes,
    capability_flags: int = 0,
    skill_id: bytes | str = b"\x00" * 32,
    skill_hash: bytes | str = b"\x00" * 32,
    action_type: int = 0,
    dapp_name: str = "",
    proof_scheme_id: bytes | str = b"\x00" * 32,
    workload_id: bytes | str = b"\x00" * 32,
    action_scope: bytes | str = b"\x00" * 32,
    plan_id: bytes | str = b"\x00" * 32,
    step_index: int = 0,
    parent_receipt_hash: bytes | str = b"\x00" * 32,
    policy_epoch: int = 0,
    prereg_manifest_digest: bytes | str = b"\x00" * 32,
) -> bytes:
    """Calcula o digest V2 idêntico a `ActionGate.computeRequestV2MessageHash`."""
    if isinstance(policy_epoch, bool) or policy_epoch < 0 or policy_epoch >= (1 << 64):
        raise ValueError("policy_epoch deve ser um uint64 válido (0 <= policy_epoch < 2^64)")
    workload_b32 = _as_bytes32(workload_id, "workload_id")
    prereg_b32 = _as_bytes32(prereg_manifest_digest, "prereg_manifest_digest")
    zero32 = b"\x00" * 32
    if workload_b32 == zero32:
        htn_digest = bytes(
            Web3.keccak(
                abi_encode(
                    ["bytes32", "bytes32", "uint256", "bytes32", "uint64"],
                    [
                        _as_bytes32(action_scope, "action_scope"),
                        _as_bytes32(plan_id, "plan_id"),
                        step_index,
                        _as_bytes32(parent_receipt_hash, "parent_receipt_hash"),
                        policy_epoch,
                    ],
                )
            )
        )
    else:
        htn_digest = bytes(
            Web3.keccak(
                abi_encode(
                    ["bytes32", "bytes32", "uint256", "bytes32", "uint64", "bytes32"],
                    [
                        _as_bytes32(action_scope, "action_scope"),
                        _as_bytes32(plan_id, "plan_id"),
                        step_index,
                        _as_bytes32(parent_receipt_hash, "parent_receipt_hash"),
                        policy_epoch,
                        workload_b32,
                    ],
                )
            )
        )
    if prereg_b32 != zero32:
        htn_digest = bytes(
            Web3.keccak(abi_encode(["bytes32", "bytes32"], [htn_digest, prereg_b32]))
        )
    encoded = abi_encode(
        [
            "uint256",
            "address",
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
            "uint256",
            "bytes32",
            "uint256",
            "bytes32",
            "bytes32",
            "uint8",
            "bytes32",
            "bytes32",
            "bytes32",
        ],
        [
            chain_id,
            Web3.to_checksum_address(gate_address),
            _as_bytes32(gate_version, "gate_version"),
            _as_bytes32(policy_id, "policy_id"),
            _as_bytes32(proposal_hash, "proposal_hash"),
            _as_bytes32(model_id, "model_id"),
            nonce,
            bytes(Web3.keccak(bytes(prompt))),
            capability_flags,
            _as_bytes32(skill_id, "skill_id"),
            _as_bytes32(skill_hash, "skill_hash"),
            int(action_type),
            bytes(Web3.keccak(dapp_name.encode("utf-8"))),
            _as_bytes32(proof_scheme_id, "proof_scheme_id"),
            htn_digest,
        ],
    )
    return bytes(Web3.keccak(encoded))


def compute_receipt_hash_v2(
    *,
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    chat_seed: bytes | str,
    reply_hash: bytes | str,
    gate_version: bytes | str,
    policy_id: bytes | str,
    signature_scheme: bytes | str,
    capability_flags: int = 0,
    action_type: int = 0,
    dapp_name: str = "",
    skill_id: bytes | str = b"\x00" * 32,
    skill_hash: bytes | str = b"\x00" * 32,
    proof_scheme_id: bytes | str = b"\x00" * 32,
    proof_digest: bytes | str = b"\x00" * 32,
    constitutional_root: bytes | str = b"\x00" * 32,
    quorum_digest: bytes | str = b"\x00" * 32,
    action_scope: bytes | str = b"\x00" * 32,
    plan_id: bytes | str = b"\x00" * 32,
    step_index: int = 0,
    parent_receipt_hash: bytes | str = b"\x00" * 32,
) -> bytes:
    """Calcula o `receiptHash` V2 ancorado em `ActionGate.executeRequestV2` (com Seam S6 e HTN opcionais)."""
    s6_root = _as_bytes32(constitutional_root, "constitutional_root")
    s6_quorum = _as_bytes32(quorum_digest, "quorum_digest")
    scope_b32 = _as_bytes32(action_scope, "action_scope")
    plan_b32 = _as_bytes32(plan_id, "plan_id")
    parent_b32 = _as_bytes32(parent_receipt_hash, "parent_receipt_hash")
    zero32 = b"\x00" * 32
    types = [
        "bytes32",
        "bytes32",
        "uint256",
        "bytes32",
        "bytes32",
        "bytes32",
        "bytes32",
        "bytes32",
        "uint256",
        "uint8",
        "bytes32",
        "bytes32",
        "bytes32",
        "bytes32",
        "bytes32",
    ]
    values: list[object] = [
        _as_bytes32(proposal_hash, "proposal_hash"),
        _as_bytes32(model_id, "model_id"),
        nonce,
        _as_bytes32(chat_seed, "chat_seed"),
        _as_bytes32(reply_hash, "reply_hash"),
        _as_bytes32(gate_version, "gate_version"),
        _as_bytes32(policy_id, "policy_id"),
        _as_bytes32(signature_scheme, "signature_scheme"),
        capability_flags,
        int(action_type),
        bytes(Web3.keccak(dapp_name.encode("utf-8"))),
        _as_bytes32(skill_id, "skill_id"),
        _as_bytes32(skill_hash, "skill_hash"),
        _as_bytes32(proof_scheme_id, "proof_scheme_id"),
        _as_bytes32(proof_digest, "proof_digest"),
    ]
    if s6_root != zero32 or s6_quorum != zero32:
        types.extend(["bytes32", "bytes32"])
        values.extend([s6_root, s6_quorum])
    if scope_b32 != zero32 or plan_b32 != zero32 or step_index != 0 or parent_b32 != zero32:
        htn_digest = bytes(
            Web3.keccak(
                abi_encode(
                    ["bytes32", "bytes32", "uint256", "bytes32"],
                    [scope_b32, plan_b32, step_index, parent_b32],
                )
            )
        )
        types.append("bytes32")
        values.append(htn_digest)
    encoded = abi_encode(types, values)
    return bytes(Web3.keccak(encoded))


def compute_signer_key(signature_scheme: bytes | str, pubkey: bytes) -> bytes:
    """Calcula `keccak256(abi.encodePacked(signatureScheme, pubkey))` como em `ActionGate.sol`."""
    scheme_bytes = _as_bytes32(signature_scheme, "signature_scheme")
    return bytes(Web3.keccak(scheme_bytes + bytes(pubkey)))


def normalize_low_s(r: int, s: int, v: int) -> tuple[int, int, int]:
    """Normaliza `(r, s, v)` para `low-s` e `v ∈ {27, 28}` conforme `ECDSAVerifier.sol`."""
    if not (1 <= r < SECP256K1_N):
        raise ValueError("Componente r fora do intervalo válido secp256k1")
    if not (1 <= s < SECP256K1_N):
        raise ValueError("Componente s fora do intervalo válido secp256k1")

    if v in (0, 1):
        norm_v = v + 27
    elif v in (27, 28):
        norm_v = v
    else:
        raise ValueError(f"Componente v inválido: esperado 0, 1, 27 ou 28 (obtido {v})")

    norm_s = s
    if norm_s > SECP256K1_HALF_N:
        norm_s = SECP256K1_N - norm_s
        norm_v = 28 if norm_v == 27 else 27

    return r, norm_s, norm_v


def pack_signature(r: int, s: int, v: int, *, normalize: bool = True) -> bytes:
    """Empacota `(r, s, v)` no formato compacto de 65 bytes (`r || s || v`)."""
    if normalize:
        r, s, v = normalize_low_s(r, s, v)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])


def unpack_signature(signature: bytes) -> tuple[int, int, int]:
    """Desempacota assinatura de 65 bytes em `(r, s, v)`."""
    if len(signature) != 65:
        raise ValueError(f"Assinatura deve ter exatamente 65 bytes (obtido {len(signature)})")
    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    v = signature[64]
    return r, s, v


def is_low_s_signature(signature: bytes) -> bool:
    """Verifica se uma assinatura de 65 bytes satisfaz `low-s` e `v ∈ {27, 28}`."""
    if len(signature) != 65:
        return False
    r, s, v = unpack_signature(signature)
    return 1 <= r < SECP256K1_N and 1 <= s <= SECP256K1_HALF_N and v in (27, 28)


def make_malleable_high_s_signature(signature: bytes) -> bytes:
    """Gera a assinatura maleável equivalente (`high-s`, `v` invertido) para testes S2."""
    r, s, v = unpack_signature(signature)
    if v not in (27, 28):
        raise ValueError(f"v deve estar em {{27, 28}} (obtido {v})")
    high_s = SECP256K1_N - s
    flipped_v = 28 if v == 27 else 27
    return pack_signature(r, high_s, flipped_v, normalize=False)


def sign_message_hash(private_key: str | bytes, message_hash: bytes | str) -> tuple[bytes, bytes]:
    """Assina um digest de 32 bytes com ECDSA secp256k1 garantindo `low-s` e `v ∈ {27, 28}`.

    Retorna `(signature_65_bytes, pubkey_20_bytes)`.
    """
    digest = _as_bytes32(message_hash, "message_hash")
    account = Account.from_key(private_key)
    sign_fn = getattr(Account, "unsafe_sign_hash", None) or Account._sign_hash
    signed = sign_fn(digest, private_key=account.key)
    signature = pack_signature(int(signed.r), int(signed.s), int(signed.v), normalize=True)
    pubkey = _as_address_bytes(account.address)
    return signature, pubkey


def verify_ecdsa_signature(
    *,
    message_hash: bytes | str,
    signature: bytes,
    pubkey: bytes,
    signature_scheme: bytes | str = ReasonCodes.SCHEME_ECDSA_SECP256K1,
) -> tuple[bool, bytes]:
    """Espelho fiel em Python de `ECDSAVerifier.verify` (OpenZeppelin ECDSA `tryRecover`)."""
    digest = _as_bytes32(message_hash, "message_hash")
    scheme = _as_bytes32(signature_scheme, "signature_scheme")

    if scheme != ReasonCodes.SCHEME_ECDSA_SECP256K1:
        return False, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME

    if len(pubkey) != 20 or pubkey == b"\x00" * 20:
        return False, ReasonCodes.REJECTED_INVALID_SIGNATURE

    if len(signature) != 65:
        return False, ReasonCodes.REJECTED_INVALID_SIGNATURE

    r, s, v = unpack_signature(signature)
    if v not in (27, 28):
        return False, ReasonCodes.REJECTED_INVALID_SIGNATURE
    if not (1 <= r < SECP256K1_N) or not (1 <= s <= SECP256K1_HALF_N):
        return False, ReasonCodes.REJECTED_INVALID_SIGNATURE

    try:
        recovered = Account._recover_hash(digest, signature=signature)
    except (ValueError, TypeError):
        return False, ReasonCodes.REJECTED_INVALID_SIGNATURE

    expected_address = Web3.to_checksum_address(pubkey)
    if Web3.to_checksum_address(recovered) != expected_address:
        return False, ReasonCodes.REJECTED_INVALID_SIGNATURE

    return True, ReasonCodes.APPROVED
