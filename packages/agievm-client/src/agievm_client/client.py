"""Adaptadores de cliente Python puro S1/S3 para os contratos AGIEVM (Stages 0 a 3)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from web3 import Web3
from web3.contract import Contract

from agievm_client.abis import load_abi
from agievm_client.constants import (
    DEFAULT_GATE_VERSION,
    DEFAULT_POLICY_ID,
    ActionType,
    ReasonCodes,
)
from agievm_client.crypto import (
    compute_message_hash,
    compute_receipt_hash,
    compute_signed_veto_digest,
    compute_signer_key,
    compute_skill_bound_message_hash,
    compute_typed_message_hash,
    sign_message_hash,
    verify_ecdsa_signature,
)

_EXECUTE_ACTION_8_SIG = "executeAction(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32)"
_EXECUTE_ACTION_SKILL_SIG = (
    "executeAction(bytes32,bytes32,uint256,bytes,bytes32,bytes32,bytes,bytes,bytes32)"
)
_COMPUTE_MSG_HASH_4_SIG = "computeMessageHash(bytes32,bytes32,uint256,bytes)"
_COMPUTE_MSG_HASH_6_SIG = "computeMessageHash(bytes32,bytes32,uint256,bytes,bytes32,bytes32)"


def _to_hex(data: bytes) -> str:
    return "0x" + data.hex()


def _from_hex(value: str | bytes) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return bytes.fromhex(value.removeprefix("0x"))


@dataclass(frozen=True)
class ChatAnswer:
    """Resposta canônica `IChatModel.Answer(bytes read, bytes reply, bytes32 seed)`."""

    read: bytes
    reply: bytes
    seed: bytes


@dataclass(frozen=True)
class SignedActionRequest:
    """Requisição S1 assinada com ECDSA `low-s` e `v ∈ {27, 28}`."""

    proposal_hash: bytes
    model_id: bytes
    nonce: int
    prompt: bytes
    message_hash: bytes
    signature: bytes
    pubkey: bytes
    signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1


@dataclass(frozen=True)
class SignedSkillActionRequest:
    """Requisição Stage 3 vinculada a `(skillId, skillHash)` para `executeAction` (10 campos)."""

    proposal_hash: bytes
    model_id: bytes
    nonce: int
    prompt: bytes
    skill_id: bytes
    skill_hash: bytes
    message_hash: bytes
    signature: bytes
    pubkey: bytes
    signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1


@dataclass(frozen=True)
class SignedTypedActionRequest:
    """Requisição tipada Stage 3 para `ActionGate.executeTypedAction` (11 campos)."""

    proposal_hash: bytes
    model_id: bytes
    nonce: int
    prompt: bytes
    action_type: ActionType
    dapp_name: str
    skill_hash: bytes
    message_hash: bytes
    signature: bytes
    pubkey: bytes
    signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1


@dataclass(frozen=True)
class GateExecutionResult:
    """Resultado espelho de `ActionGate.GateResult`."""

    approved: bool
    reason_code: bytes
    receipt_hash: bytes
    chat_seed: bytes
    reply_hash: bytes
    reply: bytes


@dataclass(frozen=True)
class TypedGateExecutionResult:
    """Resultado espelho de `ActionGate.TypedGateResult`."""

    approved: bool
    reason_code: bytes
    receipt_hash: bytes
    chat_seed: bytes
    reply_hash: bytes
    reply: bytes
    skill_hash: bytes


@dataclass(frozen=True)
class SignedSafetyVetoRecord:
    """Espelho de `ISafetyPlane.SignedSafetyVeto`."""

    active: bool
    veto_hash: bytes
    guardian: str
    reason_code: bytes
    signature_scheme: bytes
    signature: bytes
    recorded_at: int


class SafetyPlaneProtocol(Protocol):
    """Contrato Python da interface canônica `ISafetyPlane` (Stage 3)."""

    def evaluate_action(
        self,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
    ) -> tuple[bool, bytes]: ...

    def is_action_allowed(
        self,
        proposal_hash: bytes,
        model_id: bytes,
    ) -> tuple[bool, bytes]: ...

    def record_signed_safety_veto(
        self,
        *,
        proposal_hash: bytes,
        reason_code: bytes,
        signature: bytes,
        pubkey: bytes,
        signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1,
    ) -> bytes: ...

    def get_signed_safety_veto(self, proposal_hash: bytes) -> SignedSafetyVetoRecord: ...


class SafetyPlaneClient:
    """Adaptador `web3.py` para `SafetyPlane.sol` usando a ABI `agievm-abi-v1`."""

    def __init__(
        self,
        w3: Web3,
        address: str,
        *,
        chain_id: int | None = None,
    ) -> None:
        self.w3 = w3
        self.address = Web3.to_checksum_address(address)
        self._chain_id = chain_id
        self.contract: Contract = w3.eth.contract(
            address=self.address,
            abi=load_abi("SafetyPlane"),
        )

    @property
    def chain_id(self) -> int:
        if self._chain_id is not None:
            return self._chain_id
        return int(self.w3.eth.chain_id)

    def compute_signed_veto_digest_local(
        self,
        *,
        proposal_hash: bytes,
        reason_code: bytes = ReasonCodes.SAFETY_VETO,
    ) -> bytes:
        return compute_signed_veto_digest(
            chain_id=self.chain_id,
            safety_plane_address=self.address,
            proposal_hash=proposal_hash,
            reason_code=reason_code,
        )

    def is_action_allowed(
        self,
        proposal_hash: bytes,
        model_id: bytes,
    ) -> tuple[bool, bytes]:
        allowed, reason_code = self.contract.functions.isActionAllowed(
            proposal_hash, model_id
        ).call()
        return bool(allowed), bytes(reason_code)

    def evaluate_action(
        self,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
    ) -> tuple[bool, bytes]:
        allowed, reason_code = self.contract.functions.evaluateAction(
            proposal_hash, model_id, signer_key
        ).call()
        return bool(allowed), bytes(reason_code)

    def record_signed_safety_veto(
        self,
        *,
        proposal_hash: bytes,
        reason_code: bytes,
        signature: bytes,
        pubkey: bytes,
        signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1,
    ) -> bytes:
        veto_hash = self.contract.functions.recordSignedSafetyVeto(
            proposal_hash,
            reason_code,
            signature,
            pubkey,
            signature_scheme,
        ).call()
        return bytes(veto_hash)

    def get_signed_safety_veto(self, proposal_hash: bytes) -> SignedSafetyVetoRecord:
        active, veto_hash, guardian, reason_code, signature_scheme, signature, recorded_at = (
            self.contract.functions.getSignedSafetyVeto(proposal_hash).call()
        )
        return SignedSafetyVetoRecord(
            active=bool(active),
            veto_hash=bytes(veto_hash),
            guardian=Web3.to_checksum_address(guardian),
            reason_code=bytes(reason_code),
            signature_scheme=bytes(signature_scheme),
            signature=bytes(signature),
            recorded_at=int(recorded_at),
        )


@dataclass(frozen=True)
class Stage0Receipt:
    """Recibo S3 serializável em JSON para auditoria externa via `verify_receipt.py`."""

    chain_id: int
    gate_address: str
    model_address: str
    proposal_hash: bytes
    model_id: bytes
    nonce: int
    prompt: bytes
    reply: bytes
    chat_seed: bytes
    reply_hash: bytes
    receipt_hash: bytes
    gate_version: bytes
    policy_id: bytes
    signature_scheme: bytes
    model_name: str | None = None
    seed_salt: bytes | None = None
    model_registry_address: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "chain_id": self.chain_id,
            "gate_address": Web3.to_checksum_address(self.gate_address),
            "model_address": Web3.to_checksum_address(self.model_address),
            "proposal_hash": _to_hex(self.proposal_hash),
            "model_id": _to_hex(self.model_id),
            "nonce": self.nonce,
            "prompt": _to_hex(self.prompt),
            "reply": _to_hex(self.reply),
            "chat_seed": _to_hex(self.chat_seed),
            "reply_hash": _to_hex(self.reply_hash),
            "receipt_hash": _to_hex(self.receipt_hash),
            "gate_version": _to_hex(self.gate_version),
            "policy_id": _to_hex(self.policy_id),
            "signature_scheme": _to_hex(self.signature_scheme),
        }
        if self.model_name is not None:
            payload["model_name"] = self.model_name
        if self.seed_salt is not None:
            payload["seed_salt"] = _to_hex(self.seed_salt)
        if self.model_registry_address is not None:
            payload["model_registry_address"] = Web3.to_checksum_address(
                self.model_registry_address
            )
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Stage0Receipt:
        return cls(
            chain_id=int(data["chain_id"]),
            gate_address=Web3.to_checksum_address(data["gate_address"]),
            model_address=Web3.to_checksum_address(data["model_address"]),
            proposal_hash=_from_hex(data["proposal_hash"]),
            model_id=_from_hex(data["model_id"]),
            nonce=int(data["nonce"]),
            prompt=_from_hex(data["prompt"]),
            reply=_from_hex(data["reply"]),
            chat_seed=_from_hex(data["chat_seed"]),
            reply_hash=_from_hex(data["reply_hash"]),
            receipt_hash=_from_hex(data["receipt_hash"]),
            gate_version=_from_hex(data["gate_version"]),
            policy_id=_from_hex(data["policy_id"]),
            signature_scheme=_from_hex(data["signature_scheme"]),
            model_name=data.get("model_name"),
            seed_salt=_from_hex(data["seed_salt"]) if data.get("seed_salt") else None,
            model_registry_address=(
                Web3.to_checksum_address(data["model_registry_address"])
                if data.get("model_registry_address")
                else None
            ),
        )


class ChatModelClient:
    """Adaptador `web3.py` para a interface canônica `IChatModel` do whitepaper ChatEVM."""

    def __init__(self, w3: Web3, address: str) -> None:
        self.w3 = w3
        self.address = Web3.to_checksum_address(address)
        self.contract: Contract = w3.eth.contract(
            address=self.address,
            abi=load_abi("IChatModel"),
        )

    def chat(self, prompt: bytes) -> ChatAnswer:
        read, reply, seed = self.contract.functions.chat(prompt).call()
        return ChatAnswer(read=bytes(read), reply=bytes(reply), seed=bytes(seed))

    def replay(self, prompt: bytes, seed: bytes) -> ChatAnswer:
        read, reply, returned_seed = self.contract.functions.replay(prompt, seed).call()
        return ChatAnswer(
            read=bytes(read),
            reply=bytes(reply),
            seed=bytes(returned_seed),
        )

    def card(self) -> str:
        return str(self.contract.functions.card().call())


class ActionGateClient:
    """Cliente S1/S3 para `ActionGate.sol` usando ABIs fixadas de `arkhe-chain`."""

    def __init__(
        self,
        w3: Web3,
        gate_address: str,
        *,
        chain_id: int | None = None,
        gate_version: bytes = DEFAULT_GATE_VERSION,
        policy_id: bytes = DEFAULT_POLICY_ID,
        safety_plane: SafetyPlaneProtocol | None = None,
    ) -> None:
        self.w3 = w3
        self.gate_address = Web3.to_checksum_address(gate_address)
        self._chain_id = chain_id
        self.gate_version = gate_version
        self.policy_id = policy_id
        self.safety_plane = safety_plane
        self.contract: Contract = w3.eth.contract(
            address=self.gate_address,
            abi=load_abi("ActionGate"),
        )

    @property
    def chain_id(self) -> int:
        if self._chain_id is not None:
            return self._chain_id
        return int(self.w3.eth.chain_id)

    def compute_message_hash_local(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
    ) -> bytes:
        return compute_message_hash(
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            gate_version=self.gate_version,
            policy_id=self.policy_id,
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
        )

    def compute_skill_message_hash_local(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        skill_id: bytes,
        skill_hash: bytes,
    ) -> bytes:
        return compute_skill_bound_message_hash(
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            gate_version=self.gate_version,
            policy_id=self.policy_id,
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            skill_id=skill_id,
            skill_hash=skill_hash,
        )

    def compute_typed_message_hash_local(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        action_type: ActionType,
        dapp_name: str,
        skill_hash: bytes,
    ) -> bytes:
        return compute_typed_message_hash(
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            gate_version=self.gate_version,
            policy_id=self.policy_id,
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            action_type=int(action_type),
            dapp_name=dapp_name,
            skill_hash=skill_hash,
        )

    def compute_message_hash_onchain(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
    ) -> bytes:
        fn = self.contract.get_function_by_signature(_COMPUTE_MSG_HASH_4_SIG)
        return bytes(fn(proposal_hash, model_id, nonce, prompt).call())

    def compute_skill_message_hash_onchain(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        skill_id: bytes,
        skill_hash: bytes,
    ) -> bytes:
        fn = self.contract.get_function_by_signature(_COMPUTE_MSG_HASH_6_SIG)
        return bytes(fn(proposal_hash, model_id, nonce, prompt, skill_id, skill_hash).call())

    def compute_typed_message_hash_onchain(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        action_type: ActionType,
        dapp_name: str,
        skill_hash: bytes,
    ) -> bytes:
        return bytes(
            self.contract.functions.computeTypedMessageHash(
                proposal_hash,
                model_id,
                nonce,
                prompt,
                int(action_type),
                dapp_name,
                skill_hash,
            ).call()
        )

    def sign_action(
        self,
        *,
        private_key: str | bytes,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1,
    ) -> SignedActionRequest:
        """Assina uma requisição S1 impondo `low-s` e `v ∈ {27, 28}`."""
        message_hash = self.compute_message_hash_local(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
        )
        signature, pubkey = sign_message_hash(private_key, message_hash)
        return SignedActionRequest(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            message_hash=message_hash,
            signature=signature,
            pubkey=pubkey,
            signature_scheme=signature_scheme,
        )

    def sign_skill_action(
        self,
        *,
        private_key: str | bytes,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        skill_id: bytes,
        skill_hash: bytes,
        signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1,
    ) -> SignedSkillActionRequest:
        """Assina uma requisição Stage 3 skill-bound impondo `low-s` e `v ∈ {27, 28}`."""
        message_hash = self.compute_skill_message_hash_local(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            skill_id=skill_id,
            skill_hash=skill_hash,
        )
        signature, pubkey = sign_message_hash(private_key, message_hash)
        return SignedSkillActionRequest(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            skill_id=skill_id,
            skill_hash=skill_hash,
            message_hash=message_hash,
            signature=signature,
            pubkey=pubkey,
            signature_scheme=signature_scheme,
        )

    def sign_typed_action(
        self,
        *,
        private_key: str | bytes,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        action_type: ActionType,
        dapp_name: str,
        skill_hash: bytes,
        signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1,
    ) -> SignedTypedActionRequest:
        """Assina uma requisição Stage 3 `executeTypedAction` impondo `low-s` e `v ∈ {27, 28}`."""
        message_hash = self.compute_typed_message_hash_local(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            action_type=action_type,
            dapp_name=dapp_name,
            skill_hash=skill_hash,
        )
        signature, pubkey = sign_message_hash(private_key, message_hash)
        return SignedTypedActionRequest(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            action_type=action_type,
            dapp_name=dapp_name,
            skill_hash=skill_hash,
            message_hash=message_hash,
            signature=signature,
            pubkey=pubkey,
            signature_scheme=signature_scheme,
        )

    def _check_safety_plane(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        signature_scheme: bytes,
        pubkey: bytes,
    ) -> tuple[bool, bytes]:
        """Executa o portão G1 (`SafetyPlane.evaluateAction`) em modo fail-closed."""
        if self.safety_plane is None:
            return True, ReasonCodes.APPROVED
        signer_key = compute_signer_key(signature_scheme, pubkey)
        try:
            allowed, reason_code = self.safety_plane.evaluate_action(
                proposal_hash, model_id, signer_key
            )
        except Exception:
            return False, ReasonCodes.REJECTED_INDETERMINATE
        return bool(allowed), bytes(reason_code)

    @staticmethod
    def _rejected_gate_result(reason_code: bytes) -> GateExecutionResult:
        zero = b"\x00" * 32
        return GateExecutionResult(
            approved=False,
            reason_code=reason_code,
            receipt_hash=zero,
            chat_seed=zero,
            reply_hash=zero,
            reply=b"",
        )

    @staticmethod
    def _rejected_typed_result(reason_code: bytes) -> TypedGateExecutionResult:
        zero = b"\x00" * 32
        return TypedGateExecutionResult(
            approved=False,
            reason_code=reason_code,
            receipt_hash=zero,
            chat_seed=zero,
            reply_hash=zero,
            reply=b"",
            skill_hash=zero,
        )

    def execute_action_call(self, request: SignedActionRequest) -> GateExecutionResult:
        """Executa `ActionGate.executeAction` (8 campos) via `eth_call` após `SafetyPlane.evaluateAction`."""
        allowed, safety_reason = self._check_safety_plane(
            proposal_hash=request.proposal_hash,
            model_id=request.model_id,
            signature_scheme=request.signature_scheme,
            pubkey=request.pubkey,
        )
        if not allowed:
            return self._rejected_gate_result(safety_reason)

        fn = self.contract.get_function_by_signature(_EXECUTE_ACTION_8_SIG)
        approved, reason_code, receipt_hash, chat_seed, reply_hash, reply = fn(
            request.proposal_hash,
            request.model_id,
            request.nonce,
            request.prompt,
            request.signature,
            request.pubkey,
            request.signature_scheme,
        ).call()
        return GateExecutionResult(
            approved=bool(approved),
            reason_code=bytes(reason_code),
            receipt_hash=bytes(receipt_hash),
            chat_seed=bytes(chat_seed),
            reply_hash=bytes(reply_hash),
            reply=bytes(reply),
        )

    def execute_skill_action_call(self, request: SignedSkillActionRequest) -> GateExecutionResult:
        """Executa `ActionGate.executeAction` skill-bound (10 campos) via `eth_call` após `SafetyPlane.evaluateAction`."""
        allowed, safety_reason = self._check_safety_plane(
            proposal_hash=request.proposal_hash,
            model_id=request.model_id,
            signature_scheme=request.signature_scheme,
            pubkey=request.pubkey,
        )
        if not allowed:
            return self._rejected_gate_result(safety_reason)

        fn = self.contract.get_function_by_signature(_EXECUTE_ACTION_SKILL_SIG)
        approved, reason_code, receipt_hash, chat_seed, reply_hash, reply = fn(
            request.proposal_hash,
            request.model_id,
            request.nonce,
            request.prompt,
            request.skill_id,
            request.skill_hash,
            request.signature,
            request.pubkey,
            request.signature_scheme,
        ).call()
        return GateExecutionResult(
            approved=bool(approved),
            reason_code=bytes(reason_code),
            receipt_hash=bytes(receipt_hash),
            chat_seed=bytes(chat_seed),
            reply_hash=bytes(reply_hash),
            reply=bytes(reply),
        )

    def execute_typed_action_call(
        self, request: SignedTypedActionRequest
    ) -> TypedGateExecutionResult:
        """Executa `ActionGate.executeTypedAction` (11 campos) via `eth_call` após `SafetyPlane.evaluateAction`."""
        allowed, safety_reason = self._check_safety_plane(
            proposal_hash=request.proposal_hash,
            model_id=request.model_id,
            signature_scheme=request.signature_scheme,
            pubkey=request.pubkey,
        )
        if not allowed:
            return self._rejected_typed_result(safety_reason)

        req_tuple = (
            request.proposal_hash,
            request.model_id,
            request.nonce,
            request.prompt,
            request.signature,
            request.pubkey,
            request.signature_scheme,
            int(request.action_type),
            request.dapp_name,
            request.skill_hash,
        )
        approved, reason_code, receipt_hash, chat_seed, reply_hash, reply, skill_hash = (
            self.contract.functions.executeTypedAction(req_tuple).call()
        )
        return TypedGateExecutionResult(
            approved=bool(approved),
            reason_code=bytes(reason_code),
            receipt_hash=bytes(receipt_hash),
            chat_seed=bytes(chat_seed),
            reply_hash=bytes(reply_hash),
            reply=bytes(reply),
            skill_hash=bytes(skill_hash),
        )

    def build_receipt(
        self,
        *,
        request: SignedActionRequest,
        result: GateExecutionResult,
        model_address: str,
        model_name: str | None = None,
        seed_salt: bytes | None = None,
        model_registry_address: str | None = None,
    ) -> Stage0Receipt:
        if not result.approved:
            raise ValueError("Não é possível construir recibo S3 a partir de execução rejeitada")
        return Stage0Receipt(
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            model_address=Web3.to_checksum_address(model_address),
            proposal_hash=request.proposal_hash,
            model_id=request.model_id,
            nonce=request.nonce,
            prompt=request.prompt,
            reply=result.reply,
            chat_seed=result.chat_seed,
            reply_hash=result.reply_hash,
            receipt_hash=result.receipt_hash,
            gate_version=self.gate_version,
            policy_id=self.policy_id,
            signature_scheme=request.signature_scheme,
            model_name=model_name,
            seed_salt=seed_salt,
            model_registry_address=model_registry_address,
        )


@dataclass
class LocalGateSimulator:
    """Simulador fiel do pipeline `ActionGate.sol` para testes determinísticos S1/S2/S3.

    Impõe exatamente a ordem:
    `SafetyPlaneStub.isActionAllowed -> ECDSAVerifier.verify -> nonce monotônico
    -> ModelRegistry.resolve -> IChatModel.chat(bytes) -> ReceiptAnchored`.
    """

    chain_id: int
    gate_address: str
    gate_version: bytes = DEFAULT_GATE_VERSION
    policy_id: bytes = DEFAULT_POLICY_ID
    veto_all: bool = False
    vetoed_proposals: set[bytes] = field(default_factory=set)
    vetoed_models: set[bytes] = field(default_factory=set)
    models: dict[bytes, tuple[str, Callable[[bytes], ChatAnswer]]] = field(default_factory=dict)
    last_nonce: dict[bytes, int] = field(default_factory=dict)
    anchored_receipts: list[dict[str, Any]] = field(default_factory=list)
    call_trace: list[str] = field(default_factory=list)
    chat_call_count: int = 0
    verifier_call_count: int = 0
    safety_plane_call_count: int = 0

    def register_model(
        self,
        model_id: bytes,
        model_address: str,
        chat_fn: Callable[[bytes], ChatAnswer],
    ) -> None:
        self.models[model_id] = (Web3.to_checksum_address(model_address), chat_fn)

    def reset_trace(self) -> None:
        self.call_trace.clear()
        self.chat_call_count = 0
        self.verifier_call_count = 0
        self.safety_plane_call_count = 0

    def _is_action_allowed(self, proposal_hash: bytes, model_id: bytes) -> tuple[bool, bytes]:
        self.safety_plane_call_count += 1
        self.call_trace.append("safety_plane")
        if (
            self.veto_all
            or proposal_hash in self.vetoed_proposals
            or model_id in self.vetoed_models
        ):
            return False, ReasonCodes.REJECTED_SAFETY_PLANE
        return True, ReasonCodes.APPROVED

    @staticmethod
    def _rejected(reason_code: bytes) -> GateExecutionResult:
        zero = b"\x00" * 32
        return GateExecutionResult(
            approved=False,
            reason_code=reason_code,
            receipt_hash=zero,
            chat_seed=zero,
            reply_hash=zero,
            reply=b"",
        )

    def execute_action(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        signature: bytes,
        pubkey: bytes,
        signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1,
    ) -> GateExecutionResult:
        # 1. Plano de segurança (SafetyPlaneStub)
        allowed, safety_reason = self._is_action_allowed(proposal_hash, model_id)
        if not allowed:
            return self._rejected(safety_reason)

        # 2. Verificador criptográfico (ECDSAVerifier)
        self.verifier_call_count += 1
        self.call_trace.append("signature_verifier")
        message_hash = compute_message_hash(
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            gate_version=self.gate_version,
            policy_id=self.policy_id,
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
        )
        valid_sig, verify_reason = verify_ecdsa_signature(
            message_hash=message_hash,
            signature=signature,
            pubkey=pubkey,
            signature_scheme=signature_scheme,
        )
        if not valid_sig:
            return self._rejected(verify_reason)

        # 3. Nonce monotônico por signatário + esquema
        self.call_trace.append("nonce_check")
        signer_key = compute_signer_key(signature_scheme, pubkey)
        if nonce <= self.last_nonce.get(signer_key, 0):
            return self._rejected(ReasonCodes.REJECTED_REPLAY_NONCE)

        # 4. Resolução de modelo (ModelRegistry)
        self.call_trace.append("model_registry")
        entry = self.models.get(model_id)
        if entry is None:
            return self._rejected(ReasonCodes.REJECTED_UNKNOWN_MODEL)
        _model_address, chat_fn = entry

        # 5. Execução de IChatModel.chat(bytes)
        self.last_nonce[signer_key] = nonce
        self.chat_call_count += 1
        self.call_trace.append("chat_execution")
        answer = chat_fn(prompt)

        # 6. Ancoragem de recibo (ReceiptAnchored)
        reply_hash = bytes(Web3.keccak(answer.reply))
        receipt_hash = compute_receipt_hash(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            chat_seed=answer.seed,
            reply_hash=reply_hash,
            gate_version=self.gate_version,
            policy_id=self.policy_id,
            signature_scheme=signature_scheme,
        )
        self.anchored_receipts.append(
            {
                "receipt_hash": receipt_hash,
                "proposal_hash": proposal_hash,
                "model_id": model_id,
                "chat_seed": answer.seed,
                "reply_hash": reply_hash,
                "gate_version": self.gate_version,
                "policy_id": self.policy_id,
                "signature_scheme": signature_scheme,
            }
        )
        return GateExecutionResult(
            approved=True,
            reason_code=ReasonCodes.APPROVED,
            receipt_hash=receipt_hash,
            chat_seed=answer.seed,
            reply_hash=reply_hash,
            reply=answer.reply,
        )
