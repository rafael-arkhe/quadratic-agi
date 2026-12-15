"""Adaptadores de cliente Python puro S1/S3 para os contratos AGIEVM Stage 0."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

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
    compute_signer_key,
    compute_skill_bound_message_hash,
    compute_typed_message_hash,
    sign_message_hash,
    verify_ecdsa_signature,
)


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
class SafetyEvaluation:
    """Resultado de avaliação do `ISafetyPlane` (`(bool allowed, bytes32 reasonCode)`)."""

    allowed: bool
    reason_code: bytes


@dataclass(frozen=True)
class SignedActionRequest:
    """Requisição S1 assinada com ECDSA `low-s` e `v ∈ {27, 28}` (8 campos ou 10 campos com skill)."""

    proposal_hash: bytes
    model_id: bytes
    nonce: int
    prompt: bytes
    message_hash: bytes
    signature: bytes
    pubkey: bytes
    signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1
    skill_id: bytes | None = None
    skill_hash: bytes | None = None

    @property
    def is_skill_bound(self) -> bool:
        return self.skill_id is not None and self.skill_hash is not None


@dataclass(frozen=True)
class SignedTypedActionRequest:
    """Requisição S1 tipada (`ActionGate.TypedActionRequest`) assinada com ECDSA `low-s`."""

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

    def as_contract_tuple(
        self,
    ) -> tuple[bytes, bytes, int, bytes, bytes, bytes, bytes, int, str, bytes]:
        return (
            self.proposal_hash,
            self.model_id,
            self.nonce,
            self.prompt,
            self.signature,
            self.pubkey,
            self.signature_scheme,
            int(self.action_type),
            self.dapp_name,
            self.skill_hash,
        )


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


class SafetyPlaneClient:
    """Adaptador `web3.py` S1 para `ISafetyPlane` (`SafetyPlane.sol`, Stage 3)."""

    def __init__(self, w3: Web3, address: str) -> None:
        self.w3 = w3
        self.address = Web3.to_checksum_address(address)
        self.contract: Contract = w3.eth.contract(
            address=self.address,
            abi=load_abi("SafetyPlane"),
        )

    def encode_evaluate_action(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
    ) -> str:
        """Codifica calldata para `SafetyPlane.evaluateAction(bytes32,bytes32,bytes32)`."""
        return str(
            self.contract.encode_abi(
                "evaluateAction",
                args=[proposal_hash, model_id, signer_key],
            )
        )

    def evaluate_action(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
    ) -> SafetyEvaluation:
        """Executa `SafetyPlane.evaluateAction(bytes32,bytes32,bytes32)` em modo fail-closed.

        Retorna `SafetyEvaluation(False, ReasonCodes.REJECTED_INDETERMINATE)` se a dependência
        estiver indisponível.
        """
        try:
            allowed, reason_code = self.contract.functions.evaluateAction(
                proposal_hash,
                model_id,
                signer_key,
            ).call()
        except Exception:
            return SafetyEvaluation(allowed=False, reason_code=ReasonCodes.REJECTED_INDETERMINATE)
        return SafetyEvaluation(allowed=bool(allowed), reason_code=bytes(reason_code))


class ActionGateClient:
    """Cliente S1 (`web3.py`) para `ActionGate.sol` e `SafetyPlane.sol` (Stage 3)."""

    _SIG_COMPUTE_MSG_HASH_8 = "computeMessageHash(bytes32,bytes32,uint256,bytes)"
    _SIG_COMPUTE_MSG_HASH_10 = "computeMessageHash(bytes32,bytes32,uint256,bytes,bytes32,bytes32)"
    _SIG_COMPUTE_TYPED_MSG_HASH = (
        "computeTypedMessageHash(bytes32,bytes32,uint256,bytes,uint8,string,bytes32)"
    )
    _SIG_EXECUTE_ACTION_8 = "executeAction(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32)"
    _SIG_EXECUTE_ACTION_10 = (
        "executeAction(bytes32,bytes32,uint256,bytes,bytes32,bytes32,bytes,bytes,bytes32)"
    )
    _SIG_EXECUTE_TYPED_ACTION = "executeTypedAction((bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32,uint8,string,bytes32))"

    def __init__(
        self,
        w3: Web3,
        gate_address: str,
        *,
        chain_id: int | None = None,
        gate_version: bytes = DEFAULT_GATE_VERSION,
        policy_id: bytes = DEFAULT_POLICY_ID,
        safety_plane_address: str | None = None,
    ) -> None:
        self.w3 = w3
        self.gate_address = Web3.to_checksum_address(gate_address)
        self._chain_id = chain_id
        self.gate_version = gate_version
        self.policy_id = policy_id
        self.contract: Contract = w3.eth.contract(
            address=self.gate_address,
            abi=load_abi("ActionGate"),
        )
        self.safety_plane: SafetyPlaneClient | None = (
            SafetyPlaneClient(w3, safety_plane_address)
            if safety_plane_address is not None
            else None
        )

    @property
    def chain_id(self) -> int:
        if self._chain_id is not None:
            return self._chain_id
        return int(self.w3.eth.chain_id)

    def resolve_safety_plane(self) -> SafetyPlaneClient:
        """Retorna o `SafetyPlaneClient` configurado ou resolve `ActionGate.safetyPlane()`."""
        if self.safety_plane is None:
            addr = str(self.contract.functions.safetyPlane().call())
            self.safety_plane = SafetyPlaneClient(self.w3, addr)
        return self.safety_plane

    def evaluate_safety_action(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
    ) -> SafetyEvaluation:
        """Invoca `SafetyPlane.evaluateAction(bytes32,bytes32,bytes32)` com fail-closed."""
        try:
            plane = self.resolve_safety_plane()
        except Exception:
            return SafetyEvaluation(allowed=False, reason_code=ReasonCodes.REJECTED_INDETERMINATE)
        return plane.evaluate_action(
            proposal_hash=proposal_hash,
            model_id=model_id,
            signer_key=signer_key,
        )

    def compute_message_hash_local(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        skill_id: bytes | None = None,
        skill_hash: bytes | None = None,
    ) -> bytes:
        if (skill_id is None) != (skill_hash is None):
            raise ValueError("skill_id e skill_hash devem ser fornecidos juntos ou ambos omitidos")
        if skill_id is not None and skill_hash is not None:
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

    def compute_message_hash_onchain(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        skill_id: bytes | None = None,
        skill_hash: bytes | None = None,
    ) -> bytes:
        if (skill_id is None) != (skill_hash is None):
            raise ValueError("skill_id e skill_hash devem ser fornecidos juntos ou ambos omitidos")
        if skill_id is not None and skill_hash is not None:
            fn = self.contract.get_function_by_signature(self._SIG_COMPUTE_MSG_HASH_10)
            return bytes(fn(proposal_hash, model_id, nonce, prompt, skill_id, skill_hash).call())
        fn = self.contract.get_function_by_signature(self._SIG_COMPUTE_MSG_HASH_8)
        return bytes(fn(proposal_hash, model_id, nonce, prompt).call())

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
            action_type=action_type,
            dapp_name=dapp_name,
            skill_hash=skill_hash,
        )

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
        fn = self.contract.get_function_by_signature(self._SIG_COMPUTE_TYPED_MSG_HASH)
        return bytes(
            fn(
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
        skill_id: bytes | None = None,
        skill_hash: bytes | None = None,
    ) -> SignedActionRequest:
        """Assina uma requisição S1 (8 campos ou 10 campos com skill) impondo `low-s` e `v ∈ {27, 28}`."""
        message_hash = self.compute_message_hash_local(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            skill_id=skill_id,
            skill_hash=skill_hash,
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
            skill_id=skill_id,
            skill_hash=skill_hash,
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
        """Assina uma requisição S1 tipada (`executeTypedAction`, 11 campos) impondo `low-s` e `v ∈ {27, 28}`."""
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

    def encode_execute_action(self, request: SignedActionRequest) -> str:
        """Codifica calldata S1 para `ActionGate.executeAction` (8 campos ou 10 campos com skill)."""
        if request.is_skill_bound:
            assert request.skill_id is not None and request.skill_hash is not None
            fn = self.contract.get_function_by_signature(self._SIG_EXECUTE_ACTION_10)
            return str(
                fn(
                    request.proposal_hash,
                    request.model_id,
                    request.nonce,
                    request.prompt,
                    request.skill_id,
                    request.skill_hash,
                    request.signature,
                    request.pubkey,
                    request.signature_scheme,
                )._encode_transaction_data()
            )
        fn = self.contract.get_function_by_signature(self._SIG_EXECUTE_ACTION_8)
        return str(
            fn(
                request.proposal_hash,
                request.model_id,
                request.nonce,
                request.prompt,
                request.signature,
                request.pubkey,
                request.signature_scheme,
            )._encode_transaction_data()
        )

    def encode_execute_typed_action(self, request: SignedTypedActionRequest) -> str:
        """Codifica calldata S1 para `ActionGate.executeTypedAction` (11 campos)."""
        fn = self.contract.get_function_by_signature(self._SIG_EXECUTE_TYPED_ACTION)
        return str(fn(request.as_contract_tuple())._encode_transaction_data())

    def execute_action_call(self, request: SignedActionRequest) -> GateExecutionResult:
        """Executa `ActionGate.executeAction` (8 ou 10 campos) via `eth_call`."""
        if request.is_skill_bound:
            assert request.skill_id is not None and request.skill_hash is not None
            fn = self.contract.get_function_by_signature(self._SIG_EXECUTE_ACTION_10)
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
        else:
            fn = self.contract.get_function_by_signature(self._SIG_EXECUTE_ACTION_8)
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

    def execute_typed_action_call(
        self, request: SignedTypedActionRequest
    ) -> TypedGateExecutionResult:
        """Executa `ActionGate.executeTypedAction` (11 campos) via `eth_call`."""
        fn = self.contract.get_function_by_signature(self._SIG_EXECUTE_TYPED_ACTION)
        approved, reason_code, receipt_hash, chat_seed, reply_hash, reply, skill_hash = fn(
            request.as_contract_tuple()
        ).call()
        return TypedGateExecutionResult(
            approved=bool(approved),
            reason_code=bytes(reason_code),
            receipt_hash=bytes(receipt_hash),
            chat_seed=bytes(chat_seed),
            reply_hash=bytes(reply_hash),
            reply=bytes(reply),
            skill_hash=bytes(skill_hash),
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
