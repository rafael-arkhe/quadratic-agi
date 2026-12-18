"""Adaptadores de cliente Python S1 (`web3.py`) para os contratos AGIEVM Stage 3."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from eth_abi import decode as abi_decode
from web3 import Web3
from web3.contract import Contract

from agievm_client.abis import load_abi
from agievm_client.constants import (
    DEFAULT_GATE_VERSION,
    DEFAULT_POLICY_ID,
    ActionType,
    ReasonCodes,
    SeamS6Verdict,
)
from agievm_client.crypto import (
    compute_message_hash,
    compute_request_v2_message_hash,
    compute_skill_bound_message_hash,
    compute_typed_message_hash,
    sign_message_hash,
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
class SeamS6Evaluation:
    """Resultado de avaliação do `ISeamS6` (`(bool allowed, bytes32 reasonCode, bytes32 constitutionalRoot, bytes32 quorumDigest)`)."""

    allowed: bool
    reason_code: bytes
    constitutional_root: bytes = b"\x00" * 32
    quorum_digest: bytes = b"\x00" * 32

    @property
    def verdict(self) -> SeamS6Verdict:
        if self.allowed:
            return SeamS6Verdict.ALLOW
        if self.reason_code == ReasonCodes.WARDEN_HOLD:
            return SeamS6Verdict.HOLD
        return SeamS6Verdict.REJECT

    @property
    def is_allowed(self) -> bool:
        return self.allowed

    @property
    def is_hold(self) -> bool:
        return not self.allowed and self.reason_code == ReasonCodes.WARDEN_HOLD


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
class SignedActionRequestV2:
    """Requisição S1 versionada (`ActionGate.ActionRequestV2`) assinada com ECDSA `low-s`."""

    proposal_hash: bytes
    model_id: bytes
    nonce: int
    prompt: bytes
    message_hash: bytes
    signature: bytes
    pubkey: bytes
    signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1
    capability_flags: int = 0
    skill_id: bytes = b"\x00" * 32
    skill_hash: bytes = b"\x00" * 32
    action_type: ActionType = ActionType.CHAT
    dapp_name: str = ""
    proof_scheme_id: bytes = b"\x00" * 32
    proof_envelope: bytes = b""
    proof_public_inputs: tuple[bytes, ...] = ()
    tee_attestation: bytes = b""
    dual_factor: tuple[
        tuple[int, int],
        tuple[tuple[int, int], tuple[int, int]],
        tuple[int, int],
        tuple[int, int],
        bytes,
    ] = ((0, 0), ((0, 0), (0, 0)), (0, 0), (0, 0), b"")

    def as_contract_tuple(self) -> tuple[object, ...]:
        return (
            self.proposal_hash,
            self.model_id,
            self.nonce,
            self.prompt,
            self.signature,
            self.pubkey,
            self.signature_scheme,
            self.capability_flags,
            self.skill_id,
            self.skill_hash,
            int(self.action_type),
            self.dapp_name,
            self.proof_scheme_id,
            self.proof_envelope,
            list(self.proof_public_inputs),
            self.tee_attestation,
            self.dual_factor,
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

    def encode_place_proposal_hold(
        self,
        *,
        proposal_hash: bytes,
        reason_code: bytes,
    ) -> str:
        """Codifica calldata para `SafetyPlane.placeProposalHold(bytes32,bytes32)`."""
        return str(
            self.contract.encode_abi(
                "placeProposalHold",
                args=[proposal_hash, reason_code],
            )
        )

    def encode_approve_recovery_action(
        self,
        *,
        action_hash: bytes,
    ) -> str:
        """Codifica calldata para `SafetyPlane.approveRecoveryAction(bytes32)`."""
        return str(
            self.contract.encode_abi(
                "approveRecoveryAction",
                args=[action_hash],
            )
        )

    def encode_release_proposal_hold(
        self,
        *,
        proposal_hash: bytes,
    ) -> str:
        """Codifica calldata para `SafetyPlane.releaseProposalHold(bytes32)`."""
        return str(
            self.contract.encode_abi(
                "releaseProposalHold",
                args=[proposal_hash],
            )
        )

    def encode_disarm_circuit_breaker(self) -> str:
        """Codifica calldata para `SafetyPlane.disarmCircuitBreaker()`."""
        return str(
            self.contract.encode_abi(
                "disarmCircuitBreaker",
                args=[],
            )
        )

    def _send_contract_tx(
        self,
        fn: Any,
        *,
        private_key: str | bytes | None = None,
        sender: str | None = None,
        tx_params: dict[str, Any] | None = None,
    ) -> bytes:
        params: dict[str, Any] = dict(tx_params or {})
        if private_key is not None:
            account = self.w3.eth.account.from_key(private_key)
            params.setdefault("from", account.address)
            if "nonce" not in params:
                params["nonce"] = int(self.w3.eth.get_transaction_count(account.address))
            if "chainId" not in params:
                params["chainId"] = int(self.w3.eth.chain_id)
            tx = fn.build_transaction(params)
            signed = self.w3.eth.account.sign_transaction(tx, private_key=private_key)
            raw_tx = getattr(signed, "raw_transaction", None)
            if raw_tx is None:
                raw_tx = signed.rawTransaction
            return bytes(self.w3.eth.send_raw_transaction(raw_tx))
        if sender is not None:
            params["from"] = Web3.to_checksum_address(sender)
            return bytes(fn.transact(params))
        raise ValueError("Informe private_key ou sender para enviar transação ao SafetyPlane")

    def place_proposal_hold(
        self,
        *,
        proposal_hash: bytes,
        reason_code: bytes,
        private_key: str | bytes | None = None,
        sender: str | None = None,
        tx_params: dict[str, Any] | None = None,
    ) -> bytes:
        """Envia transação `SafetyPlane.placeProposalHold(bytes32,bytes32)` e retorna o tx hash."""
        fn = self.contract.functions.placeProposalHold(proposal_hash, reason_code)
        return self._send_contract_tx(
            fn,
            private_key=private_key,
            sender=sender,
            tx_params=tx_params,
        )

    def approve_recovery_action(
        self,
        *,
        action_hash: bytes,
        private_key: str | bytes | None = None,
        sender: str | None = None,
        tx_params: dict[str, Any] | None = None,
    ) -> bytes:
        """Envia transação `SafetyPlane.approveRecoveryAction(bytes32)` e retorna o tx hash."""
        fn = self.contract.functions.approveRecoveryAction(action_hash)
        return self._send_contract_tx(
            fn,
            private_key=private_key,
            sender=sender,
            tx_params=tx_params,
        )

    def release_proposal_hold(
        self,
        *,
        proposal_hash: bytes,
        private_key: str | bytes | None = None,
        sender: str | None = None,
        tx_params: dict[str, Any] | None = None,
    ) -> bytes:
        """Envia transação `SafetyPlane.releaseProposalHold(bytes32)` e retorna o tx hash."""
        fn = self.contract.functions.releaseProposalHold(proposal_hash)
        return self._send_contract_tx(
            fn,
            private_key=private_key,
            sender=sender,
            tx_params=tx_params,
        )

    def disarm_circuit_breaker(
        self,
        *,
        private_key: str | bytes | None = None,
        sender: str | None = None,
        tx_params: dict[str, Any] | None = None,
    ) -> bytes:
        """Envia transação `SafetyPlane.disarmCircuitBreaker()` e retorna o tx hash."""
        fn = self.contract.functions.disarmCircuitBreaker()
        return self._send_contract_tx(
            fn,
            private_key=private_key,
            sender=sender,
            tx_params=tx_params,
        )


class SeamS6Client:
    """Adaptador `web3.py` S1 para `ISeamS6` (Camada L7 constitucional e estado `HOLD`)."""

    def __init__(self, w3: Web3, address: str) -> None:
        self.w3 = w3
        self.address = Web3.to_checksum_address(address)
        self.contract: Contract = w3.eth.contract(
            address=self.address,
            abi=load_abi("ISeamS6"),
        )

    def encode_evaluate_seam_s6(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
    ) -> str:
        """Codifica calldata para `ISeamS6.evaluateSeamS6(bytes32,bytes32,bytes32)`."""
        return str(
            self.contract.encode_abi(
                "evaluateSeamS6",
                args=[proposal_hash, model_id, signer_key],
            )
        )

    @staticmethod
    def decode_seam_s6_evaluation(raw: bytes | str) -> SeamS6Evaluation:
        """Decodifica retorno ABI `SeamS6Evaluation(bool allowed, bytes32 reasonCode, bytes32 constitutionalRoot, bytes32 quorumDigest)`."""
        data = _from_hex(raw)
        allowed, reason_code, constitutional_root, quorum_digest = abi_decode(
            ["bool", "bytes32", "bytes32", "bytes32"],
            data,
        )
        return SeamS6Evaluation(
            allowed=bool(allowed),
            reason_code=bytes(reason_code),
            constitutional_root=bytes(constitutional_root),
            quorum_digest=bytes(quorum_digest),
        )

    def evaluate_seam_s6(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
    ) -> SeamS6Evaluation:
        """Invoca `ISeamS6.evaluateSeamS6` em modo fail-closed (`REJECTED_SEAM_S6_UNAVAILABLE` em falha RPC)."""
        try:
            allowed, reason_code, constitutional_root, quorum_digest = (
                self.contract.functions.evaluateSeamS6(
                    proposal_hash,
                    model_id,
                    signer_key,
                ).call()
            )
        except Exception:
            return SeamS6Evaluation(
                allowed=False,
                reason_code=ReasonCodes.REJECTED_SEAM_S6_UNAVAILABLE,
            )
        return SeamS6Evaluation(
            allowed=bool(allowed),
            reason_code=bytes(reason_code),
            constitutional_root=bytes(constitutional_root),
            quorum_digest=bytes(quorum_digest),
        )

    def constitutional_root(self) -> bytes:
        """Retorna a raiz constitucional imutável ancorada em `ISeamS6.constitutionalRoot()`."""
        return bytes(self.contract.functions.constitutionalRoot().call())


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
        seam_s6_address: str | None = None,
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
        self.seam_s6: SeamS6Client | None = (
            SeamS6Client(w3, seam_s6_address)
            if seam_s6_address is not None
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

    def resolve_seam_s6(self) -> SeamS6Client:
        """Retorna o `SeamS6Client` configurado ou resolve `ActionGate.seamS6()`."""
        if self.seam_s6 is None:
            addr = str(self.contract.functions.seamS6().call())
            self.seam_s6 = SeamS6Client(self.w3, addr)
        return self.seam_s6

    def evaluate_seam_s6(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
    ) -> SeamS6Evaluation:
        """Invoca `ISeamS6.evaluateSeamS6` com fail-closed (`REJECTED_SEAM_S6_UNAVAILABLE`)."""
        try:
            s6 = self.resolve_seam_s6()
        except Exception:
            return SeamS6Evaluation(
                allowed=False,
                reason_code=ReasonCodes.REJECTED_SEAM_S6_UNAVAILABLE,
            )
        return s6.evaluate_seam_s6(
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

    def compute_request_v2_message_hash_local(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        capability_flags: int = 0,
        skill_id: bytes = b"\x00" * 32,
        skill_hash: bytes = b"\x00" * 32,
        action_type: ActionType = ActionType.CHAT,
        dapp_name: str = "",
        proof_scheme_id: bytes = b"\x00" * 32,
    ) -> bytes:
        return compute_request_v2_message_hash(
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            gate_version=self.gate_version,
            policy_id=self.policy_id,
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            capability_flags=capability_flags,
            skill_id=skill_id,
            skill_hash=skill_hash,
            action_type=action_type,
            dapp_name=dapp_name,
            proof_scheme_id=proof_scheme_id,
        )

    def sign_request_v2(
        self,
        *,
        private_key: str | bytes,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1,
        capability_flags: int = 0,
        skill_id: bytes = b"\x00" * 32,
        skill_hash: bytes = b"\x00" * 32,
        action_type: ActionType = ActionType.CHAT,
        dapp_name: str = "",
        proof_scheme_id: bytes = b"\x00" * 32,
        proof_envelope: bytes = b"",
        proof_public_inputs: tuple[bytes, ...] = (),
        tee_attestation: bytes = b"",
        dual_factor: tuple[
            tuple[int, int],
            tuple[tuple[int, int], tuple[int, int]],
            tuple[int, int],
            tuple[int, int],
            bytes,
        ] = ((0, 0), ((0, 0), (0, 0)), (0, 0), (0, 0), b""),
    ) -> SignedActionRequestV2:
        """Assina uma requisição S1 versionada (`executeRequestV2`) impondo `low-s` e `v ∈ {27, 28}`."""
        message_hash = self.compute_request_v2_message_hash_local(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            capability_flags=capability_flags,
            skill_id=skill_id,
            skill_hash=skill_hash,
            action_type=action_type,
            dapp_name=dapp_name,
            proof_scheme_id=proof_scheme_id,
        )
        signature, pubkey = sign_message_hash(private_key, message_hash)
        return SignedActionRequestV2(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            message_hash=message_hash,
            signature=signature,
            pubkey=pubkey,
            signature_scheme=signature_scheme,
            capability_flags=capability_flags,
            skill_id=skill_id,
            skill_hash=skill_hash,
            action_type=action_type,
            dapp_name=dapp_name,
            proof_scheme_id=proof_scheme_id,
            proof_envelope=proof_envelope,
            proof_public_inputs=proof_public_inputs,
            tee_attestation=tee_attestation,
            dual_factor=dual_factor,
        )

    def encode_execute_request_v2(self, request: SignedActionRequestV2) -> str:
        """Codifica calldata S1 para `ActionGate.executeRequestV2(ActionRequestV2)`."""
        fn = self.contract.functions.executeRequestV2(request.as_contract_tuple())
        return str(fn._encode_transaction_data())

    def execute_request_v2_call(self, request: SignedActionRequestV2) -> GateExecutionResult:
        """Executa `ActionGate.executeRequestV2(ActionRequestV2)` via `eth_call`."""
        approved, reason_code, receipt_hash, chat_seed, reply_hash, reply = (
            self.contract.functions.executeRequestV2(request.as_contract_tuple()).call()
        )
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
