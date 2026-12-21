"""Dublês de teste determinísticos S1/S2/S3 (exclusivos para a suíte de testes)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from agievm_client import (
    DEFAULT_GATE_VERSION,
    DEFAULT_POLICY_ID,
    ChatAnswer,
    GateExecutionResult,
    ReasonCodes,
    compute_message_hash,
    compute_receipt_hash,
    compute_signer_key,
    verify_ecdsa_signature,
)
from web3 import Web3


@dataclass
class LocalGateSimulator:
    """Simulador determinístico do pipeline `ActionGate.sol` para testes S1/S2/S3.

    Impõe exatamente a ordem fail-closed:
    `SafetyPlane.evaluateAction -> ECDSAVerifier.verify -> nonce monotônico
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

    def _evaluate_action(
        self, proposal_hash: bytes, model_id: bytes, _signer_key: bytes
    ) -> tuple[bool, bytes]:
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
        policy_epoch: int = 0,
    ) -> GateExecutionResult:
        signer_key = compute_signer_key(signature_scheme, pubkey)

        # 1. Plano de segurança (SafetyPlane.evaluateAction)
        allowed, safety_reason = self._evaluate_action(proposal_hash, model_id, signer_key)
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
            policy_epoch=policy_epoch,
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
