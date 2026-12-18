"""Testes do caminho de portão S1/S2/S3 e conformidade de importação do agievm-client."""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from agievm_client import (
    ARBITRUM_SEPOLIA_CHAIN_ID,
    CAP_DUAL_FACTOR_BN254_TEE,
    CAP_SKILL_PIN,
    CAP_TYPED_ACTION,
    DEFAULT_GATE_VERSION,
    DEFAULT_POLICY_ID,
    SECP256K1_HALF_N,
    SECP256K1_N,
    ActionGateClient,
    ActionType,
    ChatAnswer,
    GateExecutionResult,
    ReasonCodes,
    SafetyPlaneClient,
    compute_message_hash,
    compute_receipt_hash,
    compute_receipt_hash_v2,
    compute_signer_key,
    compute_skill_bound_receipt_hash,
    compute_typed_receipt_hash,
    is_low_s_signature,
    load_abi,
    make_malleable_high_s_signature,
    normalize_low_s,
    pack_signature,
    sign_message_hash,
    unpack_signature,
    verify_ecdsa_signature,
    verify_pinned_abis,
)
from web3 import Web3

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PACKAGE_ROOT / "src" / "agievm_client"

SIGNER_PK = "0x" + f"{0xA11CE:064x}"
OTHER_PK = "0x" + f"{0xB0B:064x}"

GATE_ADDRESS = Web3.to_checksum_address("0x5FC8d32690cc91D4c39d9d3abcBD16989F875707")
MODEL_REGISTRY_ADDRESS = Web3.to_checksum_address("0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0")
# Front door Arbitrum Sepolia / endereço determinístico de modelo para testes.
MODEL_ADDRESS = Web3.to_checksum_address("0x3165ad0000000000000000000000000000000001")

MODEL_NAME = "chatevm-mock-v0"
MODEL_ID = bytes(Web3.keccak(text=MODEL_NAME))
PROPOSAL_HASH = bytes(Web3.keccak(text="proposal-stage0-001"))
PROMPT = b"verificar acao stage0"
DEFAULT_REPLY = b"resposta-stage0-ok"
SEED_SALT = bytes(Web3.keccak(text="agievm-stage0-seed-salt"))


@dataclass
class LocalGateSimulator:
    """Simulador restrito a `tests/` do pipeline `ActionGate.sol` para testes determinísticos.

    Impõe exatamente a ordem:
    `SafetyPlane.evaluateAction(proposalHash, modelId, signerKey) -> ECDSAVerifier.verify
    -> nonce monotônico -> ModelRegistry.resolve -> IChatModel.chat(bytes) -> ReceiptAnchored`.
    """

    chain_id: int
    gate_address: str
    gate_version: bytes = DEFAULT_GATE_VERSION
    policy_id: bytes = DEFAULT_POLICY_ID
    veto_all: bool = False
    vetoed_proposals: set[bytes] = field(default_factory=set)
    vetoed_models: set[bytes] = field(default_factory=set)
    vetoed_signers: set[bytes] = field(default_factory=set)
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
        self, proposal_hash: bytes, model_id: bytes, signer_key: bytes
    ) -> tuple[bool, bytes]:
        self.safety_plane_call_count += 1
        self.call_trace.append("safety_plane")
        if (
            self.veto_all
            or proposal_hash in self.vetoed_proposals
            or model_id in self.vetoed_models
            or signer_key in self.vetoed_signers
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
        signer_key = compute_signer_key(signature_scheme, pubkey)

        # 1. Plano de segurança (`SafetyPlane.evaluateAction`)
        allowed, safety_reason = self._evaluate_action(proposal_hash, model_id, signer_key)
        if not allowed:
            return self._rejected(safety_reason)

        # 2. Verificador criptográfico (`ECDSAVerifier`)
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
        if nonce <= self.last_nonce.get(signer_key, 0):
            return self._rejected(ReasonCodes.REJECTED_REPLAY_NONCE)

        # 4. Resolução de modelo (`ModelRegistry`)
        self.call_trace.append("model_registry")
        entry = self.models.get(model_id)
        if entry is None:
            return self._rejected(ReasonCodes.REJECTED_UNKNOWN_MODEL)
        _model_address, chat_fn = entry

        # 5. Execução de `IChatModel.chat(bytes)`
        self.last_nonce[signer_key] = nonce
        self.chat_call_count += 1
        self.call_trace.append("chat_execution")
        answer = chat_fn(prompt)

        # 6. Ancoragem de recibo (`ReceiptAnchored`)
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


def _mock_chat_model(prompt: bytes) -> ChatAnswer:
    seed = bytes(Web3.keccak(SEED_SALT + prompt))
    return ChatAnswer(read=prompt, reply=DEFAULT_REPLY, seed=seed)


def _build_simulator() -> LocalGateSimulator:
    sim = LocalGateSimulator(
        chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
        gate_address=GATE_ADDRESS,
        gate_version=DEFAULT_GATE_VERSION,
        policy_id=DEFAULT_POLICY_ID,
    )
    sim.register_model(MODEL_ID, MODEL_ADDRESS, _mock_chat_model)
    return sim


def _build_client() -> ActionGateClient:
    return ActionGateClient(
        Web3(),
        GATE_ADDRESS,
        chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
        gate_version=DEFAULT_GATE_VERSION,
        policy_id=DEFAULT_POLICY_ID,
    )


def test_pinned_abis_match_arkhe_chain_hashes() -> None:
    verified = verify_pinned_abis()
    expected_contracts = {
        "ActionGate",
        "AegisPolicyRegistry",
        "AgiN1GateFacade",
        "AutomataDcapQuoteAdapter",
        "Bls12381VerifierAdapter",
        "Bn254Groth16Adapter",
        "IChatModel",
        "IOpenACVerifier",
        "ISeamS6",
        "LeanIMTPlus",
        "MetacognitiveGate",
        "ModelRegistry",
        "PqStarkVerifierAdapter",
        "ProofSchemeRouter",
        "SafetyPlane",
        "SeamS6AxiomaticCore",
        "Uni7BridgeReceiver",
        "WavsSgxTeeVerifier",
    }
    assert set(verified.keys()) == expected_contracts
    assert not (SRC_ROOT / "abi" / "SafetyPlaneStub.json").exists()
    for juno_or_dcap in (
        "Uni7BridgeReceiver",
        "ProofSchemeRouter",
        "Bn254Groth16Adapter",
        "WavsSgxTeeVerifier",
        "ActionGate",
    ):
        assert len(load_abi(juno_or_dcap)) > 0


def test_ichatmodel_abi_matches_whitepaper_signature() -> None:
    abi = load_abi("IChatModel")
    functions = {entry["name"]: entry for entry in abi if entry.get("type") == "function"}
    assert set(functions.keys()) == {"chat", "replay", "card"}

    assert [i["type"] for i in functions["chat"]["inputs"]] == ["bytes"]
    assert [i["type"] for i in functions["replay"]["inputs"]] == ["bytes", "bytes32"]
    assert functions["card"]["inputs"] == []

    for fn_name in ("chat", "replay"):
        outputs = functions[fn_name]["outputs"]
        assert len(outputs) == 1
        assert outputs[0]["type"] == "tuple"
        assert outputs[0]["internalType"] == "struct IChatModel.Answer"
        assert [(c["name"], c["type"]) for c in outputs[0]["components"]] == [
            ("read", "bytes"),
            ("reply", "bytes"),
            ("seed", "bytes32"),
        ]

    # Confirma seletores canônicos de 4 bytes via web3.py
    contract = Web3().eth.contract(address=MODEL_ADDRESS, abi=abi)
    assert contract.encode_abi("chat", args=[PROMPT]).startswith(
        "0x" + Web3.keccak(text="chat(bytes)")[:4].hex()
    )
    assert contract.encode_abi("replay", args=[PROMPT, b"\x11" * 32]).startswith(
        "0x" + Web3.keccak(text="replay(bytes,bytes32)")[:4].hex()
    )
    assert contract.encode_abi("card", args=[]) == "0x" + Web3.keccak(text="card()")[:4].hex()


def test_s1_valid_signing_enforces_low_s_and_approves_chat() -> None:
    client = _build_client()
    sim = _build_simulator()

    request = client.sign_action(
        private_key=SIGNER_PK,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
    )
    assert len(request.signature) == 65
    assert is_low_s_signature(request.signature)
    r, s, v = unpack_signature(request.signature)
    assert 1 <= s <= SECP256K1_HALF_N
    assert v in (27, 28)

    # Normalização de assinatura high-s e v em {0, 1} deve recuperar a mesma assinatura low-s.
    high_s = SECP256K1_N - s
    flipped_v_01 = 1 if v == 27 else 0
    nr, ns, nv = normalize_low_s(r, high_s, flipped_v_01)
    assert (nr, ns, nv) == (r, s, v)

    result = sim.execute_action(
        proposal_hash=request.proposal_hash,
        model_id=request.model_id,
        nonce=request.nonce,
        prompt=request.prompt,
        signature=request.signature,
        pubkey=request.pubkey,
        signature_scheme=request.signature_scheme,
    )

    expected_seed = bytes(Web3.keccak(SEED_SALT + PROMPT))
    expected_reply_hash = bytes(Web3.keccak(DEFAULT_REPLY))
    expected_receipt_hash = compute_receipt_hash(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        chat_seed=expected_seed,
        reply_hash=expected_reply_hash,
        gate_version=DEFAULT_GATE_VERSION,
        policy_id=DEFAULT_POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )

    assert result.approved is True
    assert result.reason_code == ReasonCodes.APPROVED
    assert result.chat_seed == expected_seed
    assert result.reply_hash == expected_reply_hash
    assert result.receipt_hash == expected_receipt_hash
    assert result.reply == DEFAULT_REPLY
    assert sim.chat_call_count == 1
    assert sim.call_trace == [
        "safety_plane",
        "signature_verifier",
        "nonce_check",
        "model_registry",
        "chat_execution",
    ]


def test_s2_high_s_signature_rejected_without_calling_chat() -> None:
    client = _build_client()
    sim = _build_simulator()

    request = client.sign_action(
        private_key=SIGNER_PK,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
    )
    malleable_sig = make_malleable_high_s_signature(request.signature)
    assert not is_low_s_signature(malleable_sig)

    valid, reason = verify_ecdsa_signature(
        message_hash=request.message_hash,
        signature=malleable_sig,
        pubkey=request.pubkey,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )
    assert valid is False
    assert reason == ReasonCodes.REJECTED_INVALID_SIGNATURE

    res = sim.execute_action(
        proposal_hash=request.proposal_hash,
        model_id=request.model_id,
        nonce=request.nonce,
        prompt=request.prompt,
        signature=malleable_sig,
        pubkey=request.pubkey,
        signature_scheme=request.signature_scheme,
    )
    assert res.approved is False
    assert res.reason_code == ReasonCodes.REJECTED_INVALID_SIGNATURE
    assert res.receipt_hash == b"\x00" * 32
    assert sim.chat_call_count == 0
    assert len(sim.anchored_receipts) == 0


def test_s2_invalid_v_and_wrong_signer_rejected_without_calling_chat() -> None:
    client = _build_client()
    sim = _build_simulator()

    request = client.sign_action(
        private_key=SIGNER_PK,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
    )
    r, s, _v = unpack_signature(request.signature)
    bad_v_sig = pack_signature(r, s, 0, normalize=False)

    res_bad_v = sim.execute_action(
        proposal_hash=request.proposal_hash,
        model_id=request.model_id,
        nonce=1,
        prompt=request.prompt,
        signature=bad_v_sig,
        pubkey=request.pubkey,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )
    assert res_bad_v.approved is False
    assert res_bad_v.reason_code == ReasonCodes.REJECTED_INVALID_SIGNATURE
    assert sim.chat_call_count == 0

    wrong_sig, _other_pubkey = sign_message_hash(OTHER_PK, request.message_hash)
    res_wrong_signer = sim.execute_action(
        proposal_hash=request.proposal_hash,
        model_id=request.model_id,
        nonce=1,
        prompt=request.prompt,
        signature=wrong_sig,
        pubkey=request.pubkey,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )
    assert res_wrong_signer.approved is False
    assert res_wrong_signer.reason_code == ReasonCodes.REJECTED_INVALID_SIGNATURE
    assert sim.chat_call_count == 0


def test_s2_safety_plane_veto_ordering_never_calls_verifier_or_chat() -> None:
    client = _build_client()
    sim = _build_simulator()
    sim.vetoed_proposals.add(PROPOSAL_HASH)

    request = client.sign_action(
        private_key=SIGNER_PK,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
    )

    res = sim.execute_action(
        proposal_hash=request.proposal_hash,
        model_id=request.model_id,
        nonce=request.nonce,
        prompt=request.prompt,
        signature=request.signature,
        pubkey=request.pubkey,
        signature_scheme=request.signature_scheme,
    )

    assert res.approved is False
    assert res.reason_code == ReasonCodes.REJECTED_SAFETY_PLANE
    assert res.receipt_hash == b"\x00" * 32
    # Garante ordem estrita: safety plane -> gate -> execução
    assert sim.call_trace == ["safety_plane"]
    assert sim.safety_plane_call_count == 1
    assert sim.verifier_call_count == 0
    assert sim.chat_call_count == 0
    assert len(sim.anchored_receipts) == 0


def test_s2_unsupported_scheme_and_replay_nonce_never_call_chat() -> None:
    client = _build_client()
    sim = _build_simulator()

    # Esquema ED25519 não suportado no Stage 0
    res_scheme = sim.execute_action(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
        signature=b"\xde\xad\xbe\xef",
        pubkey=b"\x12\x34",
        signature_scheme=ReasonCodes.SCHEME_ED25519,
    )
    assert res_scheme.approved is False
    assert res_scheme.reason_code == ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME
    assert sim.chat_call_count == 0

    # Nonce válido aprova na primeira execução e rejeita na repetição
    request = client.sign_action(
        private_key=SIGNER_PK,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
    )
    first = sim.execute_action(
        proposal_hash=request.proposal_hash,
        model_id=request.model_id,
        nonce=1,
        prompt=request.prompt,
        signature=request.signature,
        pubkey=request.pubkey,
        signature_scheme=request.signature_scheme,
    )
    assert first.approved is True
    assert sim.chat_call_count == 1

    sim.reset_trace()
    replay = sim.execute_action(
        proposal_hash=request.proposal_hash,
        model_id=request.model_id,
        nonce=1,
        prompt=request.prompt,
        signature=request.signature,
        pubkey=request.pubkey,
        signature_scheme=request.signature_scheme,
    )
    assert replay.approved is False
    assert replay.reason_code == ReasonCodes.REJECTED_REPLAY_NONCE
    assert sim.chat_call_count == 0


def test_action_gate_abi_preserves_stage0_selector() -> None:
    # Preserva compatibilidade do seletor Stage 0 de 7 argumentos em ActionGateClient.
    client = _build_client()
    request = client.sign_action(
        private_key=SIGNER_PK,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
    )
    encoded = client.encode_execute_action(request)
    expected_selector = (
        "0x"
        + Web3.keccak(text="executeAction(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32)")[
            :4
        ].hex()
    )
    assert encoded.startswith(expected_selector)


def _collect_imported_modules(file_path: Path) -> list[str]:
    tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
    return imports


def test_action_gate_abi_exposes_only_stage0_and_v2_entrypoints() -> None:
    abi = load_abi("ActionGate")
    execute_functions = sorted(
        (entry["name"], len(entry.get("inputs", [])))
        for entry in abi
        if entry.get("type") == "function" and entry.get("name", "").startswith("execute")
    )
    assert execute_functions == [
        ("executeAction", 7),
        ("executeActionWithIdentity", 8),
        ("executeRequestV2", 1),
        ("executeRequestV2WithIdentity", 2),
    ]

    events = {entry["name"]: entry for entry in abi if entry.get("type") == "event"}
    assert "ReceiptAnchored" in events
    assert "ActionReceiptV2Anchored" in events
    v2_event_fields = [inp["name"] for inp in events["ActionReceiptV2Anchored"]["inputs"]]
    assert v2_event_fields == [
        "receiptHash",
        "proposalHash",
        "modelId",
        "nonce",
        "chatSeed",
        "replyHash",
        "gateVersion",
        "policyId",
        "signatureScheme",
        "capabilityFlags",
        "actionType",
        "dappName",
        "skillId",
        "skillHash",
        "proofSchemeId",
        "proofDigest",
        "constitutionalRoot",
        "quorumDigest",
    ]


def test_agievm_client_has_zero_arkhe_imports_ast() -> None:
    assert not (PACKAGE_ROOT / "scripts" / "verify_receipt.py").exists()
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        pkg_imports = _collect_imported_modules(py_file)
        pkg_forbidden = [mod for mod in pkg_imports if mod.startswith("arkhe")]
        assert pkg_forbidden == [], (
            f"Importações proibidas 'arkhe*' encontradas em {py_file.name}: {pkg_forbidden}"
        )


class _FakeSafetyPlaneStubContract:
    """Fake de contrato compatível com `SafetyPlaneStub.isActionAllowed(bytes32,bytes32)`."""

    def __init__(self, *, vetoed_proposals: set[bytes] | None = None) -> None:
        self.vetoed_proposals = vetoed_proposals or set()

    def evaluate(
        self, proposal_hash: bytes, model_id: bytes, signer_key: bytes
    ) -> tuple[bool, bytes]:
        _ = (model_id, signer_key)
        if proposal_hash in self.vetoed_proposals:
            return False, ReasonCodes.REJECTED_SAFETY_PLANE
        return True, ReasonCodes.APPROVED


class _RealSafetyPlaneContract:
    """Contrato espelho fiel de `SafetyPlane.evaluateAction(bytes32,bytes32,bytes32)` (Stage 3)."""

    def __init__(
        self,
        *,
        vetoed_proposals: set[bytes] | None = None,
        signed_vetos: set[bytes] | None = None,
        unavailable: bool = False,
    ) -> None:
        self.vetoed_proposals = vetoed_proposals or set()
        self.signed_vetos = signed_vetos or set()
        self.unavailable = unavailable
        self.abi = load_abi("SafetyPlane")

    def evaluate(
        self, proposal_hash: bytes, model_id: bytes, signer_key: bytes
    ) -> tuple[bool, bytes]:
        assert len(proposal_hash) == 32 and len(model_id) == 32 and len(signer_key) == 32
        if self.unavailable:
            return False, ReasonCodes.REJECTED_INDETERMINATE
        if proposal_hash in self.signed_vetos:
            return False, ReasonCodes.SAFETY_VETO
        if proposal_hash in self.vetoed_proposals:
            return False, ReasonCodes.REJECTED_SAFETY_PLANE
        return True, ReasonCodes.APPROVED


@pytest.mark.parametrize("impl_kind", ["fake_stub", "real_safety_plane"])
def test_safety_plane_contract_parity_fake_and_real(impl_kind: str) -> None:
    """Teste de contrato parametrizado (passo 3a) contra fake SafetyPlaneStub e SafetyPlane real."""
    vetoed = {bytes(Web3.keccak(text="vetoed-proposal"))}
    plane: Any = (
        _FakeSafetyPlaneStubContract(vetoed_proposals=vetoed)
        if impl_kind == "fake_stub"
        else _RealSafetyPlaneContract(vetoed_proposals=vetoed)
    )
    signer_key = compute_signer_key(ReasonCodes.SCHEME_ECDSA_SECP256K1, b"\x11" * 20)

    allowed, reason = plane.evaluate(PROPOSAL_HASH, MODEL_ID, signer_key)
    assert allowed is True
    assert reason == ReasonCodes.APPROVED

    veto_proposal = next(iter(vetoed))
    allowed_veto, reason_veto = plane.evaluate(veto_proposal, MODEL_ID, signer_key)
    assert allowed_veto is False
    assert reason_veto == ReasonCodes.REJECTED_SAFETY_PLANE

    if impl_kind == "real_safety_plane":
        # Confirma que a ABI canônica SafetyPlane expõe evaluateAction(bytes32,bytes32,bytes32).
        fn_map = {e["name"]: e for e in plane.abi if e.get("type") == "function"}
        assert "evaluateAction" in fn_map
        assert [i["type"] for i in fn_map["evaluateAction"]["inputs"]] == [
            "bytes32",
            "bytes32",
            "bytes32",
        ]
        assert [o["type"] for o in fn_map["evaluateAction"]["outputs"]] == ["bool", "bytes32"]
        # Fail-closed em indisponibilidade e veto assinado não sobreponível.
        indet_plane = _RealSafetyPlaneContract(unavailable=True)
        assert indet_plane.evaluate(PROPOSAL_HASH, MODEL_ID, signer_key) == (
            False,
            ReasonCodes.REJECTED_INDETERMINATE,
        )
        signed_veto_plane = _RealSafetyPlaneContract(signed_vetos={PROPOSAL_HASH})
        assert signed_veto_plane.evaluate(PROPOSAL_HASH, MODEL_ID, signer_key) == (
            False,
            ReasonCodes.SAFETY_VETO,
        )


def test_seam_action_gate_client_stage3_abi_bindings() -> None:
    """Teste de costura (passo 3b) garantindo bindings ABI Stage 3 no ActionGateClient."""
    client = _build_client()
    safety_abi = load_abi("SafetyPlane")
    safety_contract = Web3().eth.contract(
        address=Web3.to_checksum_address("0x5FbDB2315678afecb367f032d93F642f64180aa3"),
        abi=safety_abi,
    )
    signer_key = compute_signer_key(ReasonCodes.SCHEME_ECDSA_SECP256K1, b"\x11" * 20)
    eval_cd = safety_contract.encode_abi(
        "evaluateAction", args=[PROPOSAL_HASH, MODEL_ID, signer_key]
    )
    assert eval_cd.startswith(
        "0x" + Web3.keccak(text="evaluateAction(bytes32,bytes32,bytes32)")[:4].hex()
    )

    # Entrypoint Stage 0 (7 argumentos) e entrypoint consolidado V2 presentes no ActionGate ABI
    stage0_fn = client.contract.get_function_by_signature(
        "executeAction(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32)"
    )
    assert stage0_fn is not None

    v2_fn = client.contract.get_function_by_name("executeRequestV2")
    assert v2_fn is not None
    v2_msg_hash_fn = client.contract.get_function_by_name("computeRequestV2MessageHash")
    assert v2_msg_hash_fn is not None


def test_stage3_s1_skill_bound_typed_and_safety_plane_client() -> None:
    """Valida assinatura S1 e codificação ABI V2 (`executeRequestV2`) e SafetyPlane.evaluateAction."""
    safety_addr = Web3.to_checksum_address("0x5FbDB2315678afecb367f032d93F642f64180aa3")
    client = ActionGateClient(
        Web3(),
        GATE_ADDRESS,
        chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
        gate_version=DEFAULT_GATE_VERSION,
        policy_id=DEFAULT_POLICY_ID,
        safety_plane_address=safety_addr,
    )
    skill_id = bytes(Web3.keccak(text="skill-swap-v1"))
    skill_hash = bytes(Web3.keccak(text="sha256-skill-bundle-v1"))
    proof_scheme_id = bytes(Web3.keccak(text="PROOF_SCHEME_BN254_GROTH16_TEE_V1"))
    proof_digest = bytes(Web3.keccak(text="dual-factor-proof-digest-v1"))

    # Requisição V2 consolidada combinando CAP_SKILL_PIN | CAP_TYPED_ACTION | CAP_DUAL_FACTOR_BN254_TEE
    v2_flags = CAP_SKILL_PIN | CAP_TYPED_ACTION | CAP_DUAL_FACTOR_BN254_TEE
    v2_req = client.sign_request_v2(
        private_key=SIGNER_PK,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=42,
        prompt=PROMPT,
        capability_flags=v2_flags,
        skill_id=skill_id,
        skill_hash=skill_hash,
        action_type=ActionType.TOOL_CALL,
        dapp_name="arkhe-dex",
        proof_scheme_id=proof_scheme_id,
    )
    assert is_low_s_signature(v2_req.signature)
    v2_cd = client.encode_execute_request_v2(v2_req)
    assert v2_cd.startswith("0x") and len(v2_cd) > 10

    v2_receipt_hash = compute_receipt_hash_v2(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=42,
        chat_seed=SEED_SALT,
        reply_hash=bytes(Web3.keccak(DEFAULT_REPLY)),
        gate_version=DEFAULT_GATE_VERSION,
        policy_id=DEFAULT_POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        capability_flags=v2_flags,
        action_type=ActionType.TOOL_CALL,
        dapp_name="arkhe-dex",
        skill_id=skill_id,
        skill_hash=skill_hash,
        proof_scheme_id=proof_scheme_id,
        proof_digest=proof_digest,
    )
    assert len(v2_receipt_hash) == 32

    # Helpers legados de hash continuam determinísticos
    skill_receipt_hash = compute_skill_bound_receipt_hash(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=42,
        chat_seed=SEED_SALT,
        reply_hash=bytes(Web3.keccak(DEFAULT_REPLY)),
        gate_version=DEFAULT_GATE_VERSION,
        policy_id=DEFAULT_POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        skill_id=skill_id,
        skill_hash=skill_hash,
    )
    assert len(skill_receipt_hash) == 32

    typed_receipt_hash = compute_typed_receipt_hash(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=43,
        chat_seed=SEED_SALT,
        reply_hash=bytes(Web3.keccak(DEFAULT_REPLY)),
        gate_version=DEFAULT_GATE_VERSION,
        policy_id=DEFAULT_POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        action_type=ActionType.TOOL_CALL,
        dapp_name="arkhe-dex",
        skill_hash=skill_hash,
    )
    assert len(typed_receipt_hash) == 32

    # SafetyPlaneClient.evaluateAction fail-closed sem provider RPC conectado
    signer_key = compute_signer_key(v2_req.signature_scheme, v2_req.pubkey)
    plane = SafetyPlaneClient(Web3(), safety_addr)
    assert plane.encode_evaluate_action(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        signer_key=signer_key,
    ).startswith("0x" + Web3.keccak(text="evaluateAction(bytes32,bytes32,bytes32)")[:4].hex())
    eval_res = client.evaluate_safety_action(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        signer_key=signer_key,
    )
    assert eval_res.allowed is False
    assert eval_res.reason_code == ReasonCodes.REJECTED_INDETERMINATE


def test_agievm_client_decodes_seam_s6_hold_and_quorum() -> None:
    """Valida decodificação de `WARDEN_HOLD`, `constitutionalRoot` e `quorumDigest` no Seam S6."""
    from agievm_client import (
        CANONICAL_CONSTITUTIONAL_ROOT,
        SeamS6Client,
        SeamS6Evaluation,
        SeamS6Verdict,
    )
    from eth_abi import encode as abi_encode

    seam_s6_addr = Web3.to_checksum_address(
        "0x00000000000000000000000000000000000000s6".replace("s", "5")
    )
    quorum_digest = bytes(Web3.keccak(text="quorum-l7-camada0-v1"))
    signer_key = compute_signer_key(ReasonCodes.SCHEME_ECDSA_SECP256K1, b"\x11" * 20)

    # 1. Codificação de calldata ISeamS6.evaluateSeamS6(bytes32,bytes32,bytes32)
    s6_client = SeamS6Client(Web3(), seam_s6_addr)
    calldata = s6_client.encode_evaluate_seam_s6(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        signer_key=signer_key,
    )
    expected_selector = "0x" + Web3.keccak(text="evaluateSeamS6(bytes32,bytes32,bytes32)")[:4].hex()
    assert calldata.startswith(expected_selector)

    # 2. Decodificação de retorno ABI em estado HOLD (WARDEN_HOLD + raiz + quorum)
    raw_hold = abi_encode(
        ["bool", "bytes32", "bytes32", "bytes32"],
        [
            False,
            ReasonCodes.WARDEN_HOLD,
            CANONICAL_CONSTITUTIONAL_ROOT,
            quorum_digest,
        ],
    )
    decoded_hold = s6_client.decode_seam_s6_evaluation(raw_hold)
    assert isinstance(decoded_hold, SeamS6Evaluation)
    assert decoded_hold.verdict == SeamS6Verdict.HOLD
    assert decoded_hold.is_allowed is False
    assert decoded_hold.is_hold is True
    assert decoded_hold.reason_code == ReasonCodes.WARDEN_HOLD
    assert decoded_hold.constitutional_root == CANONICAL_CONSTITUTIONAL_ROOT
    assert decoded_hold.quorum_digest == quorum_digest

    # 3. Decodificação de retorno ABI em estado ALLOW com quórum ancorado
    raw_allow = abi_encode(
        ["bool", "bytes32", "bytes32", "bytes32"],
        [
            True,
            ReasonCodes.APPROVED,
            CANONICAL_CONSTITUTIONAL_ROOT,
            quorum_digest,
        ],
    )
    decoded_allow = s6_client.decode_seam_s6_evaluation(raw_allow)
    assert decoded_allow.verdict == SeamS6Verdict.ALLOW
    assert decoded_allow.is_allowed is True
    assert decoded_allow.is_hold is False
    assert decoded_allow.reason_code == ReasonCodes.APPROVED
    assert decoded_allow.constitutional_root == CANONICAL_CONSTITUTIONAL_ROOT
    assert decoded_allow.quorum_digest == quorum_digest

    # 4. Fail-closed quando o contrato Seam S6 não está acessível via RPC
    gate_client = ActionGateClient(
        Web3(),
        GATE_ADDRESS,
        chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
        gate_version=DEFAULT_GATE_VERSION,
        policy_id=DEFAULT_POLICY_ID,
        seam_s6_address=seam_s6_addr,
    )
    unavailable = gate_client.evaluate_seam_s6(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        signer_key=signer_key,
    )
    assert unavailable.verdict == SeamS6Verdict.REJECT
    assert unavailable.is_allowed is False
    assert unavailable.reason_code == ReasonCodes.REJECTED_SEAM_S6_UNAVAILABLE

    # 5. Hash V2 ancorando constitutional_root e quorum_digest difere do hash sem S6
    base_hash = compute_receipt_hash_v2(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=77,
        chat_seed=SEED_SALT,
        reply_hash=bytes(Web3.keccak(DEFAULT_REPLY)),
        gate_version=DEFAULT_GATE_VERSION,
        policy_id=DEFAULT_POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )
    anchored_hash = compute_receipt_hash_v2(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=77,
        chat_seed=SEED_SALT,
        reply_hash=bytes(Web3.keccak(DEFAULT_REPLY)),
        gate_version=DEFAULT_GATE_VERSION,
        policy_id=DEFAULT_POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        constitutional_root=CANONICAL_CONSTITUTIONAL_ROOT,
        quorum_digest=quorum_digest,
    )
    assert len(anchored_hash) == 32
    assert anchored_hash != base_hash


def test_agievm_client_cli_and_typed_safety_plane_errors(tmp_path: Path) -> None:
    """Teste de integração do consumidor: `decode_reason_code`, exceções tipadas, `SafetyEvaluation` e CLI `agievm-client`."""
    import json
    import shutil
    import socket
    import subprocess
    import sys
    import tomllib

    from agievm_client import (
        AgievmClientError,
        AgievmContractError,
        AgievmRpcError,
        SafetyEvaluation,
        decode_reason_code,
    )

    # 1. Valida registro [project.scripts] em pyproject.toml
    pyproject_data = tomllib.loads((PACKAGE_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    scripts = pyproject_data.get("project", {}).get("scripts", {})
    assert scripts.get("agievm-client") == "agievm_client.cli:main"

    # 2. decode_reason_code decodifica todos os ReasonCodes (bytes e hex) e trata desconhecidos/inválidos
    for attr_name, value in vars(ReasonCodes).items():
        if not attr_name.startswith("_") and isinstance(value, bytes):
            assert decode_reason_code(value) == attr_name
            assert decode_reason_code("0x" + value.hex()) == attr_name

    unknown_hash = bytes(Web3.keccak(text="CUSTOM_FUTURE_REASON_CODE"))
    assert decode_reason_code(unknown_hash) == f"UNKNOWN(0x{unknown_hash.hex()})"
    with pytest.raises(ValueError):
        decode_reason_code("0x1234")

    # 3. Hierarquia de exceções tipadas
    assert issubclass(AgievmRpcError, AgievmClientError)
    assert issubclass(AgievmContractError, AgievmClientError)

    # 4. SafetyPlaneClient e ActionGateClient: fail-closed por padrão com error_code/error_detail,
    #    e AgievmRpcError explícito quando raise_on_rpc_error=True
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]

    unreachable_w3 = Web3(
        Web3.HTTPProvider(f"http://127.0.0.1:{closed_port}", request_kwargs={"timeout": 1.0})
    )
    safety_addr = Web3.to_checksum_address("0x5FbDB2315678afecb367f032d93F642f64180aa3")
    signer_key = compute_signer_key(ReasonCodes.SCHEME_ECDSA_SECP256K1, b"\x11" * 20)

    plane = SafetyPlaneClient(unreachable_w3, safety_addr)
    fail_closed = plane.evaluate_action(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        signer_key=signer_key,
    )
    assert isinstance(fail_closed, SafetyEvaluation)
    assert fail_closed.allowed is False
    assert fail_closed.reason_code == ReasonCodes.REJECTED_INDETERMINATE
    assert fail_closed.reason_name == "REJECTED_INDETERMINATE"
    assert fail_closed.error_code is not None
    assert fail_closed.error_detail is not None

    with pytest.raises(AgievmRpcError) as exc_info:
        plane.evaluate_action(
            proposal_hash=PROPOSAL_HASH,
            model_id=MODEL_ID,
            signer_key=signer_key,
            raise_on_rpc_error=True,
        )
    assert exc_info.value.error_code == fail_closed.error_code
    assert exc_info.value.detail

    gate_client = ActionGateClient(
        unreachable_w3,
        GATE_ADDRESS,
        chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
        safety_plane_address=safety_addr,
    )
    gate_fail_closed = gate_client.evaluate_safety_action(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        signer_key=signer_key,
    )
    assert gate_fail_closed.allowed is False
    assert gate_fail_closed.reason_code == ReasonCodes.REJECTED_INDETERMINATE
    assert gate_fail_closed.reason_name == "REJECTED_INDETERMINATE"
    assert gate_fail_closed.error_code is not None

    with pytest.raises(AgievmRpcError):
        gate_client.evaluate_safety_action(
            proposal_hash=PROPOSAL_HASH,
            model_id=MODEL_ID,
            signer_key=signer_key,
            raise_on_rpc_error=True,
        )

    # 5. CLI agievm-client: decode-reason e evaluate-safety com erros JSON estruturados
    installed_bin = Path(sys.executable).parent / "agievm-client"
    if not installed_bin.exists():
        found = shutil.which("agievm-client")
        if found:
            installed_bin = Path(found)
    cli_cmd = (
        [str(installed_bin)]
        if installed_bin.exists()
        else [sys.executable, "-m", "agievm_client.cli"]
    )

    decode_ok = subprocess.run(
        [*cli_cmd, "decode-reason", "0x" + ReasonCodes.SAFETY_VETO.hex()],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert decode_ok.returncode == 0, decode_ok.stderr
    decode_out = json.loads(decode_ok.stdout)
    assert decode_out["reason_name"] == "SAFETY_VETO"
    assert decode_out["known"] is True

    decode_bad = subprocess.run(
        [*cli_cmd, "decode-reason", "not-hex"],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert decode_bad.returncode == 2
    decode_bad_err = json.loads(decode_bad.stderr)
    assert decode_bad_err["ok"] is False
    assert decode_bad_err["error_code"] == "CLI_USAGE_ERROR"

    eval_rpc_err = subprocess.run(
        [
            *cli_cmd,
            "evaluate-safety",
            "--rpc-url",
            f"http://127.0.0.1:{closed_port}",
            "--safety-plane",
            safety_addr,
            "--proposal-hash",
            "0x" + PROPOSAL_HASH.hex(),
            "--model-id",
            "0x" + MODEL_ID.hex(),
            "--signer-key",
            "0x" + signer_key.hex(),
            "--timeout",
            "1.0",
        ],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert eval_rpc_err.returncode == 4
    eval_err_payload = json.loads(eval_rpc_err.stderr)
    assert eval_err_payload["allowed"] is False
    assert eval_err_payload["reason_name"] == "REJECTED_INDETERMINATE"
    assert eval_err_payload["error_code"] == "RPC_TRANSPORT_ERROR"
