"""Testes do caminho de portão S1/S2/S3 e conformidade de importação do agievm-client."""

from __future__ import annotations

import ast
import http.server
import json
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Self

from agievm_client import (
    ARBITRUM_SEPOLIA_CHAIN_ID,
    DEFAULT_GATE_VERSION,
    DEFAULT_POLICY_ID,
    SECP256K1_HALF_N,
    SECP256K1_N,
    ActionGateClient,
    ChatAnswer,
    LocalGateSimulator,
    ReasonCodes,
    compute_receipt_hash,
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
from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from web3 import Web3

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
VERIFY_RECEIPT_SCRIPT = PACKAGE_ROOT / "scripts" / "verify_receipt.py"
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


class _MockArbitrumSepoliaRPC:
    """Servidor JSON-RPC HTTP local simulando `IChatModel.replay` e `ModelRegistry.resolve`."""

    REPLAY_SELECTOR = bytes(Web3.keccak(text="replay(bytes,bytes32)"))[:4]
    RESOLVE_SELECTOR = bytes(Web3.keccak(text="resolve(bytes32)"))[:4]

    def __init__(self, *, reply_override: bytes | None = None) -> None:
        self.reply_override = reply_override
        self.replay_calls: list[tuple[bytes, bytes]] = []
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str = ""

    def _handle_eth_call(self, call_obj: dict[str, Any]) -> str:
        to_addr = Web3.to_checksum_address(call_obj["to"])
        data_hex = call_obj.get("data") or call_obj.get("input") or "0x"
        calldata = bytes.fromhex(data_hex.removeprefix("0x"))
        selector = calldata[:4]
        payload = calldata[4:]

        if to_addr == MODEL_REGISTRY_ADDRESS and selector == self.RESOLVE_SELECTOR:
            (requested_model_id,) = abi_decode(["bytes32"], payload)
            resolved = MODEL_ADDRESS if requested_model_id == MODEL_ID else "0x" + "00" * 20
            return "0x" + abi_encode(["address"], [resolved]).hex()

        if to_addr == MODEL_ADDRESS and selector == self.REPLAY_SELECTOR:
            prompt, seed = abi_decode(["bytes", "bytes32"], payload)
            self.replay_calls.append((bytes(prompt), bytes(seed)))
            reply = self.reply_override if self.reply_override is not None else DEFAULT_REPLY
            encoded = abi_encode(
                ["(bytes,bytes,bytes32)"],
                [(bytes(prompt), reply, bytes(seed))],
            )
            return "0x" + encoded.hex()

        raise ValueError(
            f"Chamada eth_call não suportada: to={to_addr}, selector=0x{selector.hex()}"
        )

    def __enter__(self) -> Self:
        rpc = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                method = req.get("method")
                req_id = req.get("id", 1)

                try:
                    if method == "eth_chainId":
                        result = hex(ARBITRUM_SEPOLIA_CHAIN_ID)
                    elif method == "eth_call":
                        result = rpc._handle_eth_call(req["params"][0])
                    else:
                        raise ValueError(f"Método RPC não suportado: {method}")
                    body = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}).encode(
                        "utf-8"
                    )
                except (KeyError, TypeError, ValueError) as exc:
                    body = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32000, "message": str(exc)},
                        }
                    ).encode("utf-8")

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


def test_pinned_abis_match_arkhe_chain_hashes() -> None:
    verified = verify_pinned_abis()
    expected_contracts = {
        "IChatModel",
        "MockChatModel",
        "ISignatureVerifier",
        "ECDSAVerifier",
        "SafetyPlaneStub",
        "ModelRegistry",
        "ActionGate",
    }
    assert set(verified.keys()) == expected_contracts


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


def test_s3_verify_receipt_cli_rederives_seed_model_id_and_checks_replay(
    tmp_path: Path,
) -> None:
    client = _build_client()
    sim = _build_simulator()

    request = client.sign_action(
        private_key=SIGNER_PK,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
    )
    result = sim.execute_action(
        proposal_hash=request.proposal_hash,
        model_id=request.model_id,
        nonce=request.nonce,
        prompt=request.prompt,
        signature=request.signature,
        pubkey=request.pubkey,
        signature_scheme=request.signature_scheme,
    )
    receipt = client.build_receipt(
        request=request,
        result=result,
        model_address=MODEL_ADDRESS,
        model_name=MODEL_NAME,
        seed_salt=SEED_SALT,
        model_registry_address=MODEL_REGISTRY_ADDRESS,
    )

    receipt_path = tmp_path / "stage0_receipt.json"
    receipt_path.write_text(json.dumps(receipt.to_dict(), indent=2), encoding="utf-8")

    with _MockArbitrumSepoliaRPC() as rpc:
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_RECEIPT_SCRIPT),
                "--receipt",
                str(receipt_path),
                "--rpc-url",
                rpc.url,
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        parsed = json.loads(proc.stdout)
        assert parsed["valid"] is True
        assert parsed["model_id"] == "0x" + MODEL_ID.hex()
        assert parsed["chat_seed"] == "0x" + result.chat_seed.hex()
        assert parsed["receipt_hash"] == "0x" + result.receipt_hash.hex()
        assert len(rpc.replay_calls) == 1
        assert rpc.replay_calls[0] == (PROMPT, result.chat_seed)

        # Recibo adulterado em chat_seed deve falhar com código de saída diferente de zero
        tampered = receipt.to_dict()
        tampered["chat_seed"] = "0x" + ("ff" * 32)
        tampered_path = tmp_path / "tampered_receipt.json"
        tampered_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")

        bad_proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_RECEIPT_SCRIPT),
                "--receipt",
                str(tampered_path),
                "--rpc-url",
                rpc.url,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad_proc.returncode != 0

    # Divergência na resposta on-chain de replay() também deve falhar
    with _MockArbitrumSepoliaRPC(reply_override=b"resposta-adulterada") as bad_rpc:
        mismatch_proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_RECEIPT_SCRIPT),
                "--receipt",
                str(receipt_path),
                "--rpc-url",
                bad_rpc.url,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert mismatch_proc.returncode != 0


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
    assert execute_functions == [("executeAction", 7), ("executeRequestV2", 1)]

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
    ]


def test_s3_verify_receipt_cli_supports_v2_typed_receipts_and_detects_tampering(
    tmp_path: Path,
) -> None:
    client = _build_client()
    sim = _build_simulator()

    request = client.sign_action(
        private_key=SIGNER_PK,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
    )
    result = sim.execute_action(
        proposal_hash=request.proposal_hash,
        model_id=request.model_id,
        nonce=request.nonce,
        prompt=request.prompt,
        signature=request.signature,
        pubkey=request.pubkey,
        signature_scheme=request.signature_scheme,
    )
    base_receipt = client.build_receipt(
        request=request,
        result=result,
        model_address=MODEL_ADDRESS,
        model_name=MODEL_NAME,
        seed_salt=SEED_SALT,
        model_registry_address=MODEL_REGISTRY_ADDRESS,
    ).to_dict()

    capability_flags = (1 << 0) | (1 << 1) | (1 << 3)
    action_type = 1
    dapp_name = "juno.swap.v1"
    dapp_name_hash = bytes(Web3.keccak(text=dapp_name))
    skill_id = bytes(Web3.keccak(text="juno.swap.v1"))
    skill_hash = bytes(Web3.keccak(text="skill-manifest-v1"))
    proof_scheme_id = bytes(Web3.keccak(text="PROOF_SCHEME_BN254_GROTH16_TEE_V1"))
    proof_digest = bytes(Web3.keccak(text="dual-factor-proof-digest-v1"))

    v2_receipt_hash = bytes(
        Web3.keccak(
            abi_encode(
                [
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
                ],
                [
                    PROPOSAL_HASH,
                    MODEL_ID,
                    1,
                    result.chat_seed,
                    result.reply_hash,
                    DEFAULT_GATE_VERSION,
                    DEFAULT_POLICY_ID,
                    request.signature_scheme,
                    capability_flags,
                    action_type,
                    dapp_name_hash,
                    skill_id,
                    skill_hash,
                    proof_scheme_id,
                    proof_digest,
                ],
            )
        )
    )

    v2_receipt = {
        **base_receipt,
        "receipt_version": 2,
        "capability_flags": capability_flags,
        "action_type": action_type,
        "dapp_name": dapp_name,
        "skill_id": "0x" + skill_id.hex(),
        "skill_hash": "0x" + skill_hash.hex(),
        "proof_scheme_id": "0x" + proof_scheme_id.hex(),
        "proof_digest": "0x" + proof_digest.hex(),
        "receipt_hash": "0x" + v2_receipt_hash.hex(),
    }

    v2_path = tmp_path / "v2_receipt.json"
    v2_path.write_text(json.dumps(v2_receipt, indent=2), encoding="utf-8")

    with _MockArbitrumSepoliaRPC() as rpc:
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_RECEIPT_SCRIPT),
                "--receipt",
                str(v2_path),
                "--rpc-url",
                rpc.url,
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        parsed = json.loads(proc.stdout)
        assert parsed["valid"] is True
        assert parsed["receipt_version"] == 2
        assert parsed["capability_flags"] == capability_flags
        assert parsed["receipt_hash"] == "0x" + v2_receipt_hash.hex()

        # Adulteração em campo específico do recibo V2 (proof_digest) deve falhar fechado.
        tampered_v2 = dict(v2_receipt)
        tampered_v2["proof_digest"] = "0x" + ("ee" * 32)
        tampered_v2_path = tmp_path / "tampered_v2_receipt.json"
        tampered_v2_path.write_text(json.dumps(tampered_v2, indent=2), encoding="utf-8")

        bad_proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_RECEIPT_SCRIPT),
                "--receipt",
                str(tampered_v2_path),
                "--rpc-url",
                rpc.url,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad_proc.returncode != 0


def test_verify_receipt_has_zero_arkhe_imports_ast() -> None:
    assert VERIFY_RECEIPT_SCRIPT.is_file()
    imported = _collect_imported_modules(VERIFY_RECEIPT_SCRIPT)
    forbidden = [mod for mod in imported if mod.startswith("arkhe")]
    assert forbidden == [], (
        f"Importações proibidas 'arkhe*' encontradas em verify_receipt.py: {forbidden}"
    )

    # Confirma também que nenhum módulo do pacote agievm_client importa arkhe*
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        pkg_imports = _collect_imported_modules(py_file)
        pkg_forbidden = [mod for mod in pkg_imports if mod.startswith("arkhe")]
        assert pkg_forbidden == [], (
            f"Importações proibidas 'arkhe*' encontradas em {py_file.name}: {pkg_forbidden}"
        )
