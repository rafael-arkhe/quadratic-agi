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

import pytest

_TESTS_DIR = str(Path(__file__).resolve().parent)
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

from agievm_client import (  # noqa: E402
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
    EnvelopeRecoveryProof,
    ReasonCodes,
    SafetyPlaneClient,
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
from eth_abi import decode as abi_decode  # noqa: E402
from eth_abi import encode as abi_encode  # noqa: E402
from fakes import LocalGateSimulator  # noqa: E402
from web3 import Web3  # noqa: E402

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = PACKAGE_ROOT.parents[1]
VERIFY_RECEIPT_SCRIPT = REPO_ROOT / "scripts" / "verify_receipt.py"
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
    expected_hashes: dict[str, tuple[str, str]] = {
        "ActionGate": (
            "99a5538049936beb133917d7a99caed80060d17d7a7b7e0a74af2b5da7e08877",
            "5f8882e15a879c2939678a28aade6f53f97a26143023c21ce8a8185b6a04f784",
        ),
        "AegisPolicyRegistry": (
            "d7691853af2c78a2b8d7e2868e2c3d2015257015ac6e072e53eff868326dda58",
            "4a3caa5fcb9c489022f53ed9378c5e504f89309cbe086b63fea996dfcff9d2e0",
        ),
        "AgiN1GateFacade": (
            "dec7693d6848d8b23776ee28950a8b3bd66eaf72a79d4e9ea687f3b5f2ff430f",
            "d33d15381a8526e05fef53a2e1d6756939f05a461fc89f275abc1c00ad3309f4",
        ),
        "AutomataDcapQuoteAdapter": (
            "054544b6d3c0b0235be75591ec4ca12bd541da74df45a833119b5021234784ba",
            "36faff83a2f832c0bdfd086952f2719d5c0b260f167202f28a7a5e573b0be20c",
        ),
        "Bls12381VerifierAdapter": (
            "7e70f94f698e9d8d2a382e0b05bd416a4bde05df89cf915166e4133e0b92c73e",
            "2fc35828b716760980f33c64f4ccc8de01602a07c101d30e184f15416c0596b8",
        ),
        "Bn254Groth16Adapter": (
            "e937322e9c66dfd8a9dd1d86b80c933ca4d8a507aee1cbdf29ad8aa05a841c55",
            "1640ac86350a334a8ddd3a4c3054c4343e857a2d3b09376e2bc8ca3e30915b35",
        ),
        "IChatModel": (
            "e636aa577d69f609349a613dbac637f0a80c5e7f5adb7c4d29007d5d2f31868b",
            "8d59ebae1cd479711fc480bdd07cda1533f078a2584f814c4fff8159f202e30b",
        ),
        "IOpenACVerifier": (
            "c513df7ed4e0c85e0bcbfabffda5055bc91c4bedae4fc63bfe868314ae0f30e7",
            "278030e2c8888c955e77c434829f361d39cb3e5af0fd945dece04347182dfbec",
        ),
        "ISeamS6": (
            "bfd399f1c2b85f67690f1e00969796e3f15a7b53841f529674a0fd02fd2b0bf0",
            "e8362f6622f912f5733fad228b6a2fdc49ada0bf830a86ef6fcab02973f7ce2f",
        ),
        "ISeamS7": (
            "054ab5375709858b829d7a49c8bef40d1cfe36de25330e1d596cae8e31f0fb83",
            "5cec8c3a149c0a87796d9b0c9b4db915777f983541174d2219541ef8a37c4d1c",
        ),
        "LeanIMTPlus": (
            "624f82fd3368bd46d685b9710bc9f4ef75fd1c7d6d6be6c7dea973b0139544ad",
            "8512d792731e9a938cc2d7900a1133bc5c9f26ae807837d77871d530370f90fd",
        ),
        "MetacognitiveGate": (
            "59609736a7573e81a81c999f65fca75552b6e6c77c15183ed6105a9be2b20711",
            "967eb134f3c4aa1bbcc5eb39dabeb579fbc2bc15ae03cd4271044f3c984dea51",
        ),
        "ModelRegistry": (
            "242e8b4f41b6337a96760ac811283742793631bcb478f017dcf14b7c962afecc",
            "97ce54fc34154c44003ae3cb2d9c826fbbed6fee8a94d9e10af5b9e3496ef563",
        ),
        "PqStarkVerifierAdapter": (
            "1cf87a6cdf6705d213797492aed0b74c7374b2f07776075b53d35dd68a0525d7",
            "a077f81e998b5cfba3c1c4f1b311b77ef65047f21daf6ae338d8264eff005610",
        ),
        "ProofSchemeRouter": (
            "d3133ee5a48dc1d126e62daf13161d71c0978119fd836834cb1ac7fef3030cb5",
            "dcfc6f960c27d0061d35ee0647da28551a322207d360a949d901701a7b6f6c96",
        ),
        "SafetyPlane": (
            "82688829d1ef82c26c0e8a58ec82d7096985fff202fcfd9b684f29405c648d8b",
            "d36c77c6ed17526ea8b77ceb55f792c5abafd52ad59646b3d3ef8e62b767c938",
        ),
        "SeamS6AxiomaticCore": (
            "52db74e301cf476dd04c0d1f96f22af5fcdc44f33007c1939e9680824efb5e48",
            "7dadcd4eb0186d342836704bd125160fe50977c78dfda10e458e73dcde492120",
        ),
        "SeamS7AuthorityVerifier": (
            "f5fcff664a55100f781d54165eef58cb3c7ed0944c154849f1e2d4372639d944",
            "0284eef5d8daaedde6c946687dfb88b08c5f5a38a1224322aff5971ab4e921d6",
        ),
        "Uni7BridgeReceiver": (
            "a3fb75bba8fc4c1ae2a7d045e07a202065b6c62b18e1ff017c075456a560f5ce",
            "7ad077b1602b66cce581c2d4c611af22993cd967259b69aa7466207f21503a7f",
        ),
        "WavsSgxTeeVerifier": (
            "63d48cbaf6ac63efc71627961a69a140f93fe1f58444a3a56aa81d2afeda4bd4",
            "7c5443223a7d448358c397f9a08823b637f1b92416bf34279aa72a8e12e8bfa5",
        ),
    }
    assert set(verified.keys()) == set(expected_hashes.keys())
    assert verified == expected_hashes
    assert not (SRC_ROOT / "abi" / "SafetyPlaneStub.json").exists()
    for juno_or_dcap in (
        "Uni7BridgeReceiver",
        "ProofSchemeRouter",
        "Bn254Groth16Adapter",
        "WavsSgxTeeVerifier",
        "ActionGate",
    ):
        assert len(load_abi(juno_or_dcap)) > 0

    pq_stark_ctor = next(
        entry for entry in load_abi("PqStarkVerifierAdapter") if entry.get("type") == "constructor"
    )
    pq_stark_ctor_inputs = [(inp["name"], inp["type"]) for inp in pq_stark_ctor["inputs"]]
    assert pq_stark_ctor_inputs == [
        ("governance_", "address"),
        ("pinnedImageId_", "bytes32"),
        ("minSecurityBits_", "uint32"),
        ("externalVerifier_", "address"),
    ]
    action_gate_errors = {
        entry["name"] for entry in load_abi("ActionGate") if entry.get("type") == "error"
    }
    assert "NonProductionOpenACVerifier" in action_gate_errors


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
                "--mode",
                "stage0",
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
                "--mode",
                "stage0",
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
                "--mode",
                "stage0",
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


def test_verify_receipt_has_zero_arkhe_imports_ast() -> None:
    assert VERIFY_RECEIPT_SCRIPT.is_file()
    imported = _collect_imported_modules(VERIFY_RECEIPT_SCRIPT)
    forbidden = [mod for mod in imported if mod.startswith("arkhe")]
    assert forbidden == [], (
        f"Importações proibidas 'arkhe*' encontradas em verify_receipt.py: {forbidden}"
    )

    # Confirma também que nenhum módulo do pacote agievm_client importa arkhe*
    assert not (PACKAGE_ROOT / "scripts" / "verify_receipt.py").exists()
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        pkg_imports = _collect_imported_modules(py_file)
        pkg_forbidden = [mod for mod in pkg_imports if mod.startswith("arkhe")]
        assert pkg_forbidden == [], (
            f"Importações proibidas 'arkhe*' encontradas em {py_file.name}: {pkg_forbidden}"
        )


def test_action_gate_abi_preserves_stage0_selector() -> None:
    # Preserva compatibilidade do seletor Stage 0 de 8 argumentos (incluindo uint64 policyEpoch) em ActionGateClient.
    client = _build_client()
    request = client.sign_action(
        private_key=SIGNER_PK,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
        policy_epoch=7,
    )
    encoded = client.encode_execute_action(request)
    expected_selector = (
        "0x"
        + Web3.keccak(
            text="executeAction(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32,uint64)"
        )[:4].hex()
    )
    assert encoded.startswith(expected_selector)
    # Alterar policy_epoch deve alterar deterministicamente o digest assinado.
    other_epoch_req = client.sign_action(
        private_key=SIGNER_PK,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
        policy_epoch=8,
    )
    assert other_epoch_req.message_hash != request.message_hash


def test_action_gate_abi_exposes_only_stage0_and_v2_entrypoints() -> None:
    abi = load_abi("ActionGate")
    execute_functions = sorted(
        (entry["name"], len(entry.get("inputs", [])))
        for entry in abi
        if entry.get("type") == "function" and entry.get("name", "").startswith("execute")
    )
    assert execute_functions == [
        ("executeAction", 8),
        ("executeActionWithBitLlmReceipt", 9),
        ("executeActionWithIdentity", 9),
        ("executeRequestV2", 1),
        ("executeRequestV2WithBitLlmReceipt", 2),
        ("executeRequestV2WithIdentity", 2),
    ]

    expected_bitllm_fields = [
        "weights",
        "responseBytes",
        "responseSha256",
        "promptTokens",
        "completionTokens",
        "accountedTokens",
        "clientSigner",
        "serverSigner",
        "clientSig",
        "serverSig",
        "teeQuoteHash",
        "microkernelPolicyHash",
    ]
    functions_by_name = {entry["name"]: entry for entry in abi if entry.get("type") == "function"}
    for fn_name in ("executeActionWithBitLlmReceipt", "executeRequestV2WithBitLlmReceipt"):
        receipt_inputs = [
            inp
            for inp in functions_by_name[fn_name]["inputs"]
            if inp.get("name") == "bitLlmReceipt"
        ]
        assert len(receipt_inputs) == 1
        actual_fields = [comp["name"] for comp in receipt_inputs[0]["components"]]
        assert actual_fields == expected_bitllm_fields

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
        "gasUsed",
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
        "planId",
        "stepIndex",
        "parentReceiptHash",
        "constitutionalRoot",
        "quorumDigest",
    ]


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

    # Entrypoint Stage 0 (8 argumentos com uint64 policyEpoch) e entrypoint consolidado V2 presentes no ActionGate ABI
    stage0_fn = client.contract.get_function_by_signature(
        "executeAction(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32,uint64)"
    )
    assert stage0_fn is not None

    v2_fn = client.contract.get_function_by_name("executeRequestV2")
    assert v2_fn is not None
    v2_msg_hash_fn = client.contract.get_function_by_name("computeRequestV2MessageHash")
    assert v2_msg_hash_fn is not None


def test_stage3_s1_skill_bound_typed_and_safety_plane_client() -> None:
    """Valida assinatura S1 e codificação ABI V2 (`executeRequestV2`) e SafetyPlane.evaluateAction."""
    safety_addr = Web3.to_checksum_address("0x5FbDB2315678afecb367f032d93F642f64180aa3")
    plane = SafetyPlaneClient(Web3(), safety_addr, chain_id=ARBITRUM_SEPOLIA_CHAIN_ID)
    client = ActionGateClient(
        Web3(),
        GATE_ADDRESS,
        chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
        gate_version=DEFAULT_GATE_VERSION,
        policy_id=DEFAULT_POLICY_ID,
        safety_plane=plane,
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
    assert plane.encode_evaluate_action(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        signer_key=signer_key,
    ).startswith("0x" + Web3.keccak(text="evaluateAction(bytes32,bytes32,bytes32)")[:4].hex())
    v2_res = client.execute_request_v2_call(v2_req)
    assert v2_res.approved is False
    assert v2_res.reason_code == ReasonCodes.REJECTED_INDETERMINATE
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


def test_unified_agievm_cli_verify_and_error_taxonomy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Teste consumidor exigindo CLI unificada `agievm`, delegação `verify`, `decode_reason_code` e `AgievmRpcError`."""
    import builtins
    import json
    import threading
    import tomllib
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from agievm_client import (
        AgievmClientError,
        AgievmContractError,
        AgievmRpcError,
        ErrorCodes,
        ExitCodes,
        decode_reason_code,
    )
    from agievm_client import cli as client_cli
    from eth_abi import encode as abi_encode

    # 1. pyproject.toml declara o entrypoint `agievm` e o extra opcional `verify`
    pyproject = tomllib.loads((PACKAGE_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["scripts"]["agievm"] == "agievm_client.cli:main"
    assert "agievm-verifier>=0.2.0" in pyproject["project"]["optional-dependencies"]["verify"]

    # 2. decode_reason_code decodifica bytes32, hex com/sem 0x, desconhecidos e rejeita inválidos
    assert decode_reason_code(ReasonCodes.APPROVED) == "APPROVED"
    assert decode_reason_code("0x" + ReasonCodes.REJECTED_INDETERMINATE.hex()) == (
        "REJECTED_INDETERMINATE"
    )
    assert decode_reason_code(ReasonCodes.WARDEN_HOLD.hex()) == "WARDEN_HOLD"
    assert decode_reason_code(b"\xff" * 32) == "UNKNOWN(0x" + ("ff" * 32) + ")"
    with pytest.raises(ValueError, match="32 bytes"):
        decode_reason_code(b"\x01\x02")
    with pytest.raises(ValueError, match="hexadecimal"):
        decode_reason_code("0xzzzz")

    # 3. SafetyEvaluation expõe reason_name/error_code/error_detail e raise_on_rpc_error levanta AgievmRpcError
    safety_addr = Web3.to_checksum_address("0x5FbDB2315678afecb367f032d93F642f64180aa3")
    signer_key = compute_signer_key(ReasonCodes.SCHEME_ECDSA_SECP256K1, b"\x11" * 20)
    plane = SafetyPlaneClient(Web3(), safety_addr)
    fail_closed = plane.evaluate_action(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        signer_key=signer_key,
    )
    assert fail_closed.allowed is False
    assert fail_closed.reason_code == ReasonCodes.REJECTED_INDETERMINATE
    assert fail_closed.reason_name == "REJECTED_INDETERMINATE"
    assert fail_closed.error_code == ErrorCodes.RPC_TRANSPORT_ERROR
    assert fail_closed.error_detail

    with pytest.raises(AgievmRpcError) as rpc_exc_info:
        plane.evaluate_action(
            proposal_hash=PROPOSAL_HASH,
            model_id=MODEL_ID,
            signer_key=signer_key,
            raise_on_rpc_error=True,
        )
    assert isinstance(rpc_exc_info.value, AgievmClientError)
    assert rpc_exc_info.value.error_code == ErrorCodes.RPC_TRANSPORT_ERROR
    assert rpc_exc_info.value.exit_code == ExitCodes.RPC_ERROR

    gate_client = ActionGateClient(
        Web3(),
        GATE_ADDRESS,
        chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
        safety_plane_address=safety_addr,
    )
    with pytest.raises(AgievmRpcError):
        gate_client.evaluate_safety_action(
            proposal_hash=PROPOSAL_HASH,
            model_id=MODEL_ID,
            signer_key=signer_key,
            raise_on_rpc_error=True,
        )
    assert issubclass(AgievmContractError, AgievmClientError)

    # 4. `agievm decode-reason`: válido -> 0; inválido -> 2 + CLI_USAGE_ERROR
    rc_decode = client_cli.main(["decode-reason", "0x" + ReasonCodes.SAFETY_VETO.hex()])
    captured = capsys.readouterr()
    assert rc_decode == 0
    decode_out = json.loads(captured.out)
    assert decode_out["ok"] is True
    assert decode_out["command"] == "decode-reason"
    assert decode_out["reason_name"] == "SAFETY_VETO"
    assert decode_out["known"] is True

    rc_decode_bad = client_cli.main(["decode-reason", "0x1234"])
    captured = capsys.readouterr()
    assert rc_decode_bad == 2
    decode_err = json.loads(captured.err)
    assert decode_err["ok"] is False
    assert decode_err["command"] == "decode-reason"
    assert decode_err["error_code"] == ErrorCodes.CLI_USAGE_ERROR

    # 5. `agievm verify`: delega para agievm_verifier.cli (offline-mmr) e trata extra ausente
    from agievm_verifier.abi import bytes_to_hex as verifier_bytes_to_hex
    from agievm_verifier.abi import compute_receipt_hash as verifier_compute_receipt_hash
    from agievm_verifier.mmr import bag_mmr_peaks, hash_mmr_leaf

    chat_seed = bytes(Web3.keccak(text="unified-cli-seed"))
    reply_hash = bytes(Web3.keccak(DEFAULT_REPLY))
    receipt_hash = verifier_compute_receipt_hash(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=9,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=DEFAULT_GATE_VERSION,
        policy_id=DEFAULT_POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )
    leaf0 = hash_mmr_leaf(receipt_hash)
    onchain_root = bag_mmr_peaks([leaf0])
    bundle_file = tmp_path / "offline_bundle.json"
    bundle_file.write_text(
        json.dumps(
            {
                "onchain_root": verifier_bytes_to_hex(onchain_root),
                "receipt": {
                    "receipt_hash": verifier_bytes_to_hex(receipt_hash),
                    "proposal_hash": verifier_bytes_to_hex(PROPOSAL_HASH),
                    "model_id": verifier_bytes_to_hex(MODEL_ID),
                    "nonce": 9,
                    "chat_seed": verifier_bytes_to_hex(chat_seed),
                    "reply_hash": verifier_bytes_to_hex(reply_hash),
                    "gate_version": verifier_bytes_to_hex(DEFAULT_GATE_VERSION),
                    "policy_id": verifier_bytes_to_hex(DEFAULT_POLICY_ID),
                    "signature_scheme": verifier_bytes_to_hex(ReasonCodes.SCHEME_ECDSA_SECP256K1),
                },
                "mmr_proof": {
                    "leaf_digest": verifier_bytes_to_hex(receipt_hash),
                    "siblings": [],
                    "peaks": [verifier_bytes_to_hex(leaf0)],
                    "peak_index": 0,
                },
            }
        ),
        encoding="utf-8",
    )
    rc_verify = client_cli.main(["verify", "--mode", "offline-mmr", "--bundle", str(bundle_file)])
    captured = capsys.readouterr()
    assert rc_verify == 0
    verify_out = json.loads(captured.out)
    assert verify_out["verified"] is True
    assert verify_out["mode"] == "offline-mmr"

    real_import = builtins.__import__

    def _missing_verifier_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "agievm_verifier.cli" or name.startswith("agievm_verifier"):
            raise ModuleNotFoundError("No module named 'agievm_verifier'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _missing_verifier_import)
    rc_missing = client_cli.main(["verify", "--mode", "offline-mmr", "--bundle", str(bundle_file)])
    captured = capsys.readouterr()
    assert rc_missing == 2
    missing_err = json.loads(captured.err)
    assert missing_err["ok"] is False
    assert missing_err["command"] == "verify"
    assert missing_err["verified"] is False
    assert missing_err["error_code"] == ErrorCodes.VERIFIER_EXTRA_NOT_INSTALLED
    monkeypatch.undo()

    # 6. `agievm evaluate`: aprovado -> 0, rejeitado -> 3, RPC offline -> 4, uso inválido -> 2
    eval_response: list[tuple[bool, bytes]] = [(True, ReasonCodes.APPROVED)]

    class _SafetyRpcHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            allowed_flag, reason_bytes = eval_response[0]
            encoded = "0x" + abi_encode(["bool", "bytes32"], [allowed_flag, reason_bytes]).hex()
            body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "result": encoded}).encode(
                "utf-8"
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            _ = (format, args)

    rpc_server = ThreadingHTTPServer(("127.0.0.1", 0), _SafetyRpcHandler)
    rpc_thread = threading.Thread(target=rpc_server.serve_forever, daemon=True)
    rpc_thread.start()
    try:
        rpc_url = f"http://127.0.0.1:{rpc_server.server_address[1]}"
        base_eval_args = [
            "evaluate",
            "--rpc-url",
            rpc_url,
            "--safety-plane",
            safety_addr,
            "--proposal-hash",
            "0x" + PROPOSAL_HASH.hex(),
            "--model-id",
            "0x" + MODEL_ID.hex(),
            "--signer-key",
            "0x" + signer_key.hex(),
        ]
        rc_eval_ok = client_cli.main(base_eval_args)
        captured = capsys.readouterr()
        assert rc_eval_ok == 0
        eval_ok_out = json.loads(captured.out)
        assert eval_ok_out["ok"] is True
        assert eval_ok_out["allowed"] is True
        assert eval_ok_out["reason_name"] == "APPROVED"

        eval_response[0] = (False, ReasonCodes.SAFETY_VETO)
        rc_eval_rej = client_cli.main(base_eval_args)
        captured = capsys.readouterr()
        assert rc_eval_rej == 3
        eval_rej_err = json.loads(captured.err)
        assert eval_rej_err["ok"] is False
        assert eval_rej_err["command"] == "evaluate"
        assert eval_rej_err["reason_name"] == "SAFETY_VETO"
        assert eval_rej_err["error_code"] == ErrorCodes.VERIFICATION_MISMATCH
    finally:
        rpc_server.shutdown()
        rpc_server.server_close()
        rpc_thread.join(timeout=2.0)

    rc_eval_rpc = client_cli.main(
        [
            "evaluate",
            "--rpc-url",
            "http://127.0.0.1:1",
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
        ]
    )
    captured = capsys.readouterr()
    assert rc_eval_rpc == 4
    eval_rpc_err = json.loads(captured.err)
    assert eval_rpc_err["ok"] is False
    assert eval_rpc_err["command"] == "evaluate"
    assert eval_rpc_err["error_code"] == ErrorCodes.RPC_TRANSPORT_ERROR

    rc_eval_usage = client_cli.main(
        [
            "evaluate",
            "--rpc-url",
            "http://127.0.0.1:8545",
            "--proposal-hash",
            "0x" + PROPOSAL_HASH.hex(),
            "--model-id",
            "0x" + MODEL_ID.hex(),
            "--signer-key",
            "0x" + signer_key.hex(),
        ]
    )
    captured = capsys.readouterr()
    assert rc_eval_usage == 2
    assert json.loads(captured.err)["error_code"] == ErrorCodes.CLI_USAGE_ERROR


def test_action_gate_client_reads_seam_s7_digest_and_g_fail() -> None:
    """Valida SeamS7Client e leitura de receiptSeamS7Digest e estado terminal G_FAIL no ActionGateClient."""
    from agievm_client import OperationalEnvelope, SeamS7Client, SeamS7Verification

    seam_s7_addr = Web3.to_checksum_address("0x0000000000000000000000000000000000000057")
    message_hash = bytes(Web3.keccak(text="seam-s7-message-hash"))
    signer_key = compute_signer_key(ReasonCodes.SCHEME_ECDSA_SECP256K1, b"\x11" * 20)
    commit_cert = bytes(Web3.keccak(text="commit-cert-l9-test"))
    receipt_hash = bytes(Web3.keccak(text="receipt-hash-s7-test"))
    expected_digest = bytes(Web3.keccak(text="authority-token-digest-l9"))
    hardware_profile_hash = bytes(Web3.keccak(text="arkhe-hw-profile-v1"))
    envelope = OperationalEnvelope(
        model_id=MODEL_ID,
        chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
        max_latency_ms=250,
        hardware_profile_hash=hardware_profile_hash,
    )

    # 1. Codificação de calldata e decodificação ABI de ISeamS7 / SeamS7AuthorityVerifier
    s7_client = SeamS7Client(Web3(), seam_s7_addr)
    verify_calldata = s7_client.encode_verify_seam_s7(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        message_hash=message_hash,
        signer_key=signer_key,
    )
    assert verify_calldata.startswith(
        "0x" + Web3.keccak(text="verifySeamS7(bytes32,bytes32,bytes32,bytes32)")[:4].hex()
    )
    prereg_refutation_hash = bytes(Web3.keccak(text="prereg-refutation-l9"))
    reg_calldata = s7_client.encode_register_authority_token_with_envelope(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        message_hash=message_hash,
        signer_key=signer_key,
        commit_certificate_digest=commit_cert,
        expires_at=1_800_000_000,
        prereg_refutation_hash=prereg_refutation_hash,
        envelope=envelope,
    )
    assert reg_calldata.startswith(
        "0x"
        + Web3.keccak(
            text="registerAuthorityTokenWithEnvelope((bytes32,bytes32,bytes32,bytes32,bytes32,uint64,bytes32),(bytes32,uint256,uint64,bytes32))"
        )[:4].hex()
    )
    rev_calldata = s7_client.encode_revoke_authority_token(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        message_hash=message_hash,
        signer_key=signer_key,
    )
    assert rev_calldata.startswith(
        "0x" + Web3.keccak(text="revokeAuthorityToken(bytes32,bytes32,bytes32,bytes32)")[:4].hex()
    )

    decoded_ok = s7_client.decode_seam_s7_verification(
        abi_encode(
            ["bool", "bytes32", "bytes32"],
            [True, ReasonCodes.APPROVED, expected_digest],
        )
    )
    assert isinstance(decoded_ok, SeamS7Verification)
    assert decoded_ok.is_approved is True
    assert decoded_ok.is_revoked is False
    assert decoded_ok.reason_code == ReasonCodes.APPROVED
    assert decoded_ok.reason_name == "APPROVED"
    assert decoded_ok.seam_digest == expected_digest

    decoded_revoked = s7_client.decode_seam_s7_verification(
        abi_encode(
            ["bool", "bytes32", "bytes32"],
            [False, ReasonCodes.REJECTED_SEAM_S7_REVOKED, b"\x00" * 32],
        )
    )
    assert decoded_revoked.is_approved is False
    assert decoded_revoked.is_revoked is True
    assert decoded_revoked.reason_name == "REJECTED_SEAM_S7_REVOKED"

    # 2. Servidor JSON-RPC simulando ActionGate (seamS7, receiptSeamS7Digest, lastTerminalState=G_FAIL) + SeamS7AuthorityVerifier
    sel_seam_s7 = bytes(Web3.keccak(text="seamS7()"))[:4]
    sel_verify_s7 = bytes(Web3.keccak(text="verifySeamS7(bytes32,bytes32,bytes32,bytes32)"))[:4]
    sel_receipt_s7 = bytes(Web3.keccak(text="receiptSeamS7Digest(bytes32)"))[:4]
    sel_last_state = bytes(Web3.keccak(text="lastTerminalState()"))[:4]
    sel_last_cause = bytes(Web3.keccak(text="lastFailureCause()"))[:4]
    sel_prop_state = bytes(Web3.keccak(text="proposalTerminalState(bytes32)"))[:4]
    sel_prop_cause = bytes(Web3.keccak(text="proposalFailureCause(bytes32)"))[:4]

    s7_state: dict[str, Any] = {
        "approved": True,
        "reason": ReasonCodes.APPROVED,
        "digest": expected_digest,
        "terminal_state": ReasonCodes.G_FAIL,
        "failure_cause": ReasonCodes.REJECTED_SEAM_S7_FAILED,
    }

    class _SeamS7RpcHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            method = req.get("method")
            req_id = req.get("id", 1)
            if method == "eth_chainId":
                result = hex(ARBITRUM_SEPOLIA_CHAIN_ID)
            elif method == "eth_call":
                call_obj = req["params"][0]
                to_addr = Web3.to_checksum_address(call_obj["to"])
                data_hex = call_obj.get("data") or call_obj.get("input") or "0x"
                calldata = bytes.fromhex(data_hex.removeprefix("0x"))
                selector = calldata[:4]
                payload = calldata[4:]

                if to_addr == GATE_ADDRESS and selector == sel_seam_s7:
                    result = "0x" + abi_encode(["address"], [seam_s7_addr]).hex()
                elif to_addr == GATE_ADDRESS and selector == sel_receipt_s7:
                    (requested_receipt,) = abi_decode(["bytes32"], payload)
                    digest_out = (
                        expected_digest if requested_receipt == receipt_hash else b"\x00" * 32
                    )
                    result = "0x" + abi_encode(["bytes32"], [digest_out]).hex()
                elif to_addr == GATE_ADDRESS and selector == sel_last_state:
                    result = "0x" + abi_encode(["bytes32"], [s7_state["terminal_state"]]).hex()
                elif to_addr == GATE_ADDRESS and selector == sel_last_cause:
                    result = "0x" + abi_encode(["bytes32"], [s7_state["failure_cause"]]).hex()
                elif to_addr == GATE_ADDRESS and selector == sel_prop_state:
                    result = "0x" + abi_encode(["bytes32"], [s7_state["terminal_state"]]).hex()
                elif to_addr == GATE_ADDRESS and selector == sel_prop_cause:
                    result = "0x" + abi_encode(["bytes32"], [s7_state["failure_cause"]]).hex()
                elif to_addr == seam_s7_addr and selector == sel_verify_s7:
                    result = (
                        "0x"
                        + abi_encode(
                            ["bool", "bytes32", "bytes32"],
                            [s7_state["approved"], s7_state["reason"], s7_state["digest"]],
                        ).hex()
                    )
                else:
                    raise ValueError(f"Chamada eth_call inesperada: {to_addr} 0x{selector.hex()}")
            else:
                raise ValueError(f"Método RPC inesperado: {method}")

            body = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            _ = (format, args)

    rpc_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SeamS7RpcHandler)
    rpc_thread = threading.Thread(target=rpc_server.serve_forever, daemon=True)
    rpc_thread.start()
    try:
        rpc_url = f"http://127.0.0.1:{rpc_server.server_address[1]}"
        gate_client = ActionGateClient(
            Web3(Web3.HTTPProvider(rpc_url)),
            GATE_ADDRESS,
            chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
            gate_version=DEFAULT_GATE_VERSION,
            policy_id=DEFAULT_POLICY_ID,
        )

        # Resolve SeamS7 via ActionGate.seamS7() e valida retorno aprovado
        resolved_s7 = gate_client.resolve_seam_s7()
        assert resolved_s7.address == seam_s7_addr
        verified = gate_client.verify_seam_s7(
            proposal_hash=PROPOSAL_HASH,
            model_id=MODEL_ID,
            message_hash=message_hash,
            signer_key=signer_key,
        )
        assert verified.is_approved is True
        assert verified.seam_digest == expected_digest

        # Lê receiptSeamS7Digest e estado terminal G_FAIL no ActionGate
        assert gate_client.receipt_seam_s7_digest(receipt_hash) == expected_digest
        assert gate_client.last_terminal_state() == ReasonCodes.G_FAIL
        assert gate_client.last_failure_cause() == ReasonCodes.REJECTED_SEAM_S7_FAILED
        assert gate_client.proposal_terminal_state(PROPOSAL_HASH) == ReasonCodes.G_FAIL
        assert (
            gate_client.proposal_failure_cause(PROPOSAL_HASH) == ReasonCodes.REJECTED_SEAM_S7_FAILED
        )
        assert gate_client.is_g_fail() is True
        assert gate_client.is_g_fail(PROPOSAL_HASH) is True

        # Revogação L9 propagada via verify_seam_s7
        s7_state["approved"] = False
        s7_state["reason"] = ReasonCodes.REJECTED_SEAM_S7_REVOKED
        s7_state["digest"] = b"\x00" * 32
        revoked = gate_client.verify_seam_s7(
            proposal_hash=PROPOSAL_HASH,
            model_id=MODEL_ID,
            message_hash=message_hash,
            signer_key=signer_key,
        )
        assert revoked.is_approved is False
        assert revoked.is_revoked is True
        assert revoked.reason_code == ReasonCodes.REJECTED_SEAM_S7_REVOKED
    finally:
        rpc_server.shutdown()
        rpc_server.server_close()
        rpc_thread.join(timeout=2.0)

    # 3. Fail-closed quando RPC está indisponível
    offline_gate = ActionGateClient(
        Web3(),
        GATE_ADDRESS,
        chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
        seam_s7_address=seam_s7_addr,
    )
    offline_res = offline_gate.verify_seam_s7(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        message_hash=message_hash,
        signer_key=signer_key,
    )
    assert offline_res.is_approved is False
    assert offline_res.reason_code == ReasonCodes.REJECTED_SEAM_S7_FAILED


def test_cli_resolves_rpc_url_from_env_with_flag_precedence(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Teste consumidor: fallback `AGIEVM_RPC_URL`/`ETH_RPC_URL` e precedência de flags em `agievm`."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from agievm_client import cli as client_cli
    from agievm_client.constants import resolve_rpc_url
    from agievm_client.errors import ErrorCodes
    from eth_abi import encode as abi_encode
    from web3 import Web3

    # 1. Contrato de resolução: flag > AGIEVM_RPC_URL > ETH_RPC_URL (ignorando strings vazias)
    assert (
        resolve_rpc_url(
            "http://flag.local",
            environ={"AGIEVM_RPC_URL": "http://agievm.local", "ETH_RPC_URL": "http://eth.local"},
        )
        == "http://flag.local"
    )
    assert (
        resolve_rpc_url(
            None,
            environ={"AGIEVM_RPC_URL": "http://agievm.local", "ETH_RPC_URL": "http://eth.local"},
        )
        == "http://agievm.local"
    )
    assert (
        resolve_rpc_url(
            None,
            environ={"AGIEVM_RPC_URL": "   ", "ETH_RPC_URL": "http://eth.local"},
        )
        == "http://eth.local"
    )
    assert resolve_rpc_url(None, environ={}) is None

    # 2. `--help` documenta os fallbacks de ambiente
    help_text = client_cli._build_eval_parser(
        prog="agievm evaluate", command_name="evaluate"
    ).format_help()
    assert "AGIEVM_RPC_URL" in help_text
    assert "ETH_RPC_URL" in help_text
    assert "AGIEVM_SAFETY_PLANE" in help_text
    assert "AGIEVM_GATE_ADDRESS" in help_text

    # Limpa variáveis de ambiente antes de testar erro estruturado
    for env_var in (
        "AGIEVM_RPC_URL",
        "ETH_RPC_URL",
        "AGIEVM_SAFETY_PLANE",
        "AGIEVM_GATE_ADDRESS",
    ):
        monkeypatch.delenv(env_var, raising=False)

    safety_addr = Web3.to_checksum_address("0x5fbdb2315678afecb367f032d93f642f64180aa3")
    gate_addr = Web3.to_checksum_address("0xe7f1725e7734ce288f8367e1bb143e90bb3f0512")
    signer_key = compute_signer_key(ReasonCodes.SCHEME_ECDSA_SECP256K1, b"\x44" * 20)
    common_args = [
        "--proposal-hash",
        "0x" + PROPOSAL_HASH.hex(),
        "--model-id",
        "0x" + MODEL_ID.hex(),
        "--signer-key",
        "0x" + signer_key.hex(),
    ]

    # 3. Sem flag e sem env -> exit 2 + CLI_USAGE_ERROR
    for subcmd in ("evaluate", "evaluate-safety"):
        rc_missing = client_cli.main([subcmd, "--safety-plane", safety_addr, *common_args])
        captured = capsys.readouterr()
        assert rc_missing == 2
        err_payload = json.loads(captured.err)
        assert err_payload["ok"] is False
        assert err_payload["command"] == subcmd
        assert err_payload["error_code"] == ErrorCodes.CLI_USAGE_ERROR

    hits: list[tuple[str, str]] = []

    def _start_mock_rpc(label: str) -> tuple[ThreadingHTTPServer, threading.Thread, str]:
        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                params = req.get("params", [])
                call_to = (
                    str(params[0].get("to", "")).lower()
                    if params and isinstance(params[0], dict)
                    else ""
                )
                if req.get("method") == "eth_call":
                    hits.append((label, call_to))
                if call_to == gate_addr.lower():
                    encoded = "0x" + abi_encode(["address"], [safety_addr]).hex()
                else:
                    encoded = (
                        "0x" + abi_encode(["bool", "bytes32"], [True, ReasonCodes.APPROVED]).hex()
                    )
                body = json.dumps(
                    {"jsonrpc": "2.0", "id": req.get("id", 1), "result": encoded}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                _ = (format, args)

        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread, f"http://127.0.0.1:{server.server_address[1]}"

    eth_srv, eth_thr, eth_url = _start_mock_rpc("eth_env")
    agievm_srv, agievm_thr, agievm_url = _start_mock_rpc("agievm_env")
    flag_srv, flag_thr, flag_url = _start_mock_rpc("flag_explicit")
    try:
        # 4. Fallback ETH_RPC_URL + AGIEVM_SAFETY_PLANE
        monkeypatch.setenv("ETH_RPC_URL", eth_url)
        monkeypatch.setenv("AGIEVM_SAFETY_PLANE", safety_addr)
        rc_eth = client_cli.main(["evaluate", *common_args])
        captured = capsys.readouterr()
        assert rc_eth == 0
        assert json.loads(captured.out)["allowed"] is True
        assert hits == [("eth_env", safety_addr.lower())]

        # 5. Fallback AGIEVM_GATE_ADDRESS quando AGIEVM_SAFETY_PLANE não está definido
        hits.clear()
        monkeypatch.delenv("AGIEVM_SAFETY_PLANE", raising=False)
        monkeypatch.setenv("AGIEVM_GATE_ADDRESS", gate_addr)
        rc_gate_env = client_cli.main(["evaluate", *common_args])
        captured = capsys.readouterr()
        assert rc_gate_env == 0
        assert json.loads(captured.out)["allowed"] is True
        assert hits == [
            ("eth_env", gate_addr.lower()),
            ("eth_env", safety_addr.lower()),
        ]

        # 6. Precedência AGIEVM_RPC_URL > ETH_RPC_URL (também em evaluate-safety)
        hits.clear()
        monkeypatch.setenv("AGIEVM_RPC_URL", agievm_url)
        monkeypatch.setenv("AGIEVM_SAFETY_PLANE", safety_addr)
        rc_agievm = client_cli.main(["evaluate-safety", *common_args])
        captured = capsys.readouterr()
        assert rc_agievm == 0
        assert json.loads(captured.out)["allowed"] is True
        assert hits == [("agievm_env", safety_addr.lower())]

        # 7. Precedência de flags explícitas (--rpc-url e --gate-address vencem env vars)
        hits.clear()
        rc_flag = client_cli.main(
            [
                "evaluate",
                "--rpc-url",
                flag_url,
                "--gate-address",
                gate_addr,
                *common_args,
            ]
        )
        captured = capsys.readouterr()
        assert rc_flag == 0
        assert json.loads(captured.out)["allowed"] is True
        assert hits == [
            ("flag_explicit", gate_addr.lower()),
            ("flag_explicit", safety_addr.lower()),
        ]
    finally:
        for srv, thr in ((eth_srv, eth_thr), (agievm_srv, agievm_thr), (flag_srv, flag_thr)):
            srv.shutdown()
            srv.server_close()
            thr.join(timeout=2.0)


def test_seam_s7_client_registers_and_enforces_operational_envelope() -> None:
    """Valida codificação, verificação e enforcement de OperationalEnvelope no SeamS7Client."""
    from agievm_client import (
        EnvelopeVerdict,
        OperationalContext,
        OperationalEnvelope,
        SeamS7Client,
        SeamS7EnvelopeVerification,
    )

    # Guardrail delete-first: método legado sem OperationalEnvelope não deve existir.
    assert not hasattr(SeamS7Client, "encode_register_authority_token")

    seam_s7_addr = Web3.to_checksum_address("0x0000000000000000000000000000000000000057")
    enforcer_addr = Web3.to_checksum_address("0x00000000000000000000000000000000000000e7")
    message_hash = bytes(Web3.keccak(text="seam-s7-envelope-message"))
    signer_key = compute_signer_key(ReasonCodes.SCHEME_ECDSA_SECP256K1, b"\x22" * 20)
    commit_cert = bytes(Web3.keccak(text="commit-cert-l9-envelope"))
    hw_profile = bytes(Web3.keccak(text="kvm-sgx-profile-v1"))
    wrong_hw_profile = bytes(Web3.keccak(text="untrusted-host-profile-v0"))
    expected_digest = bytes(Web3.keccak(text="authority-digest-envelope-l9"))

    envelope = OperationalEnvelope(
        model_id=MODEL_ID,
        chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
        max_latency_ms=150,
        hardware_profile_hash=hw_profile,
    )
    nominal_ctx = OperationalContext(
        model_id=MODEL_ID,
        chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
        observed_latency_ms=42,
        hardware_profile_hash=hw_profile,
    )
    high_latency_ctx = OperationalContext(
        model_id=MODEL_ID,
        chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
        observed_latency_ms=320,
        hardware_profile_hash=hw_profile,
    )
    bad_hw_ctx = OperationalContext(
        model_id=MODEL_ID,
        chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
        observed_latency_ms=42,
        hardware_profile_hash=wrong_hw_profile,
    )

    offline_client = SeamS7Client(Web3(), seam_s7_addr)

    # 1. Codificação ABI determinística de registerAuthorityTokenWithEnvelope e enforceSeamS7WithEnvelope
    reg_sig = "registerAuthorityTokenWithEnvelope((bytes32,bytes32,bytes32,bytes32,bytes32,uint64,bytes32),(bytes32,uint256,uint64,bytes32))"
    verify_sig = (
        "verifySeamS7WithEnvelope(bytes32,bytes32,bytes32,bytes32,(bytes32,uint256,uint64,bytes32))"
    )
    enforce_sig = "enforceSeamS7WithEnvelope(bytes32,bytes32,bytes32,bytes32,(bytes32,uint256,uint64,bytes32))"
    prereg_refutation_hash = bytes(Web3.keccak(text="prereg-refutation-l9-envelope"))

    reg_calldata = offline_client.encode_register_authority_token_with_envelope(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        message_hash=message_hash,
        signer_key=signer_key,
        commit_certificate_digest=commit_cert,
        expires_at=1_900_000_000,
        prereg_refutation_hash=prereg_refutation_hash,
        envelope=envelope,
    )
    assert reg_calldata.startswith("0x" + Web3.keccak(text=reg_sig)[:4].hex())
    reg_payload = bytes.fromhex(reg_calldata.removeprefix("0x"))[4:]
    (dec_grant, dec_env) = abi_decode(
        [
            "(bytes32,bytes32,bytes32,bytes32,bytes32,uint64,bytes32)",
            "(bytes32,uint256,uint64,bytes32)",
        ],
        reg_payload,
    )
    assert dec_grant == (
        PROPOSAL_HASH,
        MODEL_ID,
        message_hash,
        signer_key,
        commit_cert,
        1_900_000_000,
        prereg_refutation_hash,
    )
    assert dec_env == envelope.as_contract_tuple()

    enforce_calldata = offline_client.encode_enforce_seam_s7_with_envelope(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        message_hash=message_hash,
        signer_key=signer_key,
        context=bad_hw_ctx,
    )
    assert enforce_calldata.startswith("0x" + Web3.keccak(text=enforce_sig)[:4].hex())
    enforce_payload = bytes.fromhex(enforce_calldata.removeprefix("0x"))[4:]
    (
        enf_prop,
        enf_model,
        enf_msg,
        enf_signer,
        enf_ctx,
    ) = abi_decode(
        [
            "bytes32",
            "bytes32",
            "bytes32",
            "bytes32",
            "(bytes32,uint256,uint64,bytes32)",
        ],
        enforce_payload,
    )
    assert (enf_prop, enf_model, enf_msg, enf_signer) == (
        PROPOSAL_HASH,
        MODEL_ID,
        message_hash,
        signer_key,
    )
    assert enf_ctx == bad_hw_ctx.as_contract_tuple()

    # 2. Execução de verify_seam_s7_with_envelope e enforce_seam_s7_with_envelope contra RPC mock
    sel_verify_env = bytes(Web3.keccak(text=verify_sig))[:4]
    sel_enforce_env = bytes(Web3.keccak(text=enforce_sig))[:4]
    state: dict[str, Any] = {"revoked": False, "held": False, "enforced_senders": []}

    class _EnvelopeRpcHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            method = req.get("method")
            req_id = req.get("id", 1)
            if method == "eth_chainId":
                result = hex(ARBITRUM_SEPOLIA_CHAIN_ID)
            elif method == "eth_call":
                call_obj = req["params"][0]
                data_hex = call_obj.get("data") or call_obj.get("input") or "0x"
                raw = bytes.fromhex(data_hex.removeprefix("0x"))
                selector, payload = raw[:4], raw[4:]
                assert selector in (sel_verify_env, sel_enforce_env)
                _, req_model, _, _, req_ctx = abi_decode(
                    [
                        "bytes32",
                        "bytes32",
                        "bytes32",
                        "bytes32",
                        "(bytes32,uint256,uint64,bytes32)",
                    ],
                    payload,
                )
                ctx_model, ctx_chain, ctx_latency, ctx_hw = req_ctx
                is_enforce = selector == sel_enforce_env
                if is_enforce and "from" in call_obj:
                    state["enforced_senders"].append(Web3.to_checksum_address(call_obj["from"]))

                if state["revoked"]:
                    verdict_tuple = (
                        False,
                        int(EnvelopeVerdict.REVOKE),
                        ReasonCodes.REJECTED_SEAM_S7_REVOKED,
                        b"\x00" * 32,
                    )
                elif ctx_model != envelope.model_id or req_model != envelope.model_id:
                    if is_enforce:
                        state["revoked"] = True
                    verdict_tuple = (
                        False,
                        int(EnvelopeVerdict.REVOKE),
                        ReasonCodes.REJECTED_SEAM_S7_ENVELOPE_MODEL_MISMATCH,
                        b"\x00" * 32,
                    )
                elif ctx_chain != envelope.chain_id:
                    if is_enforce:
                        state["revoked"] = True
                    verdict_tuple = (
                        False,
                        int(EnvelopeVerdict.REVOKE),
                        ReasonCodes.REJECTED_SEAM_S7_ENVELOPE_CHAIN_MISMATCH,
                        b"\x00" * 32,
                    )
                elif ctx_hw != envelope.hardware_profile_hash:
                    if is_enforce:
                        state["revoked"] = True
                    verdict_tuple = (
                        False,
                        int(EnvelopeVerdict.REVOKE),
                        ReasonCodes.REJECTED_SEAM_S7_ENVELOPE_HARDWARE_MISMATCH,
                        b"\x00" * 32,
                    )
                elif state["held"] or ctx_latency > envelope.max_latency_ms:
                    if is_enforce:
                        state["held"] = True
                    verdict_tuple = (
                        False,
                        int(EnvelopeVerdict.HOLD),
                        ReasonCodes.HOLD_SEAM_S7_ENVELOPE_LATENCY_EXCEEDED,
                        b"\x00" * 32,
                    )
                else:
                    verdict_tuple = (
                        True,
                        int(EnvelopeVerdict.APPROVED),
                        ReasonCodes.APPROVED,
                        expected_digest,
                    )
                result = (
                    "0x"
                    + abi_encode(
                        ["bool", "uint8", "bytes32", "bytes32"],
                        list(verdict_tuple),
                    ).hex()
                )
            else:
                raise AssertionError(f"Método RPC inesperado: {method}")

            body = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _EnvelopeRpcHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        rpc_url = f"http://127.0.0.1:{server.server_address[1]}"
        s7_live = SeamS7Client(Web3(Web3.HTTPProvider(rpc_url)), seam_s7_addr)

        res_ok = s7_live.verify_seam_s7_with_envelope(
            proposal_hash=PROPOSAL_HASH,
            model_id=MODEL_ID,
            message_hash=message_hash,
            signer_key=signer_key,
            context=nominal_ctx,
        )
        assert isinstance(res_ok, SeamS7EnvelopeVerification)
        assert res_ok.is_approved is True
        assert res_ok.verdict == EnvelopeVerdict.APPROVED
        assert res_ok.reason_code == ReasonCodes.APPROVED
        assert res_ok.seam_digest == expected_digest

        # Latência acima do teto do envelope dispara HOLD sem revogação permanente.
        res_hold = s7_live.enforce_seam_s7_with_envelope(
            proposal_hash=PROPOSAL_HASH,
            model_id=MODEL_ID,
            message_hash=message_hash,
            signer_key=signer_key,
            context=high_latency_ctx,
            sender=enforcer_addr,
        )
        assert res_hold.is_hold is True
        assert res_hold.verdict == EnvelopeVerdict.HOLD
        assert res_hold.reason_code == ReasonCodes.HOLD_SEAM_S7_ENVELOPE_LATENCY_EXCEEDED
        assert res_hold.reason_name == "HOLD_SEAM_S7_ENVELOPE_LATENCY_EXCEEDED"
        assert state["enforced_senders"] == [enforcer_addr]

        # Divergência de perfil de hardware dispara REVOKE fail-closed permanente.
        res_revoke = s7_live.enforce_seam_s7_with_envelope(
            proposal_hash=PROPOSAL_HASH,
            model_id=MODEL_ID,
            message_hash=message_hash,
            signer_key=signer_key,
            context=bad_hw_ctx,
            sender=enforcer_addr,
        )
        assert res_revoke.is_revoked is True
        assert res_revoke.verdict == EnvelopeVerdict.REVOKE
        assert res_revoke.reason_code == ReasonCodes.REJECTED_SEAM_S7_ENVELOPE_HARDWARE_MISMATCH
        assert res_revoke.reason_name == "REJECTED_SEAM_S7_ENVELOPE_HARDWARE_MISMATCH"

        # Após REVOKE automático, mesmo o contexto nominal permanece revogado fail-closed.
        res_after = s7_live.verify_seam_s7_with_envelope(
            proposal_hash=PROPOSAL_HASH,
            model_id=MODEL_ID,
            message_hash=message_hash,
            signer_key=signer_key,
            context=nominal_ctx,
        )
        assert res_after.is_revoked is True
        assert res_after.reason_code == ReasonCodes.REJECTED_SEAM_S7_REVOKED
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)

    # 3. Falha RPC retorna resultado fail-closed (REVOKE + REJECTED_SEAM_S7_FAILED)
    broken_client = SeamS7Client(Web3(Web3.HTTPProvider("http://127.0.0.1:1")), seam_s7_addr)
    res_fail = broken_client.enforce_seam_s7_with_envelope(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        message_hash=message_hash,
        signer_key=signer_key,
        context=nominal_ctx,
    )
    assert res_fail.approved is False
    assert res_fail.verdict == EnvelopeVerdict.REVOKE
    assert res_fail.reason_code == ReasonCodes.REJECTED_SEAM_S7_FAILED
    assert res_fail.error_code is not None


def test_s1_policy_epoch_workload_id_and_prereg_manifest_digest_codecs() -> None:
    """Valida codecs S1 atualizados para `policyEpoch`, `workloadId` e `preregManifestDigest`."""
    client = _build_client()
    workload_id = bytes(Web3.keccak(text="workload-sgx-v1"))
    prereg_digest = bytes(Web3.keccak(text="prereg-manifest-v1"))

    # 1. policy_epoch fora de uint64 deve falhar fechado.
    for bad_epoch in (-1, 1 << 64, True):
        with pytest.raises(ValueError, match="policy_epoch"):
            client.compute_message_hash_local(
                proposal_hash=PROPOSAL_HASH,
                model_id=MODEL_ID,
                nonce=1,
                prompt=PROMPT,
                policy_epoch=bad_epoch,  # type: ignore[arg-type]
            )

    # 2. RequestV2 com policyEpoch, workloadId e preregManifestDigest altera digest e codifica 24 campos.
    base_v2 = client.sign_request_v2(
        private_key=SIGNER_PK,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=5,
        prompt=PROMPT,
        policy_epoch=1,
    )
    with_workload = client.sign_request_v2(
        private_key=SIGNER_PK,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=5,
        prompt=PROMPT,
        policy_epoch=1,
        workload_id=workload_id,
    )
    with_prereg = client.sign_request_v2(
        private_key=SIGNER_PK,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=5,
        prompt=PROMPT,
        policy_epoch=1,
        workload_id=workload_id,
        prereg_manifest_digest=prereg_digest,
    )
    assert len({base_v2.message_hash, with_workload.message_hash, with_prereg.message_hash}) == 3
    assert len(with_prereg.as_contract_tuple()) == 24
    encoded_v2 = client.encode_execute_request_v2(with_prereg)
    assert encoded_v2.startswith("0x") and len(encoded_v2) > 10

    # 3. WavsSgxTeeVerifier exige `bytes32 workloadId` em `verifyTeeAttestation`.
    wavs_abi = load_abi("WavsSgxTeeVerifier")
    verify_fn = next(
        e
        for e in wavs_abi
        if e.get("type") == "function" and e.get("name") == "verifyTeeAttestation"
    )
    assert [(i["name"], i["type"]) for i in verify_fn["inputs"]] == [
        ("proofSchemeId", "bytes32"),
        ("actionDigest", "bytes32"),
        ("proofDigest", "bytes32"),
        ("workloadId", "bytes32"),
        ("teeAttestation", "bytes"),
    ]


def test_safety_plane_client_l7_hold_and_recovery_write_abi() -> None:
    """Valida ABI canônica L7 do `SafetyPlane`, codificação calldata e despacho `eth_sendTransaction`."""
    # 1. Garante integridade dos hashes pinados e presença das novas funções L7 na ABI.
    verified = verify_pinned_abis()
    assert verified["SafetyPlane"] == (
        "82688829d1ef82c26c0e8a58ec82d7096985fff202fcfd9b684f29405c648d8b",
        "d36c77c6ed17526ea8b77ceb55f792c5abafd52ad59646b3d3ef8e62b767c938",
    )
    safety_abi = load_abi("SafetyPlane")
    fn_names = {entry["name"] for entry in safety_abi if entry.get("type") == "function"}
    for required_v5_fn in (
        "epQuorumLeashEnforced",
        "anchorEpQuorumLeashAndZombie",
        "revokeEpQuorumLeashAnchor",
        "getEpQuorumLeashZombieAnchor",
    ):
        assert required_v5_fn in fn_names, (
            f"Função ISafetyPlaneV5 ausente na ABI SafetyPlane: {required_v5_fn}"
        )
    for required_fn in (
        "canPerformContainment",
        "placeProposalHold",
        "approveRecoveryAction",
        "releaseProposalHold",
        "disarmCircuitBreaker",
        "RECOVERY_SET_GUARDIAN_AI",
        "RECOVERY_SET_AUTHORIZED_GATE",
        "RECOVERY_SET_SIGNATURE_VERIFIER",
        "RECOVERY_SET_ACTIVE_POLICY",
        "RECOVERY_SET_HEARTBEAT_CONFIG",
        "RECOVERY_SET_WINDOW_CONFIG",
        "RECOVERY_SET_MODEL_WINDOW_BUDGET",
        "RECOVERY_SET_DEFAULT_MAX_GAS",
        "RECOVERY_SET_MODEL_MAX_GAS",
        "RECOVERY_SET_STRICT_CONSENT_REGISTRY",
        "RECOVERY_SET_PROHIBITED_PII_SCOPE",
        "RECOVERY_REGISTER_CONSENT_SCOPE",
        "RECOVERY_SET_CONSENT_SCOPE",
    ):
        assert required_fn in fn_names, f"Função L7 ausente na ABI SafetyPlane: {required_fn}"

    # 2. Monta servidor JSON-RPC mock local capturando as 4 chamadas eth_sendTransaction.
    captured_requests: list[dict[str, Any]] = []

    class _MockRpcHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            method = payload.get("method")
            result: Any
            if method == "eth_sendTransaction":
                captured_requests.append(payload)
                tx_idx = len(captured_requests)
                result = f"0x{tx_idx:064x}"
            elif method == "eth_getBlockByNumber":
                result = {
                    "number": "0x1",
                    "baseFeePerGas": "0x3b9aca00",
                    "gasLimit": "0x1c9c380",
                }
            elif method == "eth_maxPriorityFeePerGas":
                result = "0x3b9aca00"
            elif method == "eth_gasPrice":
                result = "0x3b9aca00"
            else:
                result = "0x0"
            resp = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": payload.get("id", 1),
                    "result": result,
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockRpcHandler)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        safety_addr = "0x1111111111111111111111111111111111111111"
        sender_addr = "0x2222222222222222222222222222222222222222"
        w3 = Web3(Web3.HTTPProvider(f"http://{host}:{port}"))
        plane = SafetyPlaneClient(w3, safety_addr, chain_id=ARBITRUM_SEPOLIA_CHAIN_ID)

        proposal_hash = b"\x11" * 32
        reason_code = b"\x22" * 32
        action_hash = b"\x33" * 32
        proof = EnvelopeRecoveryProof(
            envelope_digest=b"\x44" * 32,
            recovery_evidence_digest=b"\x55" * 32,
            measured_at=1_700_000_123,
            signature=b"\xaa" * 65,
            pubkey=b"\xbb" * 20,
            signature_scheme=b"\x66" * 32,
        )

        # 3. Valida seletores Keccak-256 de 4 bytes e codificação ABI.
        hold_data = plane.encode_place_proposal_hold(
            proposal_hash=proposal_hash,
            reason_code=reason_code,
        )
        approve_data = plane.encode_approve_recovery_action(action_hash=action_hash)
        release_data = plane.encode_release_proposal_hold(
            proposal_hash=proposal_hash,
            proof=proof,
        )
        disarm_data = plane.encode_disarm_circuit_breaker(proof=proof)

        assert (
            hold_data[:10]
            == "0x" + Web3.keccak(text="placeProposalHold(bytes32,bytes32)").hex()[:8]
        )
        assert (
            approve_data[:10] == "0x" + Web3.keccak(text="approveRecoveryAction(bytes32)").hex()[:8]
        )
        assert (
            release_data[:10]
            == "0x"
            + Web3.keccak(
                text="releaseProposalHold(bytes32,(bytes32,bytes32,uint64,bytes,bytes,bytes32))"
            ).hex()[:8]
        )
        assert (
            disarm_data[:10]
            == "0x"
            + Web3.keccak(
                text="disarmCircuitBreaker((bytes32,bytes32,uint64,bytes,bytes,bytes32))"
            ).hex()[:8]
        )

        # 4. Valida envio de transações via eth_sendTransaction.
        tx_opts = {"gas": 300_000, "gasPrice": 1_000_000_000}
        tx1 = plane.place_proposal_hold(
            proposal_hash=proposal_hash,
            reason_code=reason_code,
            sender=sender_addr,
            tx_params=tx_opts,
        )
        tx2 = plane.approve_recovery_action(
            action_hash=action_hash,
            sender=sender_addr,
            tx_params=tx_opts,
        )
        tx3 = plane.release_proposal_hold(
            proposal_hash=proposal_hash,
            proof=proof,
            sender=sender_addr,
            tx_params=tx_opts,
        )
        tx4 = plane.disarm_circuit_breaker(
            proof=proof,
            sender=sender_addr,
            tx_params=tx_opts,
        )

        assert tx1 == bytes.fromhex(f"{1:064x}")
        assert tx2 == bytes.fromhex(f"{2:064x}")
        assert tx3 == bytes.fromhex(f"{3:064x}")
        assert tx4 == bytes.fromhex(f"{4:064x}")

        assert len(captured_requests) == 4
        expected_datas = [hold_data, approve_data, release_data, disarm_data]
        for idx, (req, expected_data) in enumerate(
            zip(captured_requests, expected_datas, strict=True)
        ):
            assert req["method"] == "eth_sendTransaction", f"método divergente no passo {idx}"
            tx_obj = req["params"][0]
            assert tx_obj["to"].lower() == safety_addr.lower()
            assert tx_obj["from"].lower() == sender_addr.lower()
            assert tx_obj["data"].lower() == expected_data.lower()
    finally:
        server.shutdown()
        server.server_close()


def test_abi_loaders_reject_duplicate_keys_and_non_finite_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor AACA/F0.1: rejeita artefatos ABI com chaves duplicadas, colisão NFC ou NaN/Infinity."""
    import hashlib

    from agievm_client.abis import compute_artifact_hashes
    from agievm_verifier import abi as verifier_abi

    malicious_payloads: list[tuple[str, bytes]] = [
        (
            "duplicate-key",
            b'{"schema_version":"agievm-abi-v1","abi":[],"abi":[{"type":"function","name":"pwn"}]}',
        ),
        (
            "nfc-collision",
            '{"schema_version":"agievm-abi-v1","caf\u00e9":1,"cafe\u0301":2,"abi":[]}'.encode(),
        ),
        (
            "nan-literal",
            b'{"schema_version":"agievm-abi-v1","abi":[{"type":"function","cost":NaN}]}',
        ),
        (
            "infinity-literal",
            b'{"schema_version":"agievm-abi-v1","abi":[{"type":"function","cost":Infinity}]}',
        ),
    ]

    # 1. agievm_client.abis.compute_artifact_hashes deve rejeitar fail-closed todos os payloads.
    for label, raw_bytes in malicious_payloads:
        with pytest.raises(ValueError, match="FAIL_CLOSED") as exc_info:
            compute_artifact_hashes(raw_bytes)
        assert "FAIL_CLOSED" in str(exc_info.value), label

    # 2. agievm_verifier.abi.verify_pinned_abis deve rejeitar fail-closed artefatos adulterados.
    for label, raw_bytes in malicious_payloads:
        case_dir = tmp_path / label
        abi_dir = case_dir / "abi"
        abi_dir.mkdir(parents=True, exist_ok=True)
        artifact_path = abi_dir / "IChatModel.json"
        artifact_path.write_bytes(raw_bytes)
        manifest = {
            "schema_version": verifier_abi.EXPECTED_ABI_SCHEMA_VERSION,
            "contracts": {
                "IChatModel": {
                    "file": "IChatModel.json",
                    "file_sha256": hashlib.sha256(raw_bytes).hexdigest(),
                    "abi_sha256": hashlib.sha256(b"[]").hexdigest(),
                }
            },
        }
        (abi_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

        monkeypatch.setattr(verifier_abi.resources, "files", lambda _pkg, _d=case_dir: _d)
        verifier_abi.load_abi_manifest.cache_clear()
        try:
            with pytest.raises(verifier_abi.AbiError, match="FAIL_CLOSED"):
                verifier_abi.verify_pinned_abis()
        finally:
            verifier_abi.load_abi_manifest.cache_clear()


def test_agievm_client_strict_hex_rejects_whitespace_padding() -> None:
    """Teste consumidor fail-closed: rejeita whitespace interno nos 4 pontos `bytes.fromhex()` de `agievm_client`."""
    from agievm_client import cli, client, constants, crypto

    spaced_bytes32 = "0x" + "  ".join(["aa"] * 32)
    spaced_short = "0xab  cd"

    for payload in (spaced_bytes32, spaced_short):
        with pytest.raises(ValueError):
            crypto._as_bytes32(payload, "proposal_hash")

        with pytest.raises(ValueError):
            constants.decode_reason_code(payload)

        with pytest.raises(cli._CliUsageError):
            cli._parse_bytes32(payload, field_name="--proposal-hash", command="evaluate")

        with pytest.raises(ValueError):
            client._from_hex(payload)

    # Controles positivos: entradas hexadecimais ASCII estritas permanecem válidas.
    valid_hex_32 = "0x" + ("aa" * 32)
    assert crypto._as_bytes32(valid_hex_32, "proposal_hash") == b"\xaa" * 32
    assert constants.decode_reason_code("0x" + ReasonCodes.APPROVED.hex()) == "APPROVED"
    assert (
        cli._parse_bytes32(valid_hex_32, field_name="--proposal-hash", command="evaluate")
        == b"\xaa" * 32
    )
    assert client._from_hex("0xabcd") == b"\xab\xcd"
