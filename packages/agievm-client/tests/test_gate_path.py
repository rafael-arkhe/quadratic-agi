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
            "e9fdc303eab290675fa1eebb150b3675648acd41d8ca9893ae0413e9cfa9e9a1",
            "10891f5d85b98c33061fdb0056fc8795430a8072c33529be0c2516d368ddf856",
        ),
        "AegisPolicyRegistry": (
            "183ef67827d8c6399f1f5679e9d006a0c6fa6d1fb2c611058dda359c84fbcece",
            "45a83519d17d435271643f3276d3d106967c52fbd50da5b4fadf7983c6ac7cf1",
        ),
        "AgiN1GateFacade": (
            "8d3224417ba1d12d4a9008b897f1f376d2ba324b631d43e9ca473a1f5f36b573",
            "33ee82a1689598cb0c44e535f5653890e91eb6158189f68782f710c0bda3a0cf",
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
            "3f08c0879a741a79610516907cc126cab874716253a0ceedf75037d36b631f1c",
            "e027dac48e92d1d19cd68bd636909fa9e14db7c066e322d643f9c7fa4696e0b8",
        ),
        "ISeamS6": (
            "bfd399f1c2b85f67690f1e00969796e3f15a7b53841f529674a0fd02fd2b0bf0",
            "e8362f6622f912f5733fad228b6a2fdc49ada0bf830a86ef6fcab02973f7ce2f",
        ),
        "LeanIMTPlus": (
            "51740c7616c2267d80e83903d564f1b5b0f08676ef26da82bccd4fe48580066a",
            "bf5ced2d78d4219391d7e56b65e92fc0a29eb69348115d06dcc8a79ffb6ee9ca",
        ),
        "MetacognitiveGate": (
            "8f9cae693698430c52520149be89a956987907cba2402d94c4259526c3801d89",
            "60af992b86c6cba14b66170713980a2164e81aed88000e7e3893a46c87f403ea",
        ),
        "ModelRegistry": (
            "30a6be1e3bc65e8f9554839e48b873280a132326cde8d2f0cf8164b473bb5270",
            "def885030bd837e30843d1653eee0ecc414fd197deaaf057c39f4f6ed189ca2e",
        ),
        "PqStarkVerifierAdapter": (
            "db827f5b84f3158cf2f6532fa332d178157c2f551e079bcfba742d97ea0a58ea",
            "7042c8caee2772ebe2dd5c241a6d28721669c149fed68a2b63a4cfb980538552",
        ),
        "ProofSchemeRouter": (
            "d3133ee5a48dc1d126e62daf13161d71c0978119fd836834cb1ac7fef3030cb5",
            "dcfc6f960c27d0061d35ee0647da28551a322207d360a949d901701a7b6f6c96",
        ),
        "SafetyPlane": (
            "04dd38be228d57be8df70535284d74594f64f92a5170d7b4f1f5339e02ee944b",
            "15b480a81b893d5b9d0b510678be03a1514d25ea0b359e7f749bb5178f5b9f36",
        ),
        "Uni7BridgeReceiver": (
            "a3fb75bba8fc4c1ae2a7d045e07a202065b6c62b18e1ff017c075456a560f5ce",
            "7ad077b1602b66cce581c2d4c611af22993cd967259b69aa7466207f21503a7f",
        ),
        "WavsSgxTeeVerifier": (
            "f6f702e745111efe5bf62c932b944c84aa039009a6eacf7434a4fb363fb68fb7",
            "b57c6967d1812a9294c11e1ec04057dd9917e3f58cebe9d0b806241c18fab487",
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
