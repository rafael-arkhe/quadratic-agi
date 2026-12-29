"""Testes unitários rápidos (Nível 1) do copiloto AGI-N1 sem dependência de Foundry.

Usa exclusivamente o dublê isolado em `tests/unit/fakes/anvil_double.py` (alinhado à ABI
canônica `AgiN1GateFacade` / `agi-n1-abi-v1` de 19 campos e evento `AgiN1ReceiptSealed`)
para fornecer feedback local imediato em segundos.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from agi_core.copilot.mock_backend import DEFAULT_MODEL_VERSION, MockCopilotBackend
from agi_core.copilot.propose import (
    ActionGateCopilotClient,
    build_default_compliance_context,
    encode_compute_signing_digest_calldata,
    encode_proposal_tuple,
    encode_tuple,
    load_action_gate_abi,
    private_key_to_address,
)
from agi_core.copilot.schemas import (
    REASON_APPROVED,
    REASON_REJECTED_COMPLIANCE_VIOLATION,
    REASON_REJECTED_INDETERMINATE,
    ZERO_BYTES32,
    HumanDecision,
    N1Proposal,
    OnChainReceipt,
)

from tests.unit.fakes.anvil_double import (
    GATE_ADDRESS,
    LocalAnvilActionGateNode,
    serve_local_anvil_double,
)

UNIT_TEST_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
REPO_ROOT = Path(__file__).resolve().parents[2]
VERIFIER_SCRIPT = REPO_ROOT / "scripts" / "verify_proposal_receipt.py"


@pytest.fixture()
def unit_double() -> tuple[LocalAnvilActionGateNode, str]:
    with serve_local_anvil_double() as (node, rpc_url):
        yield node, rpc_url


def test_schemas_reexports_canonical_keccak256_from_receipt_kernel() -> None:
    """Valida contrato público `__all__` e re-exportação canônica de `keccak256_hex` (sem `keccak256`)."""
    from agi_core import receipt_kernel
    from agi_core.copilot import schemas

    assert "keccak256" not in schemas.__all__
    assert not hasattr(schemas, "keccak256")
    assert "keccak256_hex" in schemas.__all__
    for symbol in schemas.__all__:
        assert hasattr(schemas, symbol), f"Símbolo ausente em schemas.__all__: {symbol}"

    assert schemas.keccak256_hex is receipt_kernel.keccak256_hex
    assert receipt_kernel.keccak256(b"") == bytes.fromhex(schemas.keccak256_hex(b"")[2:])


def test_unit_abi_loader_verifies_agi_n1_v1_manifest() -> None:
    bundle = load_action_gate_abi()
    assert bundle["schema_version"] == "agi-n1-abi-v1"
    assert bundle["contract"] == "AgiN1GateFacade"
    assert len(bundle["abi_sha256"]) == 64
    assert len(bundle["file_sha256"]) == 64
    assert "computeSigningDigest" in bundle["selectors"]
    assert "evaluateProposalWithCompliance" in bundle["selectors"]
    assert "AgiN1ReceiptSealed" in bundle["event_topics"]


def test_unit_abi_loader_verifies_agi_n1_gate_facade_contract(tmp_path: Path) -> None:
    facade_abi = [
        {
            "type": "function",
            "name": "computeSigningDigest",
            "inputs": [{"name": "proposalHash", "type": "bytes32"}],
            "outputs": [{"name": "", "type": "bytes32"}],
        },
        {
            "type": "function",
            "name": "evaluateProposalWithCompliance",
            "inputs": [
                {"name": "proposalHash", "type": "bytes32"},
                {"name": "complianceHash", "type": "bytes32"},
                {"name": "signature", "type": "bytes"},
            ],
            "outputs": [{"name": "approved", "type": "bool"}],
        },
        {
            "type": "event",
            "name": "AgiN1ReceiptSealed",
            "anonymous": False,
            "inputs": [{"name": "receiptHash", "type": "bytes32", "indexed": True}],
        },
    ]
    canonical = json.dumps(facade_abi, separators=(",", ":"), sort_keys=True).encode("utf-8")
    abi_sha256 = hashlib.sha256(canonical).hexdigest()
    abi_payload = (
        json.dumps(
            {
                "schema_version": "agi-n1-abi-v1",
                "contract": "AgiN1GateFacade",
                "abi_sha256": abi_sha256,
                "abi": facade_abi,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    abi_file = tmp_path / "AgiN1GateFacade.json"
    abi_file.write_text(abi_payload, encoding="utf-8")
    file_sha256 = hashlib.sha256(abi_file.read_bytes()).hexdigest()
    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": "agi-n1-abi-v1",
                "contracts": {
                    "AgiN1GateFacade": {
                        "file": "AgiN1GateFacade.json",
                        "abi_sha256": abi_sha256,
                        "file_sha256": file_sha256,
                    }
                },
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    bundle = load_action_gate_abi(abi_file)
    assert bundle["contract"] == "AgiN1GateFacade"
    assert bundle["abi_sha256"] == abi_sha256
    assert "computeSigningDigest" in bundle["selectors"]
    assert "evaluateProposalWithCompliance" in bundle["selectors"]
    assert "AgiN1ReceiptSealed" in bundle["event_topics"]

    incomplete_abi = [
        entry for entry in facade_abi if entry["name"] != "evaluateProposalWithCompliance"
    ]
    incomplete_sha = hashlib.sha256(
        json.dumps(incomplete_abi, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()
    bad_file = tmp_path / "IncompleteFacade.json"
    bad_file.write_text(
        json.dumps(
            {
                "schema_version": "agi-n1-abi-v1",
                "contract": "AgiN1GateFacade",
                "abi_sha256": incomplete_sha,
                "abi": incomplete_abi,
            }
        ),
        encoding="utf-8",
    )
    bad_file_sha256 = hashlib.sha256(bad_file.read_bytes()).hexdigest()
    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": "agi-n1-abi-v1",
                "contracts": {
                    "AgiN1GateFacade": {
                        "file": "IncompleteFacade.json",
                        "abi_sha256": incomplete_sha,
                        "file_sha256": bad_file_sha256,
                    }
                },
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="evaluateProposalWithCompliance"):
        load_action_gate_abi(bad_file)


def test_unit_client_fail_closed_routing_and_14_field_receipt(
    unit_double: tuple[LocalAnvilActionGateNode, str],
) -> None:
    node, unit_double_rpc = unit_double
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=11)
    client = ActionGateCopilotClient(
        rpc_url=unit_double_rpc,
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        runtime_client=node,
    )

    def attendant(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        return HumanDecision(
            decision_id=f"hd-unit-{prop.proposal_id}",
            proposal_id=prop.proposal_id,
            receipt_hash=rec.receipt_hash,
            attendant_id="attendant-unit-01",
            accepted=True,
            rationale_code="UNIT_APPROVED",
        )

    with pytest.warns(DeprecationWarning, match="agi-n1-facade-compat-v1"):
        approved = client.propose_and_deliver(
            backend.generate_proposal("approved"), attendant_callback=attendant
        )
    assert approved.receipt.approved is True
    assert approved.receipt.signature_valid is True
    assert approved.receipt.to_dict()["signature_valid"] is True
    assert OnChainReceipt.from_dict(approved.receipt.to_dict()).signature_valid is True
    assert approved.receipt.decision_code == REASON_APPROVED
    assert approved.receipt.model_version == DEFAULT_MODEL_VERSION
    assert approved.receipt.pii_commitment != ZERO_BYTES32
    assert approved.receipt.regulatory_trail_hash != ZERO_BYTES32
    assert approved.receipt.pinned_model_id != ZERO_BYTES32
    assert approved.forwarded_to_attendant is True

    with pytest.warns(DeprecationWarning, match="agi-n1-facade-compat-v1"):
        veto = client.propose_and_deliver(
            backend.generate_proposal("rejected_safety_veto"), attendant_callback=attendant
        )
    assert veto.receipt.approved is False
    assert veto.receipt.decision_code == REASON_REJECTED_COMPLIANCE_VIOLATION
    assert veto.forwarded_to_attendant is False
    assert veto.human_decision is None


def test_unit_unreachable_rpc_fails_closed_indeterminate() -> None:
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=22)
    client = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:1",
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        timeout_secs=0.2,
    )
    outcome = client.propose_and_deliver(backend.generate_proposal("approved"))
    assert outcome.receipt.approved is False
    assert outcome.receipt.signature_valid is False
    assert outcome.receipt.to_dict()["signature_valid"] is False
    assert outcome.receipt.decision_code == REASON_REJECTED_INDETERMINATE
    assert outcome.forwarded_to_attendant is False
    assert outcome.human_decision is None


def test_unit_client_rejects_abi_arity_mismatch_before_eth_call(tmp_path: Path) -> None:
    """Divergência de aridade na ABI deve levantar ValueError antes do eth_call (nunca mascarar como REJECTED_INDETERMINATE)."""
    drifted_abi = [
        {
            "type": "function",
            "name": "computeSigningDigest",
            "inputs": [{"name": "proposalHash", "type": "bytes32"}],
            "outputs": [{"name": "", "type": "bytes32"}],
        },
        {
            "type": "function",
            "name": "evaluateProposalWithCompliance",
            "inputs": [
                {"name": "proposal", "type": "bytes32"},
                {"name": "compliance", "type": "bytes32"},
                {"name": "signature", "type": "bytes"},
            ],
            "outputs": [{"name": "approved", "type": "bool"}],
        },
        {
            "type": "event",
            "name": "AgiN1ReceiptSealed",
            "anonymous": False,
            "inputs": [{"name": "receiptHash", "type": "bytes32", "indexed": True}],
        },
    ]
    canonical = json.dumps(drifted_abi, separators=(",", ":"), sort_keys=True).encode("utf-8")
    abi_sha256 = hashlib.sha256(canonical).hexdigest()
    abi_file = tmp_path / "AgiN1GateFacade.json"
    abi_file.write_text(
        json.dumps(
            {
                "schema_version": "agi-n1-abi-v1",
                "contract": "AgiN1GateFacade",
                "abi_sha256": abi_sha256,
                "abi": drifted_abi,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    file_sha256 = hashlib.sha256(abi_file.read_bytes()).hexdigest()
    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": "agi-n1-abi-v1",
                "contracts": {
                    "AgiN1GateFacade": {
                        "file": "AgiN1GateFacade.json",
                        "abi_sha256": abi_sha256,
                        "file_sha256": file_sha256,
                    }
                },
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    signer_addr = private_key_to_address(UNIT_TEST_PK)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=33)
    client = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:1",
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        abi_path=abi_file,
        timeout_secs=0.2,
    )
    with pytest.raises(ValueError, match="computeSigningDigest"):
        client.submit_proposal(backend.generate_proposal("approved"))


def test_unit_compute_signing_digest_calldata_encodes_proposal_and_compliance() -> None:
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=33)
    proposal = backend.generate_proposal("approved")
    compliance = build_default_compliance_context(proposal)
    abi_bundle = load_action_gate_abi()
    selector = abi_bundle["selectors"]["computeSigningDigest"]

    calldata_hex = encode_compute_signing_digest_calldata(
        proposal, compliance, selector, nonce=1, abi_bundle=abi_bundle
    )
    calldata = bytes.fromhex(calldata_hex[2:])
    assert calldata[:4] == selector
    body = calldata[4:]
    # Cabeçalho ABI: 1 offset de Proposal + 7 palavras estáticas de ComplianceContext = 8 * 32 bytes.
    assert len(body) >= 8 * 32
    prop_offset = int.from_bytes(body[:32], "big")
    assert prop_offset == 8 * 32
    assert "0x" + body[32:64].hex() == compliance.consent_scope
    assert "0x" + body[64:96].hex() == compliance.pii_commitment
    assert "0x" + body[96:128].hex() == compliance.regulatory_trail_hash
    assert (int.from_bytes(body[128:160], "big") != 0) is compliance.pii_exposed
    assert (int.from_bytes(body[160:192], "big") != 0) is compliance.pii_sanitized
    assert (int.from_bytes(body[192:224], "big") != 0) is compliance.decree13135_human_oversight
    assert (int.from_bytes(body[224:256], "big") != 0) is compliance.lgpd_anonymization_opinion


def test_unit_anvil_double_rejects_compute_signing_digest_without_compliance_context() -> None:
    """Dublê estrito rejeita calldata de 1 argumento (apenas Proposal) para computeSigningDigest."""
    from tests.unit.fakes.anvil_double import LocalAnvilActionGateNode

    node = LocalAnvilActionGateNode()
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    proposal = MockCopilotBackend(signer_address=signer_addr, seed=44).generate_proposal("approved")
    legacy_one_arg_body = encode_tuple([(True, encode_proposal_tuple(proposal, nonce=1))])
    legacy_calldata = "0x" + (node.compute_digest_selector + legacy_one_arg_body).hex()

    with pytest.raises(ValueError, match="tupla única rejeitada"):
        node.handle_rpc("eth_call", [{"to": GATE_ADDRESS, "data": legacy_calldata}, "latest"])


def test_unit_external_verifier_approves_onchain_receipt_to_dict(
    unit_double: tuple[LocalAnvilActionGateNode, str], tmp_path: Path
) -> None:
    """`scripts/verify_proposal_receipt.py` aprova diretamente `OnChainReceipt.to_dict()` em processo isolado."""
    node, unit_double_rpc = unit_double
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=55)
    client = ActionGateCopilotClient(
        rpc_url=unit_double_rpc,
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        runtime_client=node,
    )
    outcome = client.propose_and_deliver(backend.generate_proposal("approved"))
    assert outcome.receipt.approved is True
    assert outcome.receipt.signature_valid is True

    receipt_file = tmp_path / "unit_approved_receipt.json"
    receipt_file.write_text(
        json.dumps(outcome.receipt.to_dict(), indent=2, sort_keys=True),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            sys.executable,
            str(VERIFIER_SCRIPT),
            "--receipt",
            str(receipt_file),
            "--rpc-url",
            unit_double_rpc,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"STDOUT={proc.stdout}\nSTDERR={proc.stderr}"
    assert "agi_core.copilot_loaded=False" in proc.stdout


def test_unit_isolated_verifier_validates_19_field_receipt_and_rejects_tampering(
    unit_double: tuple[LocalAnvilActionGateNode, str], tmp_path: Path
) -> None:
    """Valida `scripts/verify_proposal_receipt.py` contra evento `AgiN1ReceiptSealed` de 19 campos."""
    node, unit_double_rpc = unit_double
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=33)
    client = ActionGateCopilotClient(
        rpc_url=unit_double_rpc,
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        runtime_client=node,
    )

    approved = client.propose_and_deliver(backend.generate_proposal("approved"))
    veto = client.propose_and_deliver(backend.generate_proposal("rejected_safety_veto"))

    for label, receipt in (("approved", approved.receipt), ("veto", veto.receipt)):
        receipt_file = tmp_path / f"unit_{label}.json"
        payload = receipt.to_dict()
        assert payload["signature_valid"] is True
        receipt_file.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFIER_SCRIPT),
                "--receipt",
                str(receipt_file),
                "--rpc-url",
                unit_double_rpc,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, (
            f"Verificador falhou para {label}: stdout={proc.stdout}\nstderr={proc.stderr}"
        )
        assert "agi_core.copilot_loaded=False" in proc.stdout

    for label, patch in (
        ("bad_receipt_hash", {"receipt_hash": "0x" + "11" * 32}),
        ("bad_proposal_hash", {"proposal_hash": "0x" + "22" * 32}),
        ("bad_model_id", {"model_id": "0x" + "33" * 32}),
        ("bad_pii_commitment", {"pii_commitment": "0x" + "44" * 32}),
        ("bad_pinned_model_id", {"pinned_model_id": "0x" + "55" * 32}),
        ("bad_tx_hash", {"tx_hash": "0x" + "66" * 32}),
        ("bad_signature_valid", {"signature_valid": False}),
    ):
        tampered = approved.receipt.to_dict()
        tampered.update(patch)
        tampered_file = tmp_path / f"unit_tampered_{label}.json"
        tampered_file.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFIER_SCRIPT),
                "--receipt",
                str(tampered_file),
                "--rpc-url",
                unit_double_rpc,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0, f"Verificador deveria rejeitar adulteração em {label}"

    # Confirma guarda constitucional: pré-carregar agi_core.copilot falha fechado (exit 2).
    script_dir = str(VERIFIER_SCRIPT.parent)
    isolation_probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                f"import sys, types; sys.path.insert(0, {script_dir!r}); "
                "sys.modules['agi_core.copilot'] = types.ModuleType('agi_core.copilot'); "
                "import verify_proposal_receipt as v; "
                "raise SystemExit(v.main(['--receipt', 'nao-usado.json', '--rpc-url', 'http://127.0.0.1:1']))"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert isolation_probe.returncode == 2
    assert "agi_core.copilot" in isolation_probe.stderr


def test_unit_copilot_imports_cleanly_and_selector_parity_with_receipt_kernel() -> None:
    """Garante importação limpa de `agi_core.copilot` e paridade de seletores via `receipt_kernel`."""
    import agi_core.copilot.propose as copilot_propose
    import agi_core.copilot.schemas as copilot_schemas
    import agi_core.receipt_kernel as receipt_kernel

    assert "keccak256" in receipt_kernel.__all__
    assert "keccak256_hex" in receipt_kernel.__all__
    assert not hasattr(copilot_schemas, "keccak256")
    assert copilot_schemas.keccak256_hex is receipt_kernel.keccak256_hex
    assert copilot_propose.keccak256 is receipt_kernel.keccak256

    agi_core_src = str(REPO_ROOT / "packages" / "agi-core" / "src")
    env = dict(os.environ)
    existing_pypath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{agi_core_src}{os.pathsep}{existing_pypath}" if existing_pypath else agi_core_src
    )
    import_probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import agi_core.copilot as copilot, "
                "agi_core.copilot.propose as propose, "
                "agi_core.copilot.schemas as schemas, "
                "agi_core.receipt_kernel as kernel; "
                "assert not hasattr(schemas, 'keccak256'); "
                "assert schemas.keccak256_hex is kernel.keccak256_hex; "
                "assert propose.keccak256 is kernel.keccak256; "
                "assert hasattr(copilot, 'ActionGateCopilotClient')"
            ),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert import_probe.returncode == 0, (
        f"Importação limpa de agi_core.copilot falhou: "
        f"stdout={import_probe.stdout}\nstderr={import_probe.stderr}"
    )

    bundle = load_action_gate_abi()
    assert (
        bundle["event_topics"]["AgiN1ReceiptSealed"] == receipt_kernel.AGI_N1_RECEIPT_SEALED_TOPIC0
    )
    for fn_name in ("computeSigningDigest", "evaluateProposalWithCompliance"):
        entry = next(
            item
            for item in bundle["abi"]
            if item.get("type") == "function" and item.get("name") == fn_name
        )
        sig = copilot_propose._abi_entry_signature(entry)
        expected_selector = receipt_kernel.keccak256(sig.encode("utf-8"))[:4]
        assert len(expected_selector) == 4
        assert bundle["selectors"][fn_name] == expected_selector

    model_id_sig = b"computeModelId(string,string)"
    assert (
        receipt_kernel.keccak256(model_id_sig).hex()
        == receipt_kernel.keccak256_hex(model_id_sig)[2:]
    )


def test_unit_single_source_abi_readers_and_facade_decoder() -> None:
    """Confirma fonte única canônica dos leitores ABI em `receipt_kernel` e de `decode_facade_decision` em `facade_adapter`."""
    import agi_core.copilot.facade_adapter as facade_adapter
    import agi_core.copilot.propose as copilot_propose
    import agi_core.receipt_kernel as receipt_kernel

    canonical_readers = (
        "read_abi_word",
        "read_abi_uint",
        "read_abi_bytes32",
        "read_abi_dynamic_bytes",
    )
    for symbol in canonical_readers:
        assert symbol in receipt_kernel.__all__, f"{symbol} ausente em receipt_kernel.__all__"
        assert callable(getattr(receipt_kernel, symbol))

    # Semântica fail-closed dos leitores ABI canônicos.
    with pytest.raises(ValueError, match="truncado"):
        receipt_kernel.read_abi_word(b"\x00" * 31, 0)
    with pytest.raises(ValueError, match="negativo"):
        receipt_kernel.read_abi_word(b"\x00" * 32, -1)
    with pytest.raises(ValueError, match="truncado"):
        receipt_kernel.read_abi_dynamic_bytes(b"\x00" * 16, 0)
    with pytest.raises(ValueError, match="truncado"):
        receipt_kernel.read_abi_dynamic_bytes(b"\x00" * 32, -1)
    with pytest.raises(ValueError, match="truncado"):
        receipt_kernel.read_abi_dynamic_bytes((64).to_bytes(32, "big") + b"\xaa" * 10, 0)

    # Identidade canônica única de decode_facade_decision.
    assert "decode_facade_decision" in facade_adapter.__all__
    assert copilot_propose.decode_facade_decision is facade_adapter.decode_facade_decision

    # Análise AST em copilot/: nenhuma redefinição local de leitores ABI e definição única de decode_facade_decision.
    forbidden_local_readers = {
        "_read_word",
        "_read_uint",
        "_read_bytes32",
        "_read_dynamic_bytes",
        *canonical_readers,
    }
    copilot_dir = REPO_ROOT / "packages" / "agi-core" / "src" / "agi_core" / "copilot"
    decoder_defs: list[str] = []
    for py_file in sorted(copilot_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                assert node.name not in forbidden_local_readers, (
                    f"Redefinição local proibida de leitor ABI '{node.name}' em {py_file.name}:{node.lineno}"
                )
                if node.name == "decode_facade_decision":
                    decoder_defs.append(py_file.name)

    assert decoder_defs == ["facade_adapter.py"], (
        f"decode_facade_decision deve ter definição única em facade_adapter.py, encontrado em: {decoder_defs}"
    )

    # Confirma isolamento da TCB em tools/agievm_verifier/ (zero imports de agi_core).
    verifier_dir = REPO_ROOT / "tools" / "agievm_verifier" / "src"
    for py_file in sorted(verifier_dir.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("agi_core"), (
                        f"TCB isolada violada em {py_file}: import {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith("agi_core"), (
                    f"TCB isolada violada em {py_file}: from {node.module} import ..."
                )


def test_copilot_resumes_from_langgraph_checkpoint_with_multimodal_digest(
    unit_double: tuple[LocalAnvilActionGateNode, str], tmp_path: Path
) -> None:
    """Copiloto acopla `LangGraphRunner` + `MultimodalInputBridge`, retoma checkpoint e vincula digests ao recibo."""
    from agi_core.langgraph_contract import (
        CheckpointerKind,
        LangGraphContractError,
        MediaModality,
        MultimodalAttachment,
    )
    from agi_core.langgraph_runner import LangGraphRunner, MultimodalInputBridge
    from agi_core.vision_ocr import build_deterministic_png_bytes

    node, unit_double_rpc = unit_double
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=77)
    bridged_modalities: list[str] = []
    bridge = MultimodalInputBridge(
        processor=lambda item: (
            bridged_modalities.append(item.modality.value)
            or {
                "modality": item.modality.value,
                "sha256_prefix": item.content_sha256[:16],
            }
        )
    )
    runner = LangGraphRunner(
        checkpointer_kind=CheckpointerKind.MEMORY,
        multimodal_bridge=bridge,
    )
    client = ActionGateCopilotClient(
        rpc_url=unit_double_rpc,
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        runtime_client=node,
        graph_runner=runner,
    )
    assert client.graph_runner is runner

    def attendant(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        return HumanDecision(
            decision_id=f"hd-lg-{prop.proposal_id}",
            proposal_id=prop.proposal_id,
            receipt_hash=rec.receipt_hash,
            attendant_id="attendant-langgraph-01",
            accepted=True,
            rationale_code="LANGGRAPH_MULTIMODAL_APPROVED",
        )

    thread_id = "thread-copilot-langgraph-001"
    image_attachment = MultimodalAttachment.from_bytes(
        modality=MediaModality.IMAGE,
        mime_type="image/png",
        payload=build_deterministic_png_bytes(
            width=240,
            height=90,
            ocr_text="COMPROVANTE N1 #7701",
            bbox=(10, 12, 180, 28),
            confidence=0.96,
        ),
        storage_uri="s3://arkhe-evidence/copilot/frame-01.png",
        metadata={"source": "ticket-upload"},
    )
    proposal_turn1 = backend.generate_proposal("approved")
    outcome_turn1 = client.propose_and_deliver(
        proposal_turn1,
        attendant_callback=attendant,
        thread_id=thread_id,
        step_input="triar chamado com comprovante visual",
        attachments=(image_attachment,),
    )
    assert outcome_turn1.receipt.approved is True
    assert outcome_turn1.forwarded_to_attendant is True
    assert outcome_turn1.human_decision is not None
    assert outcome_turn1.graph_result is not None
    assert outcome_turn1.graph_result.output_payload["grounded_regions"] == [
        {
            "bbox": [10, 12, 180, 28],
            "confidence": 0.96,
            "image_sha256": image_attachment.content_sha256,
            "text": "COMPROVANTE N1 #7701",
        }
    ]
    assert outcome_turn1.graph_thread_id == thread_id
    assert outcome_turn1.graph_resumed_from_checkpoint is False
    assert outcome_turn1.graph_checkpoint_id is not None
    assert outcome_turn1.graph_state_digest_sha256 == runner.get_state_digest(thread_id)
    assert (
        outcome_turn1.receipt.graph_state_digest == outcome_turn1.graph_result.state_digest_sha256
    )
    assert outcome_turn1.receipt.graph_checkpoint_id == outcome_turn1.graph_result.checkpoint_id
    assert outcome_turn1.receipt.graph_attachment_digests == (
        image_attachment.canonical_digest_sha256(),
    )
    assert outcome_turn1.graph_attachment_digests == (image_attachment.canonical_digest_sha256(),)
    assert "0x" + outcome_turn1.graph_state_digest_sha256 in outcome_turn1.proposal.evidence_refs
    assert "0x" + image_attachment.canonical_digest_sha256() in outcome_turn1.proposal.evidence_refs

    audio_attachment = MultimodalAttachment.from_bytes(
        modality=MediaModality.AUDIO,
        mime_type="audio/wav",
        payload=b"RIFF\x24\x00\x00\x00WAVEfmt arkhe-copilot-voice-02",
        storage_uri="s3://arkhe-evidence/copilot/voice-02.wav",
        metadata={"channel": "n1-call"},
    )
    proposal_turn2 = backend.generate_proposal("approved")
    outcome_turn2 = client.propose_and_deliver(
        proposal_turn2,
        attendant_callback=attendant,
        thread_id=thread_id,
        step_input="confirmar retomada com transcrição de áudio",
        attachments=(audio_attachment,),
        resume_from_checkpoint=True,
    )
    assert outcome_turn2.receipt.approved is True
    assert outcome_turn2.forwarded_to_attendant is True
    assert outcome_turn2.human_decision is not None
    assert outcome_turn2.graph_result is not None
    assert outcome_turn2.graph_result.resumed_from_checkpoint is True
    assert outcome_turn2.graph_result.output_payload["turn"] == 2
    assert outcome_turn2.graph_result.output_payload["modalities"] == ["audio", "image"]
    assert outcome_turn2.graph_thread_id == thread_id
    assert outcome_turn2.graph_resumed_from_checkpoint is True
    assert outcome_turn2.graph_checkpoint_id is not None
    assert outcome_turn2.graph_checkpoint_id != outcome_turn1.graph_checkpoint_id
    assert outcome_turn2.graph_state_digest_sha256 is not None
    assert outcome_turn2.graph_state_digest_sha256 != outcome_turn1.graph_state_digest_sha256
    assert outcome_turn2.graph_state_digest_sha256 == runner.get_state_digest(thread_id)
    assert (
        outcome_turn2.receipt.graph_state_digest == outcome_turn2.graph_result.state_digest_sha256
    )
    assert outcome_turn2.receipt.graph_checkpoint_id == outcome_turn2.graph_result.checkpoint_id
    assert outcome_turn2.receipt.graph_attachment_digests == (
        image_attachment.canonical_digest_sha256(),
        audio_attachment.canonical_digest_sha256(),
    )
    assert outcome_turn2.graph_attachment_digests == (
        image_attachment.canonical_digest_sha256(),
        audio_attachment.canonical_digest_sha256(),
    )
    assert bridged_modalities == ["image", "audio"]
    assert "0x" + outcome_turn2.graph_state_digest_sha256 in outcome_turn2.proposal.evidence_refs
    assert "0x" + image_attachment.canonical_digest_sha256() in outcome_turn2.proposal.evidence_refs
    assert "0x" + audio_attachment.canonical_digest_sha256() in outcome_turn2.proposal.evidence_refs
    assert len(runner.get_checkpoint_history(thread_id)) >= 2

    # Round-trip de serialização preserva `graph_state_digest` e continua aprovado pelo verificador isolado.
    receipt_dict = outcome_turn2.receipt.to_dict()
    assert receipt_dict["graph_state_digest"] == outcome_turn2.graph_result.state_digest_sha256
    assert OnChainReceipt.from_dict(receipt_dict).graph_state_digest == (
        outcome_turn2.graph_result.state_digest_sha256
    )
    receipt_file = tmp_path / "copilot_langgraph_receipt.json"
    receipt_file.write_text(json.dumps(receipt_dict, indent=2, sort_keys=True), encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable,
            str(VERIFIER_SCRIPT),
            "--receipt",
            str(receipt_file),
            "--rpc-url",
            unit_double_rpc,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"STDOUT={proc.stdout}\nSTDERR={proc.stderr}"
    assert "agi_core.copilot_loaded=False" in proc.stdout

    # Comportamento fail-closed: thread_id sem graph_runner ou retomada de thread inexistente.
    client_without_runner = ActionGateCopilotClient(
        rpc_url=unit_double_rpc,
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        runtime_client=node,
    )
    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED: graph_runner"):
        client_without_runner.propose_and_deliver(
            backend.generate_proposal("approved"),
            thread_id="thread-sem-runner",
        )
    with pytest.raises(LangGraphContractError, match="FAIL_CLOSED"):
        client.propose_and_deliver(
            backend.generate_proposal("approved"),
            thread_id="thread-inexistente-checkpoint",
            resume_from_checkpoint=True,
        )


def test_unit_operational_envelope_contract_and_fail_closed_fallbacks(
    unit_double: tuple[LocalAnvilActionGateNode, str],
) -> None:
    """Valida contrato do envelope operacional (`p99 <= 100 ms`), orçamento RPC e fallback `REJECTED_INDETERMINATE`."""
    import time

    from agi_core.copilot.propose import (
        DEFAULT_MAX_P99_MS,
        OperationalEnvelopeConfig,
        OperationalEnvelopeResult,
    )
    from agi_core.copilot.schemas import ProposalOutcome

    node, unit_double_rpc = unit_double
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=88)

    # Teto canônico de 100 ms não aceita relaxamento nem valores inválidos.
    assert OperationalEnvelopeConfig().max_p99_ms == DEFAULT_MAX_P99_MS == 100.0
    with pytest.raises(ValueError, match="relaxamento post-hoc proibido"):
        OperationalEnvelopeConfig(max_p99_ms=120.0)
    with pytest.raises(ValueError, match="finito e positivo"):
        OperationalEnvelopeConfig(max_p99_ms=0.0)

    # Cliente padrão impõe teto de timeout <= 0.1s (elimina timeout solto de 10s).
    client = ActionGateCopilotClient(
        rpc_url=unit_double_rpc,
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        runtime_client=node,
    )
    assert client.timeout_secs <= 0.1
    healthy = client.propose_and_deliver(backend.generate_proposal("approved"))
    assert healthy.receipt.approved is True
    assert healthy.operational_envelope is not None
    assert healthy.operational_envelope.within_envelope is True
    assert healthy.operational_envelope.p99_ms <= 100.0
    assert client.operational_envelope_p99_ms <= 100.0

    # RPC lento excedendo o orçamento falha fechado com REJECTED_INDETERMINATE.
    class _SlowNode:
        def submit_copilot_rpc(
            self,
            method: str,
            params: list[object],
            *,
            actor: str | None = None,
            path: str = "",
            timeout_secs: float | None = None,
        ) -> object:
            time.sleep(0.035)
            return node.submit_copilot_rpc(
                method,
                params,
                actor=actor,
                path=path,
                timeout_secs=timeout_secs,
            )

    slow_client = ActionGateCopilotClient(
        rpc_url=unit_double_rpc,
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        operational_envelope=OperationalEnvelopeConfig(max_p99_ms=20.0),
        runtime_client=_SlowNode(),
    )
    slow_outcome = slow_client.propose_and_deliver(backend.generate_proposal("approved"))
    assert slow_outcome.receipt.approved is False
    assert slow_outcome.receipt.decision_code == REASON_REJECTED_INDETERMINATE
    assert slow_outcome.forwarded_to_attendant is False
    assert slow_outcome.human_decision is None
    assert slow_outcome.operational_envelope is not None
    assert slow_outcome.operational_envelope.within_envelope is False
    assert slow_outcome.operational_envelope.fallback_triggered is True
    assert slow_outcome.operational_envelope.failure_reason == "latency_budget_exceeded"

    # Verificador indisponível falha fechado com REJECTED_INDETERMINATE.
    def failing_verifier(_receipt: OnChainReceipt) -> bool:
        raise RuntimeError("verificador indisponível")

    verifier_client = ActionGateCopilotClient(
        rpc_url=unit_double_rpc,
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        runtime_client=node,
        verifier=failing_verifier,
    )
    v_outcome = verifier_client.propose_and_deliver(backend.generate_proposal("approved"))
    assert v_outcome.receipt.approved is False
    assert v_outcome.receipt.decision_code == REASON_REJECTED_INDETERMINATE
    assert v_outcome.forwarded_to_attendant is False
    assert v_outcome.human_decision is None
    assert v_outcome.operational_envelope is not None
    assert v_outcome.operational_envelope.within_envelope is False
    assert v_outcome.operational_envelope.failure_reason == "verifier_unavailable"

    # Invariante fail-closed em ProposalOutcome: violação de envelope nunca pode coexistir com aprovação.
    violated_envelope = OperationalEnvelopeResult(
        within_envelope=False,
        elapsed_ms=130.0,
        max_p99_ms=100.0,
        p99_ms=130.0,
        sample_count=1,
        decision_code=REASON_REJECTED_INDETERMINATE,
        decision_label="REJECTED_INDETERMINATE",
        failure_reason="latency_budget_exceeded",
        stage="evaluate_proposal",
        fallback_triggered=True,
    )
    with pytest.raises(ValueError, match="violação do envelope operacional"):
        ProposalOutcome(
            proposal=healthy.proposal,
            receipt=healthy.receipt,
            forwarded_to_attendant=True,
            human_decision=None,
            latency_ms=130.0,
            operational_envelope=violated_envelope,
        )


def test_copilot_vision_ocr_enforces_payload_limits_and_grounding(
    unit_double: tuple[LocalAnvilActionGateNode, str],
) -> None:
    """Copiloto impõe limites de payload/resolução/MIME e exige `grounded_regions` ancoradas ao `image_sha256`."""
    from agi_core.langgraph_contract import (
        CheckpointerKind,
        GroundedTextRegion,
        LangGraphContractError,
        MediaModality,
        MultimodalAttachment,
        VisionDocumentExtraction,
        VisionPayloadLimits,
    )
    from agi_core.langgraph_runner import (
        LangGraphRunner,
        MultimodalInputBridge,
        VisionOcrGroundingAdapter,
    )
    from agi_core.vision_ocr import build_deterministic_png_bytes

    node, unit_double_rpc = unit_double
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=91)

    limits = VisionPayloadLimits(max_image_bytes=1024, max_width=512, max_height=512)
    adapter = VisionOcrGroundingAdapter(limits=limits)
    runner = LangGraphRunner(
        checkpointer_kind=CheckpointerKind.MEMORY,
        multimodal_bridge=MultimodalInputBridge(vision_adapter=adapter),
    )
    client = ActionGateCopilotClient(
        rpc_url=unit_double_rpc,
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        runtime_client=node,
        graph_runner=runner,
    )

    # 1. Caminho feliz: imagem dentro dos limites com texto ancorado ao image_sha256.
    valid_attachment = MultimodalAttachment.from_bytes(
        modality=MediaModality.IMAGE,
        mime_type="image/png",
        payload=build_deterministic_png_bytes(
            width=256,
            height=128,
            ocr_text="NOTA FISCAL 2026-8841",
            bbox=(16, 24, 180, 32),
            confidence=0.98,
        ),
        storage_uri="s3://arkhe-evidence/copilot/nf-8841.png",
    )
    outcome = client.propose_and_deliver(
        backend.generate_proposal("approved"),
        thread_id="thread-copilot-vision-ok-001",
        step_input="validar nota fiscal anexada",
        attachments=(valid_attachment,),
    )
    assert outcome.receipt.approved is True
    assert outcome.graph_result is not None
    grounded = outcome.graph_result.output_payload["grounded_regions"]
    assert len(grounded) == 1
    assert grounded[0]["text"] == "NOTA FISCAL 2026-8841"
    assert grounded[0]["bbox"] == [16, 24, 180, 32]
    assert grounded[0]["image_sha256"] == valid_attachment.content_sha256

    # 2. Rejeição fail-closed de payload acima de max_image_bytes antes de acionar o ActionGate.
    oversized_attachment = MultimodalAttachment.from_bytes(
        modality=MediaModality.IMAGE,
        mime_type="image/png",
        payload=build_deterministic_png_bytes(width=128, height=128, ocr_text="A" * 1500),
    )
    with pytest.raises(
        LangGraphContractError, match="FAIL_CLOSED: payload de imagem excede max_image_bytes"
    ):
        client.propose_and_deliver(
            backend.generate_proposal("approved"),
            thread_id="thread-copilot-vision-oversize-001",
            step_input="tentativa-oversize",
            attachments=(oversized_attachment,),
        )

    # 3. Rejeição fail-closed de resolução acima de max_width/max_height.
    oversized_res_attachment = MultimodalAttachment.from_bytes(
        modality=MediaModality.IMAGE,
        mime_type="image/png",
        payload=build_deterministic_png_bytes(width=1024, height=128, ocr_text="LARGE"),
    )
    with pytest.raises(
        LangGraphContractError, match="FAIL_CLOSED: largura da imagem excede max_width"
    ):
        client.propose_and_deliver(
            backend.generate_proposal("approved"),
            thread_id="thread-copilot-vision-res-001",
            step_input="tentativa-resolucao",
            attachments=(oversized_res_attachment,),
        )

    # 4. Rejeição fail-closed quando grounded_regions estiver vazio (imagem sem texto OCR).
    empty_ocr_attachment = MultimodalAttachment.from_bytes(
        modality=MediaModality.IMAGE,
        mime_type="image/png",
        payload=build_deterministic_png_bytes(width=64, height=64, ocr_text=None),
    )
    with pytest.raises(
        LangGraphContractError, match="FAIL_CLOSED: nenhuma região textual ancorada"
    ):
        client.propose_and_deliver(
            backend.generate_proposal("approved"),
            thread_id="thread-copilot-vision-empty-001",
            step_input="tentativa-sem-ocr",
            attachments=(empty_ocr_attachment,),
        )

    # 5. Rejeição fail-closed de image_sha256 adulterado no adaptador visual.
    class _ForgedShaAdapter:
        @property
        def limits(self) -> VisionPayloadLimits:
            return limits

        def extract(
            self,
            attachment: MultimodalAttachment,
            *,
            payload_bytes: bytes | None = None,
        ) -> VisionDocumentExtraction:
            forged = "e" * 64
            return VisionDocumentExtraction(
                image_sha256=forged,
                mime_type=attachment.mime_type,
                size_bytes=attachment.size_bytes,
                width=256,
                height=128,
                grounded_regions=(
                    GroundedTextRegion(
                        bbox=(0, 0, 50, 20),
                        text="FORGED_OCR",
                        confidence=0.95,
                        image_sha256=forged,
                    ),
                ),
                adapter_name="forged_sha_adapter",
            )

    forged_runner = LangGraphRunner(
        checkpointer_kind=CheckpointerKind.MEMORY,
        multimodal_bridge=MultimodalInputBridge(vision_adapter=_ForgedShaAdapter()),
    )
    forged_client = ActionGateCopilotClient(
        rpc_url=unit_double_rpc,
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        runtime_client=node,
        graph_runner=forged_runner,
    )
    with pytest.raises(
        LangGraphContractError, match="FAIL_CLOSED: image_sha256 da extração visual divergente"
    ):
        forged_client.propose_and_deliver(
            backend.generate_proposal("approved"),
            thread_id="thread-copilot-vision-tampered-001",
            step_input="tentativa-sha-adulterado",
            attachments=(valid_attachment,),
        )


def test_copilot_blocks_unicode_obfuscated_pii_and_enforces_f01_strict_json(
    tmp_path: Path,
) -> None:
    """Guarda consumidor fail-closed: bloqueia bypass Unicode de PII, JSON não-estrito F0.1 e json.* nus."""
    import sqlite3

    from agi_core.copilot.effect_ledger import EffectLedgerError, SqliteProposalEffectLedger

    signer_addr = private_key_to_address(UNIT_TEST_PK)
    base_kwargs = {
        "proposal_id": "prop-unicode-f01-001",
        "ticket_ref": "TKT-F01-001",
        "model_name": "agi-n1-copilot",
        "model_version": DEFAULT_MODEL_VERSION,
        "context_hash": "0x" + "11" * 32,
        "action_type": "reset_session_token",
        "is_write_action": True,
        "risk_score": 1_200,
        "evidence_refs": ("0x" + "22" * 32,),
        "evidence_coverage": 9_500,
        "pii_exposed": False,
        "consent_scope": ZERO_BYTES32,
        "pubkey": signer_addr,
    }

    # Controle positivo: payload pseudonimizado limpo é aceito.
    clean_proposal = N1Proposal(
        payload=b'{"summary_code":"SESSION_RESET_OK","ticket_ref":"TKT-F01-001"}',
        **base_kwargs,
    )
    assert clean_proposal.proposal_id == "prop-unicode-f01-001"

    # 1. N1Proposal rejeita CPF, CNPJ, e-mail, telefone e chaves JSON ofuscadas com todos os 6 vetores Unicode + fullwidth.
    from agi_n1_stages.safety import normalize_for_pii_detection
    from agievm_verifier.agi_n1_receipt_canon import normalize_for_pii_scan

    assert normalize_for_pii_detection is normalize_for_pii_scan

    obfuscated_pii_payloads = [
        "Cliente CPF 123.\u200b456.789\u201301",
        "Cliente CPF 123.456.\u00ad789-01",
        "Cliente CPF 123\u3164.456.789-01",
        "Cliente CPF 123\u2800.456.789-01",
        "Cliente CPF 123\uffa0.456.789-01",
        "Cliente CPF 123\ufe00.456\ufe0f.789-01",
        "Cliente CPF 123\u0301.456.789-01",
        "Contato jo\u200bao@exe\u00admplo.com.br",
        "Contato m\u0430ria@exemplo.com.br",
        "Contato j\u043e\u03b1o@\u0435x\u0435mpl\u03bf.c\u043em.br",
        "Empresa CNPJ 12.345.678/0001-99",
        "Empresa CNPJ 12\u2024345\u3164.678\u20440001\u201399",
        "Telefone (11) 9\u200b8765\u20134321",
        "Telefone (11) 987\u00ad65-4321",
        '{"c\u200bpf":"valor-ofuscado"}',
        '{"\uff43\uff50\uff46":"valor-ofuscado"}',
        '{"\uff43\uff4e\uff50\uff4a":"valor-ofuscado"}',
        '{"\u0441\u0440f":"valor-ofuscado"}',
        '{"c\u3164pf":"valor-ofuscado"}',
        '{"c\u2800pf":"valor-ofuscado"}',
        '{"c\uffa0pf":"valor-ofuscado"}',
        '{"c\ufe00pf":"valor-ofuscado"}',
        '{"c\u0301pf":"valor-ofuscado"}',
        '{"e\u00admail":"sem-arroba"}',
        '{"tele\u200bfone":"0000"}',
    ]
    for payload_text in obfuscated_pii_payloads:
        with pytest.raises(ValueError, match="LGPD"):
            N1Proposal(payload=payload_text.encode("utf-8"), **base_kwargs)

    # 2. load_action_gate_abi() rejeita NaN, Infinity e chaves JSON duplicadas (ABI e manifest).
    valid_abi = [
        {
            "type": "function",
            "name": "computeSigningDigest",
            "inputs": [{"name": "proposalHash", "type": "bytes32"}],
            "outputs": [{"name": "", "type": "bytes32"}],
        }
    ]
    valid_abi_sha = hashlib.sha256(
        json.dumps(valid_abi, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
            "utf-8"
        )
    ).hexdigest()
    valid_abi_bytes = json.dumps(
        {
            "schema_version": "agi-n1-abi-v1",
            "contract": "AgiN1GateFacade",
            "abi_sha256": valid_abi_sha,
            "abi": valid_abi,
        },
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")
    valid_manifest_bytes = json.dumps(
        {
            "schema_version": "agi-n1-abi-v1",
            "contracts": {
                "AgiN1GateFacade": {
                    "file": "AgiN1GateFacade.json",
                    "abi_sha256": valid_abi_sha,
                    "file_sha256": hashlib.sha256(valid_abi_bytes).hexdigest(),
                }
            },
        },
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")

    malformed_abi_cases = [
        (
            "nan_abi",
            b'{"schema_version":"agi-n1-abi-v1","contract":"AgiN1GateFacade","metric":NaN,"abi":[]}',
            valid_manifest_bytes,
        ),
        (
            "inf_abi",
            b'{"schema_version":"agi-n1-abi-v1","contract":"AgiN1GateFacade","metric":Infinity,"abi":[]}',
            valid_manifest_bytes,
        ),
        (
            "dup_key_abi",
            b'{"schema_version":"agi-n1-abi-v1","schema_version":"agi-n1-abi-v1","contract":"AgiN1GateFacade","abi":[]}',
            valid_manifest_bytes,
        ),
        (
            "nan_manifest",
            valid_abi_bytes,
            b'{"schema_version":"agi-n1-abi-v1","metric":NaN,"contracts":{}}',
        ),
        (
            "inf_manifest",
            valid_abi_bytes,
            b'{"schema_version":"agi-n1-abi-v1","metric":Infinity,"contracts":{}}',
        ),
        (
            "dup_key_manifest",
            valid_abi_bytes,
            b'{"schema_version":"agi-n1-abi-v1","schema_version":"agi-n1-abi-v1","contracts":{}}',
        ),
    ]
    for case_name, abi_raw, manifest_raw in malformed_abi_cases:
        case_dir = tmp_path / case_name
        case_dir.mkdir()
        abi_file = case_dir / "AgiN1GateFacade.json"
        manifest_file = case_dir / "manifest.json"
        abi_file.write_bytes(abi_raw)
        manifest_file.write_bytes(manifest_raw)
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            load_action_gate_abi(abi_path=abi_file, manifest_path=manifest_file)

    # 3. SqliteProposalEffectLedger.get() rejeita NaN, Infinity e chaves JSON duplicadas.
    db_path = tmp_path / "strict_json_ledger.sqlite3"
    ledger = SqliteProposalEffectLedger(db_path)
    ledger.reserve(
        idempotency_key="f01-strict-json-key",
        proposal_id="prop-f01-ledger-001",
        proposal_hash="0x" + "33" * 32,
        gate_address=GATE_ADDRESS,
    )
    bad_json_variants = [
        '{"proposal_hash":"0x' + "33" * 32 + '","score":NaN}',
        '{"proposal_hash":"0x' + "33" * 32 + '","score":Infinity}',
        '{"proposal_hash":"0x' + "33" * 32 + '","proposal_hash":"0x' + "44" * 32 + '"}',
    ]
    for column in ("receipt_json", "human_decision_json", "aaca_reconciliation_json"):
        for bad_json in bad_json_variants:
            conn = sqlite3.connect(db_path)
            try:
                conn.execute(
                    "UPDATE proposal_effects "
                    "SET receipt_json = NULL, human_decision_json = NULL, "
                    "aaca_reconciliation_json = NULL WHERE idempotency_key = ?",
                    ("f01-strict-json-key",),
                )
                conn.execute(
                    f"UPDATE proposal_effects SET {column} = ? WHERE idempotency_key = ?",
                    (bad_json, "f01-strict-json-key"),
                )
                conn.commit()
            finally:
                conn.close()
            with pytest.raises(EffectLedgerError, match="FAIL_CLOSED"):
                ledger.get("f01-strict-json-key")

    # 4. Guarda AST em packages/agi-core/src/agi_core/copilot/*.py:
    # proíbe json.loads/json.load nus e json.dumps/json.dump sem allow_nan=False.
    copilot_dir = REPO_ROOT / "packages" / "agi-core" / "src" / "agi_core" / "copilot"
    ast_violations: list[str] = []
    for py_file in sorted(copilot_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id == "json"
            ):
                continue
            if func.attr in {"loads", "load"}:
                ast_violations.append(
                    f"{py_file.name}:L{node.lineno}: chamada proibida json.{func.attr}()"
                )
            elif func.attr in {"dumps", "dump"}:
                allow_nan_kw = next((kw for kw in node.keywords if kw.arg == "allow_nan"), None)
                if not (
                    allow_nan_kw is not None
                    and isinstance(allow_nan_kw.value, ast.Constant)
                    and allow_nan_kw.value.value is False
                ):
                    ast_violations.append(
                        f"{py_file.name}:L{node.lineno}: json.{func.attr}() sem allow_nan=False"
                    )
    assert ast_violations == [], f"Violações AST AACA/F0.1 em copilot/*.py: {ast_violations}"


def test_copilot_schemas_hex_normalizers_reject_ascii_whitespace_fail_closed() -> None:
    """Rejeita fail-closed espaços/quebras de linha em `schemas.normalize_{bytes32,address,hex_bytes}`."""
    from agi_core.copilot.schemas import (
        normalize_address,
        normalize_bytes32,
        normalize_hex_bytes,
    )

    for bad_b32 in ("0x" + ("ab" * 31) + "  ", "0x" + ("ab" * 31) + "\n\t"):
        with pytest.raises(ValueError):
            normalize_bytes32(bad_b32, "proposal_hash")

    for bad_addr in ("0x" + ("cd" * 19) + "  ", "0x" + ("cd" * 19) + "\t\n"):
        with pytest.raises(ValueError):
            normalize_address(bad_addr, "gate_address")

    for bad_bytes in ("0xab cd", "0x  ", "0xabcd\n\r", "0x\t\t"):
        with pytest.raises(ValueError):
            normalize_hex_bytes(bad_bytes, "signature")


@pytest.mark.parametrize("ws", [" ", "\t", "\n"])
def test_f01_copilot_schemas_and_effect_ledger_reject_ascii_whitespace_hex(ws: str) -> None:
    """F0.1: `copilot.schemas` e `validate_aaca_digest_hex` rejeitam whitespace ASCII em hex."""
    from agi_core.copilot.effect_ledger import AacaOperationalSeamError, validate_aaca_digest_hex
    from agi_core.copilot.schemas import (
        normalize_address,
        normalize_bytes32,
        normalize_hex_bytes,
    )

    assert normalize_hex_bytes("0x") == "0x"
    assert normalize_bytes32("0x" + ("ab" * 32)) == "0x" + ("ab" * 32)
    assert normalize_address("0x" + ("cd" * 20)) == "0x" + ("cd" * 20)
    assert validate_aaca_digest_hex("ab" * 32, field_name="digest") == "ab" * 32

    with pytest.raises(ValueError):
        normalize_bytes32("0x" + ("aa" * 31) + (ws * 2), "bytes32")
    with pytest.raises(ValueError):
        normalize_address("0x" + ("bb" * 19) + (ws * 2), "address")
    for bad_hex in (f"0xaa{ws * 2}bb", f"{ws * 2}", f"0x{ws * 2}"):
        with pytest.raises(ValueError):
            normalize_hex_bytes(bad_hex, "bytes")

    with pytest.raises(AacaOperationalSeamError, match="FAIL_CLOSED"):
        validate_aaca_digest_hex(("ab" * 31) + (ws * 2), field_name="digest")
