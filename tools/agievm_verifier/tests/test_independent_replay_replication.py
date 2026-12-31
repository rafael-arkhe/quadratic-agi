"""Testes de consumidor isolado para replicação e verificação de recibos AGIEVM sem runtime Arkhe."""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from types import ModuleType

import pytest
from agievm_verifier.agi_n1_receipt_canon import (
    ERR_REPLAY_BUNDLE_CHAT_SEED_MISMATCH,
    ERR_REPLAY_BUNDLE_DIGEST_MISMATCH,
    ERR_REPLAY_BUNDLE_GAS_COST_MISMATCH,
    ERR_REPLAY_BUNDLE_HARNESS_HASH_MISMATCH,
    ERR_REPLAY_BUNDLE_INVALID,
    ERR_REPLAY_BUNDLE_MODEL_ID_MISMATCH,
    ERR_TCB_ISOLATION_VIOLATION,
    ERR_TELEMETRY_AS_PROOF_REJECTED,
    INDEPENDENT_REPLAY_SCHEMA_VERSION,
    ZERO_BYTES32,
    IndependentReplayBundle,
    IndependentReplayVerificationError,
    derive_independent_replay_digest,
    keccak256_hex,
    verify_independent_replay_bundle,
)

FORBIDDEN_RUNTIME_ROOTS: tuple[str, ...] = (
    "arkhe",
    "arkhe_runtime",
    "agi_core",
    "agi_n1_stages",
    "agi_n1_copilot",
)

CHAT_SEED = keccak256_hex(b"agievm-independent-replay-seed-001")
MODEL_ID = keccak256_hex(b"chatevm-arbitrum-sepolia-model-v1")
GAS_COST = 148_320
HARNESS_HASH = keccak256_hex(b"foundry-m4-pinned-fork-harness-v1")


def _assert_runtime_not_in_sys_modules() -> None:
    leaked = [
        mod
        for mod in sorted(sys.modules)
        if any(mod == root or mod.startswith(f"{root}.") for root in FORBIDDEN_RUNTIME_ROOTS)
    ]
    assert leaked == [], f"Módulos do runtime carregados indevidamente em sys.modules: {leaked}"


def test_replays_receipt_without_importing_arkhe_runtime() -> None:
    """Garante re-derivação e verificação isolada fail-closed sem importar `arkhe`, `agi_core` ou `agi_n1_stages`."""
    _assert_runtime_not_in_sys_modules()

    bundle = IndependentReplayBundle.create(
        chat_seed=CHAT_SEED,
        model_id=MODEL_ID,
        gas_cost=GAS_COST,
        harness_hash=HARNESS_HASH,
    )

    # Contrato deve ser imutável.
    with pytest.raises(FrozenInstanceError):
        bundle.gas_cost = GAS_COST + 1  # type: ignore[misc]

    # Re-derivação independente deve coincidir com o digest selado no bundle.
    rederived_digest = derive_independent_replay_digest(
        chat_seed=CHAT_SEED,
        model_id=MODEL_ID,
        gas_cost=GAS_COST,
        harness_hash=HARNESS_HASH,
    )
    assert rederived_digest == bundle.receipt_digest
    assert bundle.derive_receipt_digest() == bundle.receipt_digest

    # Bundle íntegro deve ser aprovado tanto como instância quanto via JSON desserializado.
    verdict = bundle.verify_isolated(
        expected_chat_seed=CHAT_SEED,
        expected_model_id=MODEL_ID,
        expected_gas_cost=GAS_COST,
        expected_harness_hash=HARNESS_HASH,
    )
    assert verdict.verified is True
    assert verdict.reason_code == "REPLAY_BUNDLE_VERIFIED"
    assert verdict.receipt_digest == rederived_digest
    assert verdict.chat_seed == CHAT_SEED
    assert verdict.model_id == MODEL_ID
    assert verdict.gas_cost == GAS_COST
    assert verdict.harness_hash == HARNESS_HASH

    wire_payload = json.loads(json.dumps(bundle.to_dict()))
    dict_verdict = verify_independent_replay_bundle(
        wire_payload,
        expected_chat_seed=CHAT_SEED,
        expected_model_id=MODEL_ID,
        expected_gas_cost=GAS_COST,
        expected_harness_hash=HARNESS_HASH,
    )
    assert dict_verdict == verdict

    # Adulteração direta de qualquer um dos 4 campos deve falhar fechado na re-derivação do digest.
    tampered_cases = [
        (
            "chat_seed",
            replace(bundle, chat_seed=keccak256_hex(b"seed-adulterada")),
            ERR_REPLAY_BUNDLE_CHAT_SEED_MISMATCH,
        ),
        (
            "model_id",
            replace(bundle, model_id=keccak256_hex(b"modelo-adulterado")),
            ERR_REPLAY_BUNDLE_MODEL_ID_MISMATCH,
        ),
        (
            "gas_cost",
            replace(bundle, gas_cost=GAS_COST + 17),
            ERR_REPLAY_BUNDLE_GAS_COST_MISMATCH,
        ),
        (
            "harness_hash",
            replace(bundle, harness_hash=keccak256_hex(b"harness-adulterado")),
            ERR_REPLAY_BUNDLE_HARNESS_HASH_MISMATCH,
        ),
    ]
    for field_name, tampered_bundle, expected_field_error in tampered_cases:
        # Sem valores esperados externos, a integridade criptográfica do bundle ainda rejeita.
        with pytest.raises(
            IndependentReplayVerificationError, match=ERR_REPLAY_BUNDLE_DIGEST_MISMATCH
        ) as exc_digest:
            tampered_bundle.verify_isolated()
        assert exc_digest.value.error_code == ERR_REPLAY_BUNDLE_DIGEST_MISMATCH, field_name

        # Mesmo se o atacante recalcular o digest sobre o campo adulterado, a checagem esperada rejeita.
        forged_bundle = IndependentReplayBundle.create(
            chat_seed=tampered_bundle.chat_seed,
            model_id=tampered_bundle.model_id,
            gas_cost=tampered_bundle.gas_cost,
            harness_hash=tampered_bundle.harness_hash,
        )
        with pytest.raises(
            IndependentReplayVerificationError, match=expected_field_error
        ) as exc_field:
            forged_bundle.verify_isolated(
                expected_chat_seed=CHAT_SEED,
                expected_model_id=MODEL_ID,
                expected_gas_cost=GAS_COST,
                expected_harness_hash=HARNESS_HASH,
            )
        assert exc_field.value.reason_code == expected_field_error, field_name

    # Adulteração do payload canônico serializado também deve falhar fechado.
    tampered_payload_bundle = replace(bundle, canonical_payload="0x" + ("ab" * 32))
    with pytest.raises(IndependentReplayVerificationError, match=ERR_REPLAY_BUNDLE_DIGEST_MISMATCH):
        tampered_payload_bundle.verify_isolated()

    _assert_runtime_not_in_sys_modules()


@pytest.mark.parametrize(
    "forbidden_module",
    [
        "arkhe",
        "arkhe.runtime",
        "arkhe_runtime",
        "agi_core",
        "agi_core.receipt_kernel",
        "agi_n1_stages",
        "agi_n1_stages.verifier",
    ],
)
def test_independent_replay_verification_rejects_runtime_in_sys_modules(
    monkeypatch: pytest.MonkeyPatch,
    forbidden_module: str,
) -> None:
    """Impõe fail-closed o bloqueio de módulos do runtime em `sys.modules`."""
    bundle = IndependentReplayBundle.create(
        chat_seed=CHAT_SEED,
        model_id=MODEL_ID,
        gas_cost=GAS_COST,
        harness_hash=HARNESS_HASH,
    )
    monkeypatch.setitem(sys.modules, forbidden_module, ModuleType(forbidden_module))
    with pytest.raises(AssertionError, match=ERR_TCB_ISOLATION_VIOLATION):
        bundle.verify_isolated()
    with pytest.raises(AssertionError, match=ERR_TCB_ISOLATION_VIOLATION):
        verify_independent_replay_bundle(bundle.to_dict())


def test_independent_replay_bundle_rejects_invalid_fields_and_telemetry() -> None:
    """Rejeita fail-closed campos nulos, `gas_cost` inválido e telemetria observacional."""
    with pytest.raises(IndependentReplayVerificationError, match=ERR_REPLAY_BUNDLE_INVALID):
        IndependentReplayBundle.create(
            chat_seed=ZERO_BYTES32,
            model_id=MODEL_ID,
            gas_cost=GAS_COST,
            harness_hash=HARNESS_HASH,
        )

    with pytest.raises(IndependentReplayVerificationError, match=ERR_REPLAY_BUNDLE_INVALID):
        IndependentReplayBundle.create(
            chat_seed=CHAT_SEED,
            model_id=MODEL_ID,
            gas_cost=0,
            harness_hash=HARNESS_HASH,
        )

    with pytest.raises(IndependentReplayVerificationError, match=ERR_REPLAY_BUNDLE_INVALID):
        IndependentReplayBundle.create(
            chat_seed=CHAT_SEED,
            model_id=MODEL_ID,
            gas_cost=True,  # type: ignore[arg-type]
            harness_hash=HARNESS_HASH,
        )

    valid_dict = IndependentReplayBundle.create(
        chat_seed=CHAT_SEED,
        model_id=MODEL_ID,
        gas_cost=GAS_COST,
        harness_hash=HARNESS_HASH,
    ).to_dict()
    telemetry_dict = {**valid_dict, "evidence_kind": "observational_telemetry"}
    with pytest.raises(IndependentReplayVerificationError, match=ERR_TELEMETRY_AS_PROOF_REJECTED):
        verify_independent_replay_bundle(telemetry_dict)


def test_independent_replay_runs_in_clean_stdlib_subprocess_without_runtime() -> None:
    """Comprova em subprocesso Python limpo (stdlib puro) que terceiros verificam o bundle sem runtime."""
    verifier_src = Path(__file__).resolve().parents[1] / "src"
    script = f"""
import json, sys
sys.path.insert(0, {str(verifier_src)!r})
from agievm_verifier.agi_n1_receipt_canon import (
    INDEPENDENT_REPLAY_SCHEMA_VERSION,
    IndependentReplayBundle,
    verify_independent_replay_bundle,
)

bundle = IndependentReplayBundle.create(
    chat_seed={CHAT_SEED!r},
    model_id={MODEL_ID!r},
    gas_cost={GAS_COST!r},
    harness_hash={HARNESS_HASH!r},
)
verdict = verify_independent_replay_bundle(
    bundle.to_dict(),
    expected_chat_seed={CHAT_SEED!r},
    expected_model_id={MODEL_ID!r},
    expected_gas_cost={GAS_COST!r},
    expected_harness_hash={HARNESS_HASH!r},
)
forbidden = ("arkhe", "arkhe_runtime", "agi_core", "agi_n1_stages", "agi_n1_copilot")
leaked = [
    m for m in sys.modules
    if any(m == p or m.startswith(p + ".") for p in forbidden)
]
assert verdict.verified is True
assert bundle.schema_version == INDEPENDENT_REPLAY_SCHEMA_VERSION
assert leaked == [], leaked
print(json.dumps({{"verified": verdict.verified, "digest": verdict.receipt_digest}}))
"""
    proc = subprocess.run(
        [sys.executable, "-I", "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Subprocesso isolado falhou: {proc.stderr}"
    payload = json.loads(proc.stdout.strip())
    assert payload["verified"] is True
    assert payload["digest"] == derive_independent_replay_digest(
        chat_seed=CHAT_SEED,
        model_id=MODEL_ID,
        gas_cost=GAS_COST,
        harness_hash=HARNESS_HASH,
    )
    assert INDEPENDENT_REPLAY_SCHEMA_VERSION == "agievm-independent-replay-bundle-v1"


def test_trusted_base_manifest_emits_canonical_json_and_rejects_divergent_identity(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Valida emissão canônica `--emit-trusted-base-manifest` e rejeição fail-closed de `binary_hash`/`compiler_version` divergentes."""
    from agievm_verifier import cli as verifier_cli
    from agievm_verifier.agi_n1_receipt_canon import (
        ERR_TRUSTED_BASE_BINARY_HASH_MISMATCH,
        ERR_TRUSTED_BASE_COMPILER_VERSION_MISMATCH,
        TRUSTED_BASE_MANIFEST_SCHEMA_VERSION,
        TrustedBaseManifest,
        TrustedBaseManifestError,
        verify_trusted_base_manifest,
    )

    _assert_runtime_not_in_sys_modules()

    rc = verifier_cli.main(["--emit-trusted-base-manifest"])
    assert rc == verifier_cli.EXIT_OK
    emitted_raw = capsys.readouterr().out.strip()
    emitted_dict = json.loads(emitted_raw)
    manifest = TrustedBaseManifest.from_dict(emitted_dict)

    assert manifest.schema_version == TRUSTED_BASE_MANIFEST_SCHEMA_VERSION
    assert emitted_raw == manifest.to_canonical_json()
    assert len(manifest.source_hash) == 64
    assert len(manifest.binary_hash) == 64
    assert len(manifest.proof_hash) == 64
    assert len(manifest.axioms_manifest_hash) == 64
    assert manifest.compiler_version
    assert manifest.declared_scope
    assert len(manifest.residual_risks) >= 1

    # Manifesto consistente via --trusted-base-manifest deve passar.
    good_manifest_path = tmp_path / "trusted_base_good.json"
    good_manifest_path.write_text(emitted_raw + "\n", encoding="utf-8")
    assert (
        verifier_cli.main(
            [
                "--emit-trusted-base-manifest",
                "--trusted-base-manifest",
                str(good_manifest_path),
            ]
        )
        == verifier_cli.EXIT_OK
    )
    capsys.readouterr()

    # Divergência de binary_hash deve falhar fechado no contrato e no CLI.
    divergent_binary = {**emitted_dict, "binary_hash": "a" * 64}
    with pytest.raises(
        TrustedBaseManifestError, match=ERR_TRUSTED_BASE_BINARY_HASH_MISMATCH
    ) as exc_bin:
        verify_trusted_base_manifest(manifest, divergent_binary)
    assert exc_bin.value.error_code == ERR_TRUSTED_BASE_BINARY_HASH_MISMATCH

    bad_binary_path = tmp_path / "trusted_base_bad_binary.json"
    bad_binary_path.write_text(json.dumps(divergent_binary), encoding="utf-8")
    rc_bad_bin = verifier_cli.main(
        [
            "--emit-trusted-base-manifest",
            "--trusted-base-manifest",
            str(bad_binary_path),
        ]
    )
    assert rc_bad_bin == verifier_cli.EXIT_VERIFICATION_FAILED
    err_bin_payload = json.loads(capsys.readouterr().err)
    assert (
        err_bin_payload["error_code"] == verifier_cli.VerifierErrorCode.TRUSTED_BASE_MISMATCH.value
    )
    assert ERR_TRUSTED_BASE_BINARY_HASH_MISMATCH in err_bin_payload["error"]

    # Divergência de compiler_version deve falhar fechado no contrato e no CLI.
    divergent_compiler = {**emitted_dict, "compiler_version": "solc-0.7.6+evm-berlin"}
    with pytest.raises(
        TrustedBaseManifestError, match=ERR_TRUSTED_BASE_COMPILER_VERSION_MISMATCH
    ) as exc_comp:
        verify_trusted_base_manifest(manifest, divergent_compiler)
    assert exc_comp.value.error_code == ERR_TRUSTED_BASE_COMPILER_VERSION_MISMATCH

    bad_compiler_path = tmp_path / "trusted_base_bad_compiler.json"
    bad_compiler_path.write_text(json.dumps(divergent_compiler), encoding="utf-8")
    rc_bad_comp = verifier_cli.main(
        [
            "--emit-trusted-base-manifest",
            "--trusted-base-manifest",
            str(bad_compiler_path),
        ]
    )
    assert rc_bad_comp == verifier_cli.EXIT_VERIFICATION_FAILED
    err_comp_payload = json.loads(capsys.readouterr().err)
    assert (
        err_comp_payload["error_code"] == verifier_cli.VerifierErrorCode.TRUSTED_BASE_MISMATCH.value
    )
    assert ERR_TRUSTED_BASE_COMPILER_VERSION_MISMATCH in err_comp_payload["error"]

    _assert_runtime_not_in_sys_modules()


def test_jcs_canonicalization_matches_shared_rust_python_vectors() -> None:
    """Valida paridade RFC 8785 (JCS) entre `agievm_verifier` e os vetores compartilhados Rust/Python."""
    import hashlib
    import math

    from agievm_verifier.agi_n1_receipt_canon import canonicalize_jcs

    _assert_runtime_not_in_sys_modules()

    repo_root = Path(__file__).resolve().parents[3]
    index_path = repo_root / "tests" / "vectors" / "index.json"
    vectors_path = repo_root / "tests" / "vectors" / "jcs_parity_v1.json"

    assert index_path.is_file(), f"Índice federado ausente: {index_path}"
    assert vectors_path.is_file(), f"Manifesto JCS ausente: {vectors_path}"

    index_doc = json.loads(index_path.read_text(encoding="utf-8"))
    jcs_entries = [m for m in index_doc.get("manifests", []) if m.get("domain") == "jcs_parity"]
    assert len(jcs_entries) == 1, "tests/vectors/index.json deve registrar o domínio 'jcs_parity'"
    jcs_entry = jcs_entries[0]
    assert jcs_entry["path"] == "tests/vectors/jcs_parity_v1.json"
    actual_manifest_sha256 = hashlib.sha256(vectors_path.read_bytes()).hexdigest()
    assert jcs_entry["sha256"] == actual_manifest_sha256

    manifest = json.loads(vectors_path.read_text(encoding="utf-8"))
    vectors = manifest.get("vectors", [])
    assert len(vectors) == jcs_entry["vector_count"]
    assert len(vectors) >= 8

    for vector in vectors:
        vector_id = vector["id"]
        canonical = canonicalize_jcs(vector["input"], normalize_nfc=False)
        expected = vector["expected_canonical_json"]
        assert canonical == expected, (
            f"Divergência RFC 8785 (JCS) no vetor {vector_id}: "
            f"esperado {expected!r}, obtido {canonical!r}"
        )
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        assert digest == vector["expected_sha256_hex"], (
            f"SHA-256 divergente no vetor {vector_id}: "
            f"esperado {vector['expected_sha256_hex']}, obtido {digest}"
        )

    # Rejeição fail-closed de valores fora do perfil RFC 8785 (NaN, Infinity, surrogate isolado).
    for invalid_value in (math.nan, math.inf, -math.inf, "\ud800", {"\ud800": 1}):
        with pytest.raises(ValueError):
            canonicalize_jcs(invalid_value)

    _assert_runtime_not_in_sys_modules()


def test_json_rpc_client_rejects_ssrf_redirects_and_oversized_payloads_without_runtime(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regressão fail-closed em `JsonRpcClient`: rejeita SSRF (IMDS IPv4/IPv6, RFC1918, CGNAT, ULA, DNS rebinding), proxy de ambiente, 3xx e payload > 2 MiB sem `arkhe_runtime`."""
    import os
    import socket
    import subprocess
    import threading
    import urllib.request
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from typing import Any
    from unittest import mock

    from agievm_verifier.rpc import (
        _NO_REDIRECT_OPENER,
        MAX_RPC_RESPONSE_BYTES,
        JsonRpcClient,
        JsonRpcError,
        _validate_rpc_url,
        validate_rpc_url,
    )

    _assert_runtime_not_in_sys_modules()
    assert MAX_RPC_RESPONSE_BYTES == 2 * 1024 * 1024
    assert _validate_rpc_url is validate_rpc_url

    for invalid_url in (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "https://10.0.0.1/rpc",
        "https://172.16.0.1/rpc",
        "https://192.168.1.1/rpc",
        "https://100.64.0.1/rpc",
        "https://[fc00::1]/rpc",
        "https://[fd12:3456:789a::1]/rpc",
        "https://[::ffff:10.0.0.1]/rpc",
        "https://[::ffff:100.64.0.1]/rpc",
        "https://0.0.0.0/rpc",
        "https://240.0.0.1/rpc",
        "http://user:secret@127.0.0.1:8545",
        "http://rpc.example.com",
    ):
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_rpc_url(invalid_url)
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            _validate_rpc_url(invalid_url)
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            JsonRpcClient(invalid_url, timeout=2.0)

    # Loopback HTTP desabilitado quando allow_loopback_http=False.
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_rpc_url("http://127.0.0.1:8545", allow_loopback_http=False)

    # `allow_private_ips=True` permite RFC1918 em HTTPS, mas mantém bloqueio de IMDS IPv4/IPv6.
    assert (
        validate_rpc_url("https://10.0.0.1/rpc", allow_private_ips=True) == "https://10.0.0.1/rpc"
    )
    for imds_url in (
        "https://169.254.169.254/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
    ):
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_rpc_url(imds_url, allow_private_ips=True)

    # Proteção contra DNS rebinding quando `resolve_dns=True`.
    fake_dns: dict[str, list[tuple[Any, ...]]] = {
        "rebind-imds-v4.example": [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))
        ],
        "rebind-imds-v6.example": [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd00:ec2::254", 443, 0, 0))
        ],
        "rebind-rfc1918.example": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 443))],
        "rebind-cgnat.example": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.64.0.1", 443))],
        "rebind-ula.example": [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fc00::1", 443, 0, 0))
        ],
        "rebind-loopback.example": [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))
        ],
        "localhost": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 8545))],
        "public-rpc.example": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    }

    def _fake_getaddrinfo(host: str, port: Any, *args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        del port, args, kwargs
        if host not in fake_dns:
            raise socket.gaierror(f"host desconhecido: {host}")
        return fake_dns[host]

    with mock.patch("socket.getaddrinfo", side_effect=_fake_getaddrinfo):
        for rebind_host in (
            "rebind-imds-v4.example",
            "rebind-imds-v6.example",
            "rebind-rfc1918.example",
            "rebind-cgnat.example",
            "rebind-ula.example",
            "rebind-loopback.example",
            "unresolvable.example",
        ):
            with pytest.raises(ValueError, match="FAIL_CLOSED"):
                validate_rpc_url(f"https://{rebind_host}/rpc", resolve_dns=True)
            with pytest.raises(ValueError, match="FAIL_CLOSED"):
                JsonRpcClient(f"https://{rebind_host}/rpc", timeout=2.0, resolve_dns=True)

        assert (
            validate_rpc_url("http://localhost:8545", resolve_dns=True) == "http://localhost:8545"
        )
        assert (
            validate_rpc_url("https://public-rpc.example/rpc", resolve_dns=True)
            == "https://public-rpc.example/rpc"
        )

    # Garante `ProxyHandler({})` explícito em `_NO_REDIRECT_OPENER` (sem herdar HTTP_PROXY/HTTPS_PROXY).
    proxy_handlers = [
        handler
        for handler in _NO_REDIRECT_OPENER.handlers
        if isinstance(handler, urllib.request.ProxyHandler)
    ]
    assert all(handler.proxies == {} for handler in proxy_handlers)

    redirect_target_hits: list[str] = []
    proxy_hits: list[str] = []

    class _TrapProxyHandler(BaseHTTPRequestHandler):
        def _trap(self) -> None:
            proxy_hits.append(f"{self.command} {self.path}")
            self.send_response(599)
            self.end_headers()

        do_GET = _trap
        do_POST = _trap
        do_CONNECT = _trap

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

    class _RpcHardeningHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            content_length = int(self.headers.get("Content-Length", "0"))
            if content_length > 0:
                self.rfile.read(content_length)
            if self.path == "/valid":
                body = b'{"jsonrpc":"2.0","id":1,"result":"0x66eee"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/target")
                self.end_headers()
                return
            if self.path == "/target":
                redirect_target_hits.append(self.path)
                body = b'{"jsonrpc":"2.0","id":1,"result":"0x1"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/oversized":
                body = (
                    b'{"jsonrpc":"2.0","id":1,"result":"' + (b"a" * MAX_RPC_RESPONSE_BYTES) + b'"}'
                )
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/oversized-error":
                body = b"E" * (MAX_RPC_RESPONSE_BYTES + 16)
                self.send_response(500)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

    proxy_server = HTTPServer(("127.0.0.1", 0), _TrapProxyHandler)
    server = HTTPServer(("127.0.0.1", 0), _RpcHardeningHandler)
    proxy_thread = threading.Thread(target=proxy_server.serve_forever, daemon=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    proxy_thread.start()
    thread.start()
    try:
        trap_proxy_url = f"http://127.0.0.1:{proxy_server.server_port}"
        for env_key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"):
            monkeypatch.setenv(env_key, trap_proxy_url)
        for no_proxy_key in ("NO_PROXY", "no_proxy"):
            monkeypatch.setenv(no_proxy_key, "")

        base_url = f"http://127.0.0.1:{server.server_port}"

        # Mesmo importando agievm_verifier.rpc em processo limpo sob HTTP_PROXY/HTTPS_PROXY,
        # _NO_REDIRECT_OPENER nunca registra ProxyHandler ativo e o tráfego ignora o proxy de ambiente.
        sub_env = {
            **os.environ,
            "HTTP_PROXY": trap_proxy_url,
            "HTTPS_PROXY": trap_proxy_url,
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        }
        sub_env.pop("NO_PROXY", None)
        sub_env.pop("no_proxy", None)
        probe = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import urllib.request; "
                    "from agievm_verifier import rpc; "
                    "active = [h for h in rpc._NO_REDIRECT_OPENER.handlers "
                    "if isinstance(h, urllib.request.ProxyHandler) and getattr(h, 'proxies', {})]; "
                    "assert active == [], active; "
                    f"assert rpc.JsonRpcClient({f'{base_url}/valid'!r}, timeout=5.0).eth_chain_id() == 0x66EEE"
                ),
            ],
            env=sub_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert probe.returncode == 0, (
            f"_NO_REDIRECT_OPENER herdou proxy de ambiente: {probe.stderr}"
        )
        assert proxy_hits == [], f"Proxy de ambiente foi acionado indevidamente: {proxy_hits}"

        valid_client = JsonRpcClient(f"{base_url}/valid", timeout=5.0)
        assert valid_client.eth_chain_id() == 0x66EEE
        assert proxy_hits == [], f"Proxy de ambiente foi acionado indevidamente: {proxy_hits}"

        redirect_client = JsonRpcClient(f"{base_url}/redirect", timeout=5.0)
        with pytest.raises(JsonRpcError, match="FAIL_CLOSED"):
            redirect_client.call("eth_chainId")
        assert redirect_target_hits == []

        oversized_client = JsonRpcClient(f"{base_url}/oversized", timeout=5.0)
        with pytest.raises(JsonRpcError, match="FAIL_CLOSED"):
            oversized_client.call("eth_chainId")

        oversized_err_client = JsonRpcClient(f"{base_url}/oversized-error", timeout=5.0)
        with pytest.raises(JsonRpcError, match="FAIL_CLOSED"):
            oversized_err_client.call("eth_chainId")
    finally:
        proxy_server.shutdown()
        proxy_server.server_close()
        server.shutdown()
        server.server_close()
        proxy_thread.join(timeout=2.0)
        thread.join(timeout=2.0)

    _assert_runtime_not_in_sys_modules()


def test_f01_jcs_nfc_closed_schemas_placeholders_and_non_finite_json_fail_closed(
    tmp_path: Path,
) -> None:
    """Teste consumidor AACA/F0.1: valida NFC+JCS, colisão pós-NFC, schemas fechados, placeholders e JSON não finito."""
    from agievm_verifier import cli as verifier_cli
    from agievm_verifier.agi_n1_receipt_canon import (
        INDEPENDENT_REPLAY_BUNDLE_ALLOWED_KEYS,
        TRUSTED_BASE_MANIFEST_ALLOWED_KEYS,
        TrustedBaseManifest,
        TrustedBaseManifestError,
        canonicalize_jcs,
    )
    from agievm_verifier.replay_oracle import (
        REPLAY_ORACLE_SUITE_ALLOWED_KEYS,
        REPLAY_ORACLE_VECTOR_ALLOWED_KEYS,
        ReplayOracleError,
        load_canonical_replay_suite,
    )

    _assert_runtime_not_in_sys_modules()

    assert "unknown_extra_field" not in TRUSTED_BASE_MANIFEST_ALLOWED_KEYS
    assert "unknown_extra_field" not in INDEPENDENT_REPLAY_BUNDLE_ALLOWED_KEYS
    assert "unknown_extra_field" not in REPLAY_ORACLE_SUITE_ALLOWED_KEYS
    assert "unknown_extra_field" not in REPLAY_ORACLE_VECTOR_ALLOWED_KEYS

    # 1. Disciplina UTF-8 -> NFC -> RFC 8785 JCS e convergência NFC vs NFD.
    assert canonicalize_jcs({"k": "e\u0301"}) == canonicalize_jcs({"k": "\u00e9"})

    base_manifest_dict = {
        "schema_version": "arkhe-trusted-base-manifest-v1",
        "source_hash": "a" * 64,
        "binary_hash": "b" * 64,
        "proof_hash": "c" * 64,
        "compiler_version": "solc-0.8.28+evm-cancun",
        "axioms_manifest_hash": "d" * 64,
        "declared_scope": "verificação-s3",
        "residual_risks": ["verificação-s3"],
    }
    nfd_manifest_dict = {
        **base_manifest_dict,
        "declared_scope": "verificac\u0327a\u0303o-s3",
        "residual_risks": ["verificac\u0327a\u0303o-s3"],
    }
    manifest_nfc = TrustedBaseManifest.from_dict(base_manifest_dict)
    manifest_nfd = TrustedBaseManifest.from_dict(nfd_manifest_dict)
    assert manifest_nfc.canonical_sha256() == manifest_nfd.canonical_sha256()

    # 2. Colisão de chaves após normalização NFC deve falhar fechado com ValueError.
    with pytest.raises(ValueError, match="NFC"):
        canonicalize_jcs({"caf\u00e9": 1, "cafe\u0301": 2})

    # 3. Semântica fechada (chaves desconhecidas) e rejeição de placeholders em TrustedBaseManifest.
    with pytest.raises(TrustedBaseManifestError):
        TrustedBaseManifest.from_dict({**base_manifest_dict, "unknown_extra_field": "x"})

    forbidden_placeholders = (
        "TODO",
        "TBD",
        "N/A",
        "placeholder",
        "FIXME",
        "none",
        "null",
        "unknown",
    )
    for token in forbidden_placeholders:
        with pytest.raises(TrustedBaseManifestError):
            TrustedBaseManifest.from_dict({**base_manifest_dict, "declared_scope": token})
        with pytest.raises(TrustedBaseManifestError):
            TrustedBaseManifest.from_dict({**base_manifest_dict, "residual_risks": [token]})
        with pytest.raises(TrustedBaseManifestError):
            TrustedBaseManifest.from_dict({**base_manifest_dict, "compiler_version": token})

    # 4. Semântica fechada e rejeição de placeholders em IndependentReplayBundle.
    valid_bundle_dict = IndependentReplayBundle.create(
        chat_seed=CHAT_SEED,
        model_id=MODEL_ID,
        gas_cost=GAS_COST,
        harness_hash=HARNESS_HASH,
    ).to_dict()
    with pytest.raises(IndependentReplayVerificationError, match=ERR_REPLAY_BUNDLE_INVALID):
        IndependentReplayBundle.from_dict({**valid_bundle_dict, "unknown_extra_field": 123})
    for token in forbidden_placeholders:
        with pytest.raises(IndependentReplayVerificationError, match=ERR_REPLAY_BUNDLE_INVALID):
            IndependentReplayBundle.from_dict({**valid_bundle_dict, "canonical_payload": token})

    # 5. Rejeição fail-closed de NaN/Infinity e chaves desconhecidas em replay_oracle.py e cli.py.
    canonical_vector_path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "agievm_verifier"
        / "vectors"
        / "agievm-replay-oracle-v1.json"
    )
    canonical_suite_doc = json.loads(canonical_vector_path.read_text(encoding="utf-8"))

    extra_root_path = tmp_path / "suite_extra_root.json"
    extra_root_path.write_text(
        json.dumps({**canonical_suite_doc, "unknown_extra_field": True}),
        encoding="utf-8",
    )
    with pytest.raises(ReplayOracleError):
        load_canonical_replay_suite(extra_root_path)

    extra_vec_doc = {
        **canonical_suite_doc,
        "vectors": [
            {**canonical_suite_doc["vectors"][0], "unknown_extra_field": "x"},
            *canonical_suite_doc["vectors"][1:],
        ],
    }
    extra_vec_path = tmp_path / "suite_extra_vector.json"
    extra_vec_path.write_text(json.dumps(extra_vec_doc), encoding="utf-8")
    with pytest.raises(ReplayOracleError):
        load_canonical_replay_suite(extra_vec_path)

    for non_finite_literal in ("NaN", "Infinity", "-Infinity"):
        bad_suite_path = tmp_path / f"suite_{non_finite_literal}.json"
        bad_suite_path.write_text(
            f'{{"schema_version": "agievm-replay-oracle-v1", "bad": {non_finite_literal}}}',
            encoding="utf-8",
        )
        with pytest.raises(ReplayOracleError):
            load_canonical_replay_suite(bad_suite_path)

        bad_cli_path = tmp_path / f"cli_{non_finite_literal}.json"
        bad_cli_path.write_text(
            f'{{"tx_hash": "0x01", "gas_cost": {non_finite_literal}}}',
            encoding="utf-8",
        )
        with pytest.raises(verifier_cli.VerificationError) as exc_cli:
            verifier_cli._load_json_object(bad_cli_path, flag_name="--receipt")
        assert exc_cli.value.error_code == verifier_cli.VerifierErrorCode.INVALID_RECEIPT_JSON.value

    _assert_runtime_not_in_sys_modules()


def test_json_rpc_client_enforces_f01_strict_json_and_envelope_correlation() -> None:
    """Teste consumidor AACA/F0.1 em `JsonRpcClient`: rejeita NaN, chaves duplicadas/NFC e envelope JSON-RPC 2.0 inválido."""
    import math
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from typing import Any

    from agievm_verifier.rpc import (
        JSONRPC_ALLOWED_RESPONSE_KEYS,
        JSONRPC_ENVELOPE_ALLOWED_KEYS,
        JSONRPC_VERSION,
        JsonRpcClient,
        JsonRpcError,
    )

    _assert_runtime_not_in_sys_modules()
    assert JSONRPC_VERSION == "2.0"
    assert JSONRPC_ENVELOPE_ALLOWED_KEYS == frozenset({"jsonrpc", "id", "result", "error"})
    assert JSONRPC_ALLOWED_RESPONSE_KEYS == JSONRPC_ENVELOPE_ALLOWED_KEYS

    received_paths: list[str] = []

    class _StrictRpcEnvelopeHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            received_paths.append(self.path)
            content_length = int(self.headers.get("Content-Length", "0"))
            raw_req = self.rfile.read(content_length) if content_length > 0 else b"{}"
            req_doc = json.loads(raw_req.decode("utf-8"))
            req_id = req_doc.get("id", 1)

            if self.path == "/valid":
                body = f'{{"jsonrpc":"2.0","id":{req_id},"result":"0x66eee"}}'.encode()
            elif self.path == "/nan":
                body = f'{{"jsonrpc":"2.0","id":{req_id},"result":NaN}}'.encode()
            elif self.path == "/inf":
                body = f'{{"jsonrpc":"2.0","id":{req_id},"result":Infinity}}'.encode()
            elif self.path == "/neg-inf":
                body = f'{{"jsonrpc":"2.0","id":{req_id},"result":-Infinity}}'.encode()
            elif self.path == "/dup-status":
                body = (
                    f'{{"jsonrpc":"2.0","id":{req_id},"result":{{"status":"0x0","status":"0x1"}}}}'
                ).encode()
            elif self.path == "/nfc-dup":
                body = (
                    f'{{"jsonrpc":"2.0","id":{req_id},'
                    f'"result":{{"caf\\u00e9":"0x0","cafe\\u0301":"0x1"}}}}'
                ).encode()
            elif self.path == "/bad-version":
                body = f'{{"jsonrpc":"1.0","id":{req_id},"result":"0x1"}}'.encode()
            elif self.path == "/missing-version":
                body = f'{{"id":{req_id},"result":"0x1"}}'.encode()
            elif self.path == "/wrong-id":
                body = b'{"jsonrpc":"2.0","id":999,"result":"0x1"}'
            elif self.path == "/missing-id":
                body = b'{"jsonrpc":"2.0","result":"0x1"}'
            elif self.path == "/bool-id":
                body = b'{"jsonrpc":"2.0","id":true,"result":"0x1"}'
            elif self.path == "/str-id":
                body = f'{{"jsonrpc":"2.0","id":"{req_id}","result":"0x1"}}'.encode()
            elif self.path == "/extra-envelope-key":
                body = (
                    f'{{"jsonrpc":"2.0","id":{req_id},"result":"0x1","extra":"smuggled"}}'
                ).encode()
            elif self.path == "/non-object":
                body = f'[{{"jsonrpc":"2.0","id":{req_id},"result":"0x1"}}]'.encode()
            else:
                self.send_response(404)
                self.end_headers()
                return

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

    server = HTTPServer(("127.0.0.1", 0), _StrictRpcEnvelopeHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{server.server_port}"

        # 1. Saída (allow_nan=False): valores não finitos devem falhar fechado antes de enviar rede.
        outbound_client = JsonRpcClient(f"{base_url}/valid", timeout=5.0)
        for non_finite in (math.nan, math.inf, -math.inf):
            with pytest.raises(JsonRpcError, match="FAIL_CLOSED"):
                outbound_client.call("eth_call", [non_finite])
        assert received_paths == []

        # 2. Entrada: NaN/Infinity/-Infinity devem ser rejeitados fail-closed.
        for bad_path in ("/nan", "/inf", "/neg-inf"):
            with pytest.raises(JsonRpcError, match="FAIL_CLOSED"):
                JsonRpcClient(f"{base_url}{bad_path}", timeout=5.0).call("eth_chainId")

        # 3. Entrada: chave duplicada (sobrescrevendo status) e colisão pós-NFC devem falhar fechado.
        with pytest.raises(JsonRpcError, match="FAIL_CLOSED"):
            JsonRpcClient(f"{base_url}/dup-status", timeout=5.0).eth_get_transaction_receipt(
                "0x" + ("11" * 32)
            )
        with pytest.raises(JsonRpcError, match="FAIL_CLOSED"):
            JsonRpcClient(f"{base_url}/nfc-dup", timeout=5.0).call("eth_chainId")

        # 4. Entrada: envelope JSON-RPC 2.0 inválido (versão, id divergente/bool/string/ausente,
        # chaves extras ou raiz não-objeto) deve falhar fechado.
        for bad_envelope_path in (
            "/bad-version",
            "/missing-version",
            "/wrong-id",
            "/missing-id",
            "/bool-id",
            "/str-id",
            "/extra-envelope-key",
            "/non-object",
        ):
            with pytest.raises(JsonRpcError, match="FAIL_CLOSED"):
                JsonRpcClient(f"{base_url}{bad_envelope_path}", timeout=5.0).call("eth_chainId")

        # 5. Controle positivo: envelope JSON-RPC 2.0 válido com correlação de id é aceito.
        valid_client = JsonRpcClient(f"{base_url}/valid", timeout=5.0)
        assert valid_client.eth_chain_id() == 0x66EEE
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)

    _assert_runtime_not_in_sys_modules()


def test_check_agievm_abi_drift_detects_seams_sha256_and_reason_codes_mismatch(
    tmp_path: Path,
) -> None:
    """Teste consumidor fail-closed: `check_agievm_abi_drift.py` detecta drift em `seams` (`seams_sha256`, `reason_codes`, `sources`)."""
    import copy
    import importlib.util

    _assert_runtime_not_in_sys_modules()

    repo_root = Path(__file__).resolve().parents[3]
    script_path = repo_root / "scripts" / "check_agievm_abi_drift.py"
    spec = importlib.util.spec_from_file_location("check_agievm_abi_drift_under_test", script_path)
    assert spec is not None and spec.loader is not None
    drift_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(drift_mod)

    manifest_path = (
        Path(__file__).resolve().parents[1] / "src" / "agievm_verifier" / "abi" / "manifest.json"
    )
    base_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    # Constrói um par canônico determinístico contendo REJECTED_COMPOSITIONAL_RISK.
    canonical_manifest = copy.deepcopy(base_manifest)
    if "REJECTED_COMPOSITIONAL_RISK" not in canonical_manifest["seams"]["reason_codes"]:
        canonical_manifest["seams"]["reason_codes"].append("REJECTED_COMPOSITIONAL_RISK")

    # 1. Controle positivo: manifestos idênticos passam na checagem de paridade com check_seams=True.
    assert (
        drift_mod.check_parity(
            canonical_manifest,
            "agievm-client",
            copy.deepcopy(canonical_manifest),
            "arkhe-chain",
            check_seams=True,
        )
        == []
    )

    # 2. Divergência em seams.seams_sha256 deve falhar fechado.
    drifted_sha = copy.deepcopy(canonical_manifest)
    drifted_sha["seams"]["seams_sha256"] = "0" * 64
    sha_errors = drift_mod.check_parity(
        drifted_sha,
        "agievm-client",
        canonical_manifest,
        "arkhe-chain",
        check_seams=True,
    )
    assert any("seams.seams_sha256" in err for err in sha_errors), sha_errors

    # 3. Divergência em seams.reason_codes (ex.: ausência de REJECTED_COMPOSITIONAL_RISK) deve falhar fechado.
    drifted_codes = copy.deepcopy(canonical_manifest)
    drifted_codes["seams"]["reason_codes"] = [
        code
        for code in drifted_codes["seams"]["reason_codes"]
        if code != "REJECTED_COMPOSITIONAL_RISK"
    ]
    code_errors = drift_mod.check_parity(
        drifted_codes,
        "agievm-client",
        canonical_manifest,
        "arkhe-chain",
        check_seams=True,
    )
    assert any(
        "seams.reason_codes" in err and "REJECTED_COMPOSITIONAL_RISK" in err for err in code_errors
    ), code_errors

    # 4. Divergência em seams.sources (ex.: hash de ActionGate.sol) deve falhar fechado.
    drifted_sources = copy.deepcopy(canonical_manifest)
    drifted_sources["seams"]["sources"]["ActionGate.sol"]["sha256"] = "f" * 64
    source_errors = drift_mod.check_parity(
        drifted_sources,
        "agievm-client",
        canonical_manifest,
        "arkhe-chain",
        check_seams=True,
    )
    assert any("seams.sources" in err and "ActionGate.sol" in err for err in source_errors), (
        source_errors
    )

    # 5. Validação estrutural fechada em validate_abi_dir() rejeita seams ausente/malformado.
    abi_src_dir = manifest_path.parent
    bad_dir = tmp_path / "bad_seams_abi"
    bad_dir.mkdir()
    for artifact in abi_src_dir.glob("*.json"):
        if artifact.name != "manifest.json":
            (bad_dir / artifact.name).write_bytes(artifact.read_bytes())

    invalid_seams_cases = [
        ("missing_seams", lambda m: m.pop("seams", None)),
        ("bad_schema", lambda m: m["seams"].__setitem__("schema_version", "agievm-seams-v999")),
        ("bad_sha", lambda m: m["seams"].__setitem__("seams_sha256", "not-a-hex64")),
        ("empty_codes", lambda m: m["seams"].__setitem__("reason_codes", [])),
        (
            "extra_source_key",
            lambda m: m["seams"]["sources"]["ActionGate.sol"].__setitem__("extra", "forbidden"),
        ),
    ]
    for case_name, mutator in invalid_seams_cases:
        mutated = copy.deepcopy(canonical_manifest)
        mutator(mutated)
        (bad_dir / "manifest.json").write_text(json.dumps(mutated), encoding="utf-8")
        _, dir_errors = drift_mod.validate_abi_dir(bad_dir, f"case-{case_name}")
        assert any("seams" in err for err in dir_errors), (case_name, dir_errors)

    _assert_runtime_not_in_sys_modules()


def test_strict_hex_rejects_internal_whitespace_and_short_padded_bytes32_address() -> None:
    """Teste consumidor fail-closed: rejeita whitespace interno/externo e palavras ABI curtas preenchidas com espaços."""
    from agievm_verifier.abi import AbiError, hex_to_bytes
    from agievm_verifier.agi_n1_receipt_canon import (
        AGI_N1_RECEIPT_SEALED_TOPIC0,
        _encode_address,
        _encode_bytes32,
        decode_agi_n1_receipt_sealed_log,
        normalize_address,
        normalize_bytes32,
        parse_strict_hex_bytes,
    )

    _assert_runtime_not_in_sys_modules()

    short_padded_bytes32 = "0xab" + (" " * 62)
    spaced_bytes32 = "0x" + "  ".join(["aa"] * 32)
    tabbed_bytes32 = "0x" + ("aa" * 16) + "\t" + ("bb" * 15) + "b"
    trailing_nl_bytes32 = "0x" + ("aa" * 32) + "\n"
    leading_ws_bytes32 = " 0x" + ("aa" * 32)
    short_padded_address = "0xab" + (" " * 38)
    spaced_address = "0x" + " ".join(["11"] * 20)
    trailing_nl_address = "0x" + ("11" * 20) + "\n"

    # 1. Contrato direto de parse_strict_hex_bytes.
    assert parse_strict_hex_bytes("0x" + ("AB" * 32), expected_len=32) == b"\xab" * 32
    assert parse_strict_hex_bytes("0x", allow_empty=True) == b""
    for bad_hex in (
        short_padded_bytes32,
        spaced_bytes32,
        trailing_nl_bytes32,
        leading_ws_bytes32,
        "0xab  cd",
        "0xab\ncd",
        "0xab\tcd",
    ):
        with pytest.raises(ValueError):
            parse_strict_hex_bytes(bad_hex)

    # 2. normalize_bytes32 e _encode_bytes32 devem rejeitar bytes32 preenchido com espaços/whitespace.
    for bad_b32 in (
        short_padded_bytes32,
        spaced_bytes32,
        tabbed_bytes32,
        trailing_nl_bytes32,
        leading_ws_bytes32,
    ):
        with pytest.raises(ValueError):
            normalize_bytes32(bad_b32, "test_bytes32")
        with pytest.raises(ValueError):
            _encode_bytes32(bad_b32)

    valid_b32 = "0x" + ("AB" * 32)
    assert normalize_bytes32(valid_b32) == "0x" + ("ab" * 32)
    assert len(_encode_bytes32(valid_b32)) == 32

    # 3. normalize_address e _encode_address devem rejeitar address preenchido com espaços/whitespace.
    for bad_addr in (short_padded_address, spaced_address, trailing_nl_address):
        with pytest.raises(ValueError):
            normalize_address(bad_addr, "test_address")
        with pytest.raises(ValueError):
            _encode_address(bad_addr)

    valid_addr = "0x" + ("CD" * 20)
    assert normalize_address(valid_addr) == "0x" + ("cd" * 20)
    encoded_addr = _encode_address(valid_addr)
    assert len(encoded_addr) == 32
    assert encoded_addr[:12] == b"\x00" * 12

    # 4. IndependentReplayBundle deve rejeitar bytes32 com espaços e canonical_payload com whitespace.
    valid_bundle = IndependentReplayBundle.create(
        chat_seed=CHAT_SEED,
        model_id=MODEL_ID,
        gas_cost=GAS_COST,
        harness_hash=HARNESS_HASH,
    )
    for bad_field in ("chat_seed", "model_id", "harness_hash", "receipt_digest"):
        kwargs = {
            "chat_seed": CHAT_SEED,
            "model_id": MODEL_ID,
            "gas_cost": GAS_COST,
            "harness_hash": HARNESS_HASH,
            "receipt_digest": valid_bundle.receipt_digest,
            bad_field: short_padded_bytes32,
        }
        with pytest.raises(IndependentReplayVerificationError, match=ERR_REPLAY_BUNDLE_INVALID):
            IndependentReplayBundle(**kwargs)  # type: ignore[arg-type]

    for bad_payload in ("0xab  cd", " 0xabcd ", "0xab\tcd", "0xab\ncd", "   ", "0x"):
        with pytest.raises(IndependentReplayVerificationError, match=ERR_REPLAY_BUNDLE_INVALID):
            IndependentReplayBundle(
                chat_seed=CHAT_SEED,
                model_id=MODEL_ID,
                gas_cost=GAS_COST,
                harness_hash=HARNESS_HASH,
                receipt_digest=valid_bundle.receipt_digest,
                canonical_payload=bad_payload,
            )

    # 5. decode_agi_n1_receipt_sealed_log deve rejeitar data com whitespace interno e aceitar payload válido.
    empty_str_offset = (13 * 32).to_bytes(32, "big")
    zero_word = b"\x00" * 32
    valid_log_data = b"".join(
        [
            zero_word,  # model_id
            empty_str_offset,  # off_model_name
            empty_str_offset,  # off_model_version
            zero_word,  # policy_id
            empty_str_offset,  # off_policy_version
            zero_word,  # evidence_coverage
            zero_word,  # risk_score
            zero_word,  # safety_reason_code
            zero_word,  # safety_veto_hash
            zero_word,  # consent_scope
            zero_word,  # pii_commitment
            zero_word,  # regulatory_trail_hash
            zero_word,  # pinned_model_id
            zero_word,  # empty string length = 0
        ]
    )
    spaced_log_data_hex = "0x" + valid_log_data.hex()[:64] + "  " + valid_log_data.hex()[64:]
    log_with_whitespace = {
        "topics": [
            AGI_N1_RECEIPT_SEALED_TOPIC0,
            CHAT_SEED,
            MODEL_ID,
            HARNESS_HASH,
        ],
        "data": spaced_log_data_hex,
    }
    with pytest.raises(ValueError):
        decode_agi_n1_receipt_sealed_log(log_with_whitespace)
    decoded_valid = decode_agi_n1_receipt_sealed_log(
        {**log_with_whitespace, "data": "0x" + valid_log_data.hex()}
    )
    assert decoded_valid["receipt_hash"] == CHAT_SEED

    # 6. abi.hex_to_bytes deve rejeitar espaços internos/externos (inclusive 62 espaços em bytes32).
    with pytest.raises(AbiError):
        hex_to_bytes(spaced_bytes32, expected_len=32)
    with pytest.raises(AbiError):
        hex_to_bytes(short_padded_bytes32, expected_len=32)
    with pytest.raises(AbiError):
        hex_to_bytes("0xab  cd")
    with pytest.raises(AbiError):
        hex_to_bytes(" 0xabcd ")
    with pytest.raises(AbiError):
        hex_to_bytes("0xabcd\n")
    with pytest.raises(AbiError):
        hex_to_bytes("0x" + ("a" * 63), expected_len=32)

    # Controles positivos de abi.hex_to_bytes.
    assert hex_to_bytes("0x" + ("aa" * 32), expected_len=32) == b"\xaa" * 32
    assert hex_to_bytes("0x") == b""
    assert hex_to_bytes("0x1") == b"\x01"

    _assert_runtime_not_in_sys_modules()
