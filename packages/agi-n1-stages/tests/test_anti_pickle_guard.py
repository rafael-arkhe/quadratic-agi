"""Testes de regressão de consumidor para guarda fail-closed anti-pickle em `quadratic-agi`."""

from __future__ import annotations

import json
import os
import pickle
import struct
import subprocess
import sys
from pathlib import Path

import pytest
from agi_n1_stages.anti_pickle_guard import (
    UnsafePickleArtifactError,
    assert_not_pickle_artifact,
)
from agi_n1_stages.model_registry import (
    AiArtifactPin,
    compute_model_weights_sha256,
)


class _ExploitPayload:
    def __reduce__(self) -> tuple[object, tuple[str]]:
        return (os.system, ("echo should-never-execute",))


def _assert_wal_checkpoint_store_rejects_pickle_in_subprocess(tmp_path: Path) -> None:
    """Executa asserções de `JsonlWalCheckpointStore` em subprocesso isolado.

    Evita carregar `agi_core.stateful_graph` em `sys.modules` do processo de testes
    de `agi-n1-stages`, preservando a fronteira de isolamento TCB de `verifier.py`.
    """
    repo_root = Path(__file__).resolve().parents[3]
    extra_paths = [
        str(repo_root / "packages" / "agi-core" / "src"),
        str(repo_root / "packages" / "agi-n1-stages" / "src"),
    ]
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join([*extra_paths, *([existing_pp] if existing_pp else [])])
    script = """
import os
import pickle
import sys
from pathlib import Path

from agi_core.stateful_graph import JsonlWalCheckpointStore
from agi_n1_stages.anti_pickle_guard import UnsafePickleArtifactError

class _Exploit:
    def __reduce__(self):
        return (os.system, ("echo should-never-execute",))

tmp_dir = Path(sys.argv[1])
for ext in (".pkl", ".pickle"):
    bad_wal = tmp_dir / f"checkpoint{ext}"
    try:
        JsonlWalCheckpointStore(wal_path=bad_wal)
    except UnsafePickleArtifactError as exc:
        assert "FAIL_CLOSED" in str(exc)
    else:
        raise AssertionError(f"Esperado UnsafePickleArtifactError para {bad_wal}")

for proto in range(6):
    exploit_bytes = pickle.dumps(_Exploit(), protocol=proto)
    disguised_wal = tmp_dir / f"wal_p{proto}.bin"
    disguised_wal.write_bytes(exploit_bytes)
    try:
        JsonlWalCheckpointStore(wal_path=disguised_wal)
    except UnsafePickleArtifactError as exc:
        assert "FAIL_CLOSED" in str(exc)
    else:
        raise AssertionError(f"Esperado UnsafePickleArtifactError para {disguised_wal}")

valid_wal = tmp_dir / "checkpoints.jsonl"
store = JsonlWalCheckpointStore(wal_path=valid_wal)
assert store.checkpoint_digest == ""
"""
    proc = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


def test_model_loaders_reject_pickle_extension_and_disguised_magic_bytes(
    tmp_path: Path,
) -> None:
    """Teste consumidor que falha ao remover a guarda anti-pickle dos loaders/validadores."""
    # 1. Extensões `.pkl` / `.pickle` rejeitadas no loader de pesos e AIBOM pin.
    for ext in (".pkl", ".pickle"):
        bad_weights = tmp_path / f"model{ext}"
        bad_weights.write_bytes(b"non-pickle-content")
        with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
            compute_model_weights_sha256(bad_weights)

        pin = AiArtifactPin(
            model_id="agi-n1-v1",
            hf_commit_sha="a" * 40,
            weights_sha256="b" * 64,
            policy_epoch=1,
            safety_plane_epoch=1,
            signature_ref="sig:ed25519:v1",
            artifact_uri=f"https://huggingface.co/arkhe/n1/resolve/{'a' * 40}/weights{ext}",
        )
        with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
            pin.to_canonical_dict()

    # 2. Payloads pickle (protocolos 0–5) renomeados para `.bin` e `.pt` rejeitados fail-closed.
    for proto in range(6):
        exploit_bytes = pickle.dumps(_ExploitPayload(), protocol=proto)
        benign_bytes = pickle.dumps({"weights": [1, 2, 3]}, protocol=proto)
        for disguised_name in (f"weights_p{proto}.bin", f"weights_p{proto}.pt"):
            disguised_file = tmp_path / disguised_name
            disguised_file.write_bytes(exploit_bytes)
            with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
                compute_model_weights_sha256(disguised_file)
            with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
                assert_not_pickle_artifact(disguised_file, benign_bytes)

    # 3. WAL de checkpoint em `agi_core.stateful_graph` validado em subprocesso isolado de TCB.
    _assert_wal_checkpoint_store_rejects_pickle_in_subprocess(tmp_path)

    # 4. Controles positivos: safetensors válido e AIBOM pin válido passam normalmente.
    valid_st = tmp_path / "model.safetensors"
    st_hdr = json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode()
    valid_st.write_bytes(struct.pack("<Q", len(st_hdr)) + st_hdr + b"\x00\x00\x00\x00")
    digest = compute_model_weights_sha256(valid_st)
    assert len(digest) == 64

    valid_pin = AiArtifactPin(
        model_id="agi-n1-v1",
        hf_commit_sha="a" * 40,
        weights_sha256=digest,
        policy_epoch=1,
        safety_plane_epoch=1,
        signature_ref="sig:ed25519:v1",
        artifact_uri=f"https://huggingface.co/arkhe/n1/resolve/{'a' * 40}/model.safetensors",
    )
    assert valid_pin.to_canonical_dict()["weights_sha256"] == digest
