"""Testes de regressão de consumidor para guarda fail-closed anti-pickle em `quadratic-agi`."""

from __future__ import annotations

import json
import os
import pickle
import struct
from pathlib import Path

import pytest
from agi_core.anti_pickle_guard import (
    UnsafePickleArtifactError,
    assert_not_pickle_artifact,
)
from agi_core.stateful_graph import JsonlWalCheckpointStore
from agi_n1_stages.model_registry import (
    AiArtifactPin,
    compute_model_weights_sha256,
)


class _ExploitPayload:
    def __reduce__(self) -> tuple[object, tuple[str]]:
        return (os.system, ("echo should-never-execute",))


def test_model_loaders_reject_pickle_extension_and_disguised_magic_bytes(
    tmp_path: Path,
) -> None:
    """Teste consumidor que falha ao remover a guarda anti-pickle dos loaders/validadores."""
    # 1. Extensões `.pkl` / `.pickle` rejeitadas no loader de pesos, WAL de checkpoint e AIBOM pin.
    for ext in (".pkl", ".pickle"):
        bad_weights = tmp_path / f"model{ext}"
        bad_weights.write_bytes(b"non-pickle-content")
        with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
            compute_model_weights_sha256(bad_weights)

        bad_wal = tmp_path / f"checkpoint{ext}"
        with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
            JsonlWalCheckpointStore(wal_path=bad_wal)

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

    # 2. Payloads pickle (protocolos 0–5) renomeados para `.bin`, `.pt` e `.jsonl` rejeitados fail-closed.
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

        disguised_wal = tmp_path / f"wal_p{proto}.bin"
        disguised_wal.write_bytes(exploit_bytes)
        with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
            JsonlWalCheckpointStore(wal_path=disguised_wal)

    # 3. Controles positivos: safetensors válido e WAL JSONL válido passam normalmente.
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

    valid_wal = tmp_path / "checkpoints.jsonl"
    store = JsonlWalCheckpointStore(wal_path=valid_wal)
    assert store.checkpoint_digest == ""
