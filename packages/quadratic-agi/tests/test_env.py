import json
import os
import socket
import tempfile
import threading
import time
from pathlib import Path

import blake3
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from agi_core.infra import (
    GATE_LEASE_DOMAIN,
    GovernanceSidecarClient,
    SidecarConfig,
    canonical_json_bytes,
)
from quadratic_agi.env.environment import QuadraticEnv
from quadratic_agi.env.tasks import Task, TaskGenerator
from quadratic_agi.env.verifiers import verify
from quadratic_agi.train.self_play import run_self_play


@pytest.fixture
def governance_client():
    """Lightweight Ed25519-signed UDS sidecar fixture for quadratic-agi unit tests."""
    with tempfile.TemporaryDirectory() as tmp:
        sock_path = str(Path(tmp) / "sidecar.sock")
        sk = Ed25519PrivateKey.generate()
        pubkey_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(16)
        srv.settimeout(0.1)
        stop_event = threading.Event()
        seq = 0

        def _serve():
            nonlocal seq
            while not stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    data = conn.recv(1024 * 1024)
                    if not data:
                        continue
                    req = json.loads(data.decode("utf-8").splitlines()[0])
                    if req.get("type") == "evaluate_gate":
                        seq += 1
                        now = int(time.time())
                        lease_body = {
                            "action": "continue",
                            "allowed": True,
                            "checkpoint_digest": req["checkpoint_digest"],
                            "evidence_hash": "00" * 32,
                            "expires_at": now + 120,
                            "issued_at": now,
                            "lease_id": f"lease-unit-{seq}",
                            "ledger_entry_hash": "aa" * 32,
                            "runtime_id": req["runtime_id"],
                        }
                        digest = blake3.blake3(
                            GATE_LEASE_DOMAIN + canonical_json_bytes(lease_body)
                        ).digest()
                        sig_hex = sk.sign(digest).hex()
                        resp = {
                            "status": "gate_lease",
                            "lease": {
                                **lease_body,
                                "decision": {
                                    "allowed": True,
                                    "action": "continue",
                                    "reason": "approved",
                                    "interrupt_signal": None,
                                    "verdict": None,
                                    "evidence_accumulator_hash": None,
                                    "error": None,
                                },
                                "sidecar_pubkey_hex": pubkey_hex,
                                "signature_hex": sig_hex,
                            },
                        }
                    else:
                        resp = {"status": "rollback_recorded", "ledger_entry_hash": "bb" * 32}
                    conn.sendall(canonical_json_bytes(resp) + b"\n")
            srv.close()

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        try:
            yield GovernanceSidecarClient(
                SidecarConfig(
                    socket_path=sock_path,
                    sidecar_pubkey_hex=pubkey_hex,
                    runtime_id="quadratic-agi-test",
                )
            )
        finally:
            stop_event.set()
            t.join(timeout=2)
            if os.path.exists(sock_path):
                os.unlink(sock_path)


def test_generate_task():
    gen = TaskGenerator(seed=0)
    task = gen.generate("classify_graph", k=4)
    assert task.kind == "classify_graph"
    assert task.solution is not None


def test_env(governance_client):
    env = QuadraticEnv(TaskGenerator(seed=0), governance_client=governance_client)
    obs = env.reset(kind="compute_arf", k=4)
    assert "prompt" in obs
    _, reward, done, info = env.step((0, None))
    assert isinstance(reward, float)
    assert done
    assert "lease_id" in info


def test_task_generator_k4_all_kinds_and_lazy_cache(monkeypatch):
    from quadratic_agi.env import tasks as tasks_mod

    orig_enum = tasks_mod.enumerate_quadratic_h
    calls = []

    def counting_enum(*args, **kwargs):
        calls.append((args, kwargs))
        return orig_enum(*args, **kwargs)

    monkeypatch.setattr(tasks_mod, "enumerate_quadratic_h", counting_enum)

    gen = TaskGenerator(seed=0)
    classify_tasks = [gen.generate("classify_graph", k=4) for _ in range(50)]
    arf_tasks = [gen.generate("compute_arf", k=4) for _ in range(50)]
    agl_tasks = [gen.generate("agl_equiv", k=4) for _ in range(50)]

    assert len(calls) == 1
    assert len(classify_tasks) == 50
    assert any(t.solution[0] > 0 for t in arf_tasks)
    assert any(t.solution[1] is not None for t in arf_tasks)
    assert all(isinstance(t.solution, bool) for t in agl_tasks)


def test_task_generator_agl_equiv_rejects_none_and_k5(monkeypatch):
    from quadratic_agi.env import tasks as tasks_mod

    gen = TaskGenerator(seed=0)
    with pytest.raises(ValueError):
        gen.generate("agl_equiv", k=5)

    monkeypatch.setattr(tasks_mod, "is_agl_equivalent", lambda X, Y, k: None)
    with pytest.raises(ValueError):
        gen.generate("agl_equiv", k=4)


def test_verify_strict_boolean_parsing():
    task_true = Task(
        id="agl_true", kind="agl_equiv", prompt="", payload={}, solution=True
    )
    task_false = Task(
        id="agl_false", kind="agl_equiv", prompt="", payload={}, solution=False
    )

    assert verify(task_true, "False") == 0.0
    assert verify(task_true, "0") == 0.0
    assert verify(task_true, "invalido") == 0.0
    assert verify(task_true, True) == 1.0
    assert verify(task_true, "true") == 1.0
    assert verify(task_true, " True ") == 1.0
    assert verify(task_true, 1) == 0.0

    assert verify(task_false, False) == 1.0
    assert verify(task_false, "false") == 1.0
    assert verify(task_false, "0") == 1.0
    assert verify(task_false, "invalido") == 0.0
    assert verify(task_false, "") == 0.0
    assert verify(task_false, None) == 0.0
    assert verify(task_false, 0) == 0.0


def test_run_self_play_completeness_and_truncation(monkeypatch, governance_client):
    from quadratic_agi.train import self_play as sp_mod

    with pytest.raises(RuntimeError):
        run_self_play(
            k=4,
            timeout=120,
            max_solutions=100,
            require_complete=True,
            governance_client=governance_client,
        )

    partial = run_self_play(
        k=4,
        timeout=120,
        max_solutions=100,
        require_complete=False,
        governance_client=governance_client,
    )
    assert isinstance(partial, list)

    seen_counts = []
    orig_enum = sp_mod.enumerate_quadratic_h

    def recording_enum(*args, **kwargs):
        sols, timed_out = orig_enum(*args, **kwargs)
        seen_counts.append((len(sols), timed_out))
        return sols, timed_out

    monkeypatch.setattr(sp_mod, "enumerate_quadratic_h", recording_enum)
    full = run_self_play(
        k=4,
        timeout=120,
        governance_client=governance_client,
        checkpoint_window=4096,
    )
    assert seen_counts == [(13699, False)]
    assert len(full) > 0
    assert all(item["gtype"] == "cycle_4" for item in full)
