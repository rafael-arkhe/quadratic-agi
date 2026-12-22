"""Testes de reconciliação idempotente de ancoragem episódica (`N1EpisodeAnchor`).

Valida a máquina de estados explícita (`PENDING -> SUBMITTED -> CONFIRMED |
RECONCILIATION_REQUIRED | FAILED`) em `agi_n1_stages.episodic`:
1. Timeout de RPC após inclusão em bloco transiciona para `RECONCILIATION_REQUIRED` e
   reconcilia via consulta on-chain idempotente sem duplicar ancoragem.
2. Timeout de RPC antes da inclusão em bloco só reenvia após confirmação explícita de
   ausência on-chain.
3. Falha de RPC na reconsulta ou recibo divergente falha fechado mantendo
   `RECONCILIATION_REQUIRED` sem reenvio cego.
4. Solicitação inválida falha fechado em `FAILED` sem chamar o transporte RPC.

NOTA DE ISOLAMENTO TCB:
Assim como `test_runtime_sdk_boundary.py`, este módulo nunca importa
`agi_n1_stages.episodic` no processo pai do `pytest`, executando as asserções em
subprocessos Python isolados para preservar a invariante de `sys.modules` do
verificador TCB (`test_verifier_tcb_and_evidence.py`).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
_SRC_PATHS: tuple[str, ...] = (
    str(REPO_ROOT / "packages" / "agi-n1-stages" / "src"),
    str(REPO_ROOT / "packages" / "agi-core" / "src"),
)


def _run_isolated_python(script: str, *, context: str) -> None:
    """Executa verificações de `agi_n1_stages.episodic` em subprocesso Python isolado."""
    bootstrap = (
        "import sys\n"
        f"for _p in {_SRC_PATHS!r}:\n"
        "    if _p not in sys.path:\n"
        "        sys.path.insert(0, _p)\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", bootstrap + script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, (
        f"Subprocesso isolado ({context}) falhou:\n"
        f"STDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}"
    )


_HARNESS_PREAMBLE = """
import hashlib
from agi_n1_stages.episodic import (
    AnchorState,
    EpisodeAnchorReconciler,
    EpisodeAnchorRequest,
    HumanDecision,
    N1EpisodeAnchorReconciler,
    OnChainEpisodeReceipt,
    REASON_INVALID_ANCHOR_REQUEST,
    REASON_OK,
    REASON_RECONCILED_ONCHAIN,
    REASON_RECONCILIATION_REQUIRED,
)


def _h(label: str) -> str:
    return "0x" + hashlib.sha256(label.encode("utf-8")).hexdigest()


def _make_request(label: str = "ep-1", *, signature_verified: bool = True) -> EpisodeAnchorRequest:
    proposal_hash = _h(f"proposal-{label}")
    return EpisodeAnchorRequest(
        receipt_hash=_h(f"receipt-{label}"),
        proposal_hash=proposal_hash,
        model_id=_h("model-arkhe-agi-n1-v1"),
        chat_seed=_h(f"seed-{label}"),
        consent_scope="consent-n1-v1",
        human_decision=HumanDecision(
            proposal_hash=proposal_hash,
            decision_type="APPROVE",
            operator_id_hash=_h("operator-1"),
            rationale_hash=_h("rationale-1"),
            decided_at=1_760_000_000,
            signature_verified=signature_verified,
        ),
    )


class _FaultInjectableN1AnchorTransport:
    def __init__(self) -> None:
        self.submit_calls = 0
        self.query_calls = 0
        self.sequence = 0
        self.onchain_receipts: dict[str, OnChainEpisodeReceipt] = {}
        self.timeout_after_block_inclusion = False
        self.timeout_before_block_inclusion = False
        self.timeout_on_query = False
        self.override_query_receipt: OnChainEpisodeReceipt | None = None

    def submit_anchor_episode(self, request: EpisodeAnchorRequest) -> OnChainEpisodeReceipt:
        self.submit_calls += 1
        if self.timeout_before_block_inclusion:
            raise TimeoutError("RPC timeout antes da inclusão em bloco")
        key = request.receipt_hash.lower()
        if key in self.onchain_receipts:
            raise RuntimeError(f"DUPLICATE_ANCHOR_ATTEMPT: {request.receipt_hash}")
        self.sequence += 1
        receipt = OnChainEpisodeReceipt(
            receipt_hash=request.receipt_hash,
            finalized=True,
            sequence=self.sequence,
            mmr_root=_h(f"mmr-{self.sequence}-{key}"),
            proposal_hash=request.proposal_hash,
            decision_type=request.human_decision.decision_type,
            evm_tx_hash=_h(f"tx-{self.sequence}-{key}"),
            evm_block_number=100_000 + self.sequence,
        )
        self.onchain_receipts[key] = receipt
        if self.timeout_after_block_inclusion:
            raise TimeoutError("RPC timeout após inclusão em bloco no N1EpisodeAnchor")
        return receipt

    def query_onchain_receipt(self, receipt_hash: str) -> OnChainEpisodeReceipt | None:
        self.query_calls += 1
        if self.timeout_on_query:
            raise TimeoutError("RPC timeout ao consultar N1EpisodeAnchor.verifyFinalizedEpisode")
        if self.override_query_receipt is not None:
            return self.override_query_receipt
        return self.onchain_receipts.get(receipt_hash.lower())
"""


def test_rpc_timeout_after_block_inclusion_reconciles_without_duplicate_anchor() -> None:
    """Timeout de RPC após inclusão em bloco entra em RECONCILIATION_REQUIRED e reconcilia sem duplicar ancoragem."""
    _run_isolated_python(
        _HARNESS_PREAMBLE
        + """
transport = _FaultInjectableN1AnchorTransport()
transport.timeout_after_block_inclusion = True

reconciler = N1EpisodeAnchorReconciler(transport)
assert isinstance(reconciler, EpisodeAnchorReconciler)

req = _make_request("timeout-after-inclusion")

# 1. Primeira submissão inclui no bloco, mas o RPC expira -> transição explícita RECONCILIATION_REQUIRED (sem retry cego).
first = reconciler.anchor_episode(req)
assert first.state == AnchorState.RECONCILIATION_REQUIRED
assert first.reason_code == REASON_RECONCILIATION_REQUIRED
assert first.attempts == 1
assert transport.submit_calls == 1
assert transport.query_calls == 0
assert reconciler.get_state(req.receipt_hash) == AnchorState.RECONCILIATION_REQUIRED
assert [t.to_state for t in first.transitions] == [
    AnchorState.SUBMITTED,
    AnchorState.RECONCILIATION_REQUIRED,
]

# 2. Reconciliação idempotente consulta N1EpisodeAnchor on-chain e confirma sem reenviar transação.
transport.timeout_after_block_inclusion = False
reconciled = reconciler.reconcile(req.receipt_hash, resubmit_if_absent=True)
assert reconciled.state == AnchorState.CONFIRMED
assert reconciled.reason_code == REASON_RECONCILED_ONCHAIN
assert reconciled.attempts == 1
assert reconciled.reconciliation_checks == 1
assert transport.submit_calls == 1
assert transport.query_calls == 1
assert reconciled.onchain_receipt is not None
assert reconciled.onchain_receipt.is_verified_finalized is True
assert reconciled.onchain_receipt.proposal_hash == req.proposal_hash
assert [t.to_state for t in reconciled.transitions] == [
    AnchorState.SUBMITTED,
    AnchorState.RECONCILIATION_REQUIRED,
    AnchorState.CONFIRMED,
]

# 3. Nova chamada a anchor_episode ou reconcile permanece idempotente (zero reenvio).
replay = reconciler.anchor_episode(req)
assert replay.state == AnchorState.CONFIRMED
assert transport.submit_calls == 1
assert transport.query_calls == 1

# 4. Mesmo se o chamador reexecutar anchor_episode diretamente durante RECONCILIATION_REQUIRED,
# o reconciliador consulta o receipt on-chain antes de qualquer reenvio e evita duplicação.
req2 = _make_request("direct-recall-after-timeout")
transport.timeout_after_block_inclusion = True
rec2_timeout = reconciler.anchor_episode(req2)
assert rec2_timeout.state == AnchorState.RECONCILIATION_REQUIRED
assert transport.submit_calls == 2

transport.timeout_after_block_inclusion = False
rec2_retry = reconciler.anchor_episode(req2)
assert rec2_retry.state == AnchorState.CONFIRMED
assert rec2_retry.reason_code == REASON_RECONCILED_ONCHAIN
assert transport.submit_calls == 2
assert transport.query_calls == 2
""",
        context="rpc_timeout_after_block_inclusion_reconciles_without_duplicate_anchor",
    )


def test_rpc_timeout_before_block_inclusion_resubmits_only_after_confirmed_absence() -> None:
    """Timeout antes da inclusão exige confirmação de ausência on-chain antes de reenviar."""
    _run_isolated_python(
        _HARNESS_PREAMBLE
        + """
transport = _FaultInjectableN1AnchorTransport()
transport.timeout_before_block_inclusion = True
reconciler = N1EpisodeAnchorReconciler(transport)
req = _make_request("timeout-before-inclusion")

first = reconciler.anchor_episode(req)
assert first.state == AnchorState.RECONCILIATION_REQUIRED
assert transport.submit_calls == 1
assert transport.query_calls == 0

# Sem resubmit_if_absent=True, consulta confirma ausência mas mantém RECONCILIATION_REQUIRED sem reenviar.
checked = reconciler.reconcile(req.receipt_hash, resubmit_if_absent=False)
assert checked.state == AnchorState.RECONCILIATION_REQUIRED
assert transport.submit_calls == 1
assert transport.query_calls == 1

# Com rede recuperada e resubmit_if_absent=True, consulta confirma ausência e reenvia uma única vez.
transport.timeout_before_block_inclusion = False
confirmed = reconciler.reconcile(req.receipt_hash, resubmit_if_absent=True)
assert confirmed.state == AnchorState.CONFIRMED
assert confirmed.reason_code == REASON_OK
assert confirmed.attempts == 2
assert confirmed.reconciliation_checks == 2
assert transport.submit_calls == 2
assert transport.query_calls == 2
""",
        context="rpc_timeout_before_block_inclusion_resubmits_only_after_confirmed_absence",
    )


def test_reconciliation_query_timeout_fails_closed_without_resubmit() -> None:
    """Falha/timeout na reconsulta on-chain mantém RECONCILIATION_REQUIRED fail-closed sem reenviar."""
    _run_isolated_python(
        _HARNESS_PREAMBLE
        + """
transport = _FaultInjectableN1AnchorTransport()
transport.timeout_before_block_inclusion = True
reconciler = N1EpisodeAnchorReconciler(transport)
req = _make_request("query-timeout-fail-closed")

first = reconciler.anchor_episode(req)
assert first.state == AnchorState.RECONCILIATION_REQUIRED
assert transport.submit_calls == 1

transport.timeout_before_block_inclusion = False
transport.timeout_on_query = True
still_pending = reconciler.reconcile(req.receipt_hash, resubmit_if_absent=True)
assert still_pending.state == AnchorState.RECONCILIATION_REQUIRED
assert still_pending.reason_code == REASON_RECONCILIATION_REQUIRED
assert transport.submit_calls == 1
assert transport.query_calls == 1
""",
        context="reconciliation_query_timeout_fails_closed_without_resubmit",
    )


def test_reconciliation_rejects_mismatched_or_unverified_onchain_receipt_fail_closed() -> None:
    """Recibo on-chain com proposal_hash divergente ou mmr_root zerado nunca confirma nem reenvia."""
    _run_isolated_python(
        _HARNESS_PREAMBLE
        + """
transport = _FaultInjectableN1AnchorTransport()
transport.timeout_after_block_inclusion = True
reconciler = N1EpisodeAnchorReconciler(transport)
req = _make_request("mismatched-receipt")

first = reconciler.anchor_episode(req)
assert first.state == AnchorState.RECONCILIATION_REQUIRED
assert transport.submit_calls == 1

# Simula resposta adulterada/divergente no RPC de consulta.
transport.override_query_receipt = OnChainEpisodeReceipt(
    receipt_hash=req.receipt_hash,
    finalized=True,
    sequence=99,
    mmr_root=_h("mmr-tampered"),
    proposal_hash=_h("different-proposal"),
    decision_type="APPROVE",
)
res = reconciler.reconcile(req.receipt_hash, resubmit_if_absent=True)
assert res.state == AnchorState.RECONCILIATION_REQUIRED
assert res.reason_code == REASON_RECONCILIATION_REQUIRED
assert res.onchain_receipt is None
assert transport.submit_calls == 1
assert transport.query_calls == 1
""",
        context="reconciliation_rejects_mismatched_or_unverified_onchain_receipt_fail_closed",
    )


def test_invalid_anchor_request_fails_closed_without_rpc_call() -> None:
    """Solicitação inválida (HumanDecision não verificada) falha fechado em FAILED sem tocar o RPC."""
    _run_isolated_python(
        _HARNESS_PREAMBLE
        + """
transport = _FaultInjectableN1AnchorTransport()
reconciler = N1EpisodeAnchorReconciler(transport)
invalid_req = _make_request("invalid-sig", signature_verified=False)

rec = reconciler.anchor_episode(invalid_req)
assert rec.state == AnchorState.FAILED
assert rec.reason_code == REASON_INVALID_ANCHOR_REQUEST
assert rec.attempts == 0
assert transport.submit_calls == 0
assert transport.query_calls == 0
""",
        context="invalid_anchor_request_fails_closed_without_rpc_call",
    )
