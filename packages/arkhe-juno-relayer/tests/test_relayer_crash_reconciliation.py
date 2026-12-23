"""Testes consumidores de persistência, crash-recovery e reconciliação do ledger de efeitos."""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from arkhe_juno_relayer import (
    REJECTED_DUPLICATE_RECEIPT,
    REJECTED_RPC_UNAVAILABLE,
    ZERO_BYTES32_HEX,
    AnchorEffectState,
    AnchorRelayer,
    AnchorRelayerConfig,
    EffectLedger,
    EvmReceiptEvent,
    RelayerLedgerPurgeReceipt,
    SqliteEffectLedger,
    canonical_receipt_digest,
    compute_idempotency_key,
    compute_mmr_root,
    is_low_s,
    sign_receipt_low_s,
)
from arkhe_juno_relayer.ledger import REDACTED_AFTER_TTL_MARKER, LedgerScrubReceipt

CANONICAL_MANIFEST_V1: dict[str, Any] = {
    "schema_version": "1.0.0",
    "contract": "contracts/cosmwasm/receipt-anchor",
    "target_network": {
        "testnet_chain_id": "uni-7",
        "mainnet_chain_id": "juno-1",
        "feepay_wallet_limit": 100,
    },
    "transport_mode": "direct_relayer_with_staged_axelar_gmp",
    "axelar_gmp_profile": {
        "status": "inactive_until_governance_activation",
        "validator_set_size": 50,
        "voting_mechanism": "quadratic_voting",
        "threshold": {"numerator": 2, "denominator": 3},
    },
}


class SimulatedProcessCrashError(RuntimeError):
    """Exceção simulando término abrupto do processo do relayer após broadcast."""


class FaultInjectableJunoTransport:
    """Simulador de transporte Juno com injeção de falhas pós-broadcast e contadores de chamadas."""

    def __init__(self) -> None:
        self.anchored_hashes: list[str] = []
        self.receipts: dict[str, dict[str, Any]] = {}
        self.sequence: int = 0
        self.mmr_root: str = ZERO_BYTES32_HEX
        self.submit_calls: int = 0
        self.query_receipt_calls: int = 0
        self.crash_on_query_anchor_state: bool = False
        self.timeout_after_anchoring: bool = False
        self.timeout_before_anchoring: bool = False
        self.fail_query_receipt: bool = False

    def _anchor(self, receipt_hash: str, sig_bytes: bytes) -> None:
        if not is_low_s(sig_bytes):
            raise RuntimeError("REJECTED_HIGH_S_SIGNATURE")
        if receipt_hash in self.receipts:
            raise RuntimeError(f"{REJECTED_DUPLICATE_RECEIPT}: {receipt_hash}")
        self.sequence += 1
        self.anchored_hashes.append(receipt_hash)
        self.mmr_root = compute_mmr_root(self.anchored_hashes)
        self.receipts[receipt_hash] = {
            "receipt_hash": receipt_hash,
            "sequence": self.sequence,
            "mmr_root": self.mmr_root,
        }

    def submit_anchor_receipt(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str,
    ) -> Mapping[str, Any]:
        _ = (contract_address, sender_address, fee)
        self.submit_calls += 1
        if self.timeout_before_anchoring:
            raise TimeoutError("broadcast timeout antes da inclusão em bloco")
        body = execute_msg["anchor_receipt"]
        self._anchor(body["receipt_hash"], base64.b64decode(body["signature"]))
        if self.timeout_after_anchoring:
            raise TimeoutError("broadcast timeout após inclusão em bloco")
        return {"tx_hash": f"DIRECT_TX_{self.sequence}"}

    def submit_axelar_gmp(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str,
    ) -> Mapping[str, Any]:
        _ = (contract_address, sender_address, fee)
        self.submit_calls += 1
        if self.timeout_before_anchoring:
            raise TimeoutError("broadcast timeout antes da inclusão em bloco")
        gmp = execute_msg["execute_axelar_gmp"]
        payload = json.loads(base64.b64decode(gmp["payload"]).decode("utf-8"))
        self._anchor(payload["receipt_hash"], base64.b64decode(payload["signature"]))
        if self.timeout_after_anchoring:
            raise TimeoutError("broadcast timeout após inclusão em bloco")
        return {"tx_hash": f"GMP_TX_{self.sequence}"}

    def query_anchor_state(self, *, contract_address: str) -> Mapping[str, Any]:
        _ = contract_address
        if self.crash_on_query_anchor_state:
            raise SimulatedProcessCrashError("crash simulado entre BROADCASTED e CONFIRMED")
        return {"sequence": self.sequence, "mmr_root": self.mmr_root}

    def query_receipt(self, *, contract_address: str, receipt_hash: str) -> Mapping[str, Any]:
        _ = contract_address
        self.query_receipt_calls += 1
        if self.fail_query_receipt:
            raise ConnectionError("juno lcd indisponível durante reconciliação")
        return {"receipt": self.receipts.get(receipt_hash)}


def _sample_event(seq: int = 1) -> EvmReceiptEvent:
    r_hash = f"0x{seq:064x}"
    return EvmReceiptEvent(
        source_chain="arbitrum",
        source_address="0x1234567890abcdef1234567890abcdef12345678",
        receipt_hash=r_hash,
        parent_hash=ZERO_BYTES32_HEX,
        model_id=ZERO_BYTES32_HEX,
        chat_seed=ZERO_BYTES32_HEX,
        evm_sequence=seq,
        evm_mmr_root=r_hash,
        block_number=seq,
        tx_hash=r_hash,
        timestamp=1_765_000_000 + seq,
    )


def _make_config(db_path: Path) -> AnchorRelayerConfig:
    return AnchorRelayerConfig(
        juno_contract_address="juno1receiptanchorcontract",
        relayer_address="juno1relayer",
        trust_declaration=CANONICAL_MANIFEST_V1,
        juno_chain_id="uni-7",
        transport_mode="direct",
        ledger_path=db_path,
    )


def test_crash_after_broadcast_enters_reconciliation_and_blocks_duplicate_anchor(
    tmp_path: Path,
) -> None:
    """Crash após broadcast persiste BROADCASTED, promove a RECONCILIATION_REQUIRED e bloqueia duplicata."""
    db_path = tmp_path / "relayer_effects.db"
    transport = FaultInjectableJunoTransport()
    transport.crash_on_query_anchor_state = True

    event = _sample_event(seq=101)
    pub_hex, low_sig = sign_receipt_low_s(
        7, event.source_chain, event.receipt_hash, event.timestamp
    )

    # 1. Processo inicial faz broadcast com sucesso on-chain e sofre crash antes de CONFIRMED.
    ledger_before = SqliteEffectLedger(db_path)
    assert isinstance(ledger_before, EffectLedger)
    relayer_before = AnchorRelayer(
        config=_make_config(db_path),
        transport=transport,
        ledger=ledger_before,
    )
    with pytest.raises(SimulatedProcessCrashError):
        relayer_before.relay_event(
            event=event,
            emitter_pubkey_hex=pub_hex,
            signature=low_sig,
        )

    assert transport.submit_calls == 1
    assert event.receipt_hash in transport.receipts

    # Verifica durabilidade em disco com WAL habilitado e estado BROADCASTED antes do reinício.
    idem_key = relayer_before.compute_event_idempotency_key(event)
    persisted_before_restart = ledger_before.get(idem_key)
    assert persisted_before_restart is not None
    assert persisted_before_restart.state == AnchorEffectState.BROADCASTED
    assert persisted_before_restart.tx_hash == "DIRECT_TX_1"
    ledger_before.close()

    with sqlite3.connect(db_path) as raw_conn:
        journal_mode = raw_conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(journal_mode).lower() == "wal"

    # 2. Reinício do relayer sobre o mesmo SQLite promove o efeito incompleto a RECONCILIATION_REQUIRED.
    transport.crash_on_query_anchor_state = False
    ledger_after = SqliteEffectLedger(db_path)
    relayer_after = AnchorRelayer(
        config=_make_config(db_path),
        transport=transport,
        ledger=ledger_after,
    )

    pending = ledger_after.list_pending_reconciliation()
    assert len(pending) == 1
    assert pending[0].idempotency_key == idem_key
    assert pending[0].state == AnchorEffectState.RECONCILIATION_REQUIRED
    assert pending[0].tx_hash == "DIRECT_TX_1"

    # 3. Reprocessar o mesmo evento consulta ReceiptAnchor on-chain e bloqueia submissão duplicada.
    res = relayer_after.relay_event(
        event=event,
        emitter_pubkey_hex=pub_hex,
        signature=low_sig,
    )
    assert res.status == "ANCHORED"
    assert res.juno_tx_hash == "DIRECT_TX_1"
    assert res.juno_sequence == 1
    assert res.juno_mmr_root == transport.mmr_root
    assert transport.query_receipt_calls == 1
    assert transport.submit_calls == 1  # Nenhuma submissão duplicada!

    confirmed = ledger_after.get(idem_key)
    assert confirmed is not None
    assert confirmed.state == AnchorEffectState.CONFIRMED
    assert ledger_after.list_pending_reconciliation() == []

    # 4. Uma terceira tentativa também é bloqueada diretamente pelo estado CONFIRMED no ledger.
    res_again = relayer_after.relay_event(
        event=event,
        emitter_pubkey_hex=pub_hex,
        signature=low_sig,
    )
    assert res_again.status == "ANCHORED"
    assert transport.submit_calls == 1
    ledger_after.close()


def test_broadcast_timeout_when_tx_landed_on_chain_reconciles_without_duplicate(
    tmp_path: Path,
) -> None:
    """Timeout de broadcast após inclusão on-chain entra em RECONCILIATION_REQUIRED e evita duplicata."""
    db_path = tmp_path / "timeout_landed.db"
    transport = FaultInjectableJunoTransport()
    transport.timeout_after_anchoring = True

    event = _sample_event(seq=202)
    pub_hex, low_sig = sign_receipt_low_s(
        7, event.source_chain, event.receipt_hash, event.timestamp
    )

    with SqliteEffectLedger(db_path) as ledger:
        relayer = AnchorRelayer(
            config=_make_config(db_path),
            transport=transport,
            ledger=ledger,
        )
        res_timeout = relayer.relay_event(
            event=event,
            emitter_pubkey_hex=pub_hex,
            signature=low_sig,
        )
        assert res_timeout.status == "REJECTED"
        assert res_timeout.reason_code == REJECTED_RPC_UNAVAILABLE
        assert transport.submit_calls == 1
        assert len(ledger.list_pending_reconciliation()) == 1

        transport.timeout_after_anchoring = False
        reconciled = relayer.reconcile_pending()
        assert len(reconciled) == 1
        assert reconciled[0].state == AnchorEffectState.CONFIRMED
        assert transport.query_receipt_calls == 1
        assert transport.submit_calls == 1
        assert ledger.list_pending_reconciliation() == []


def test_broadcast_timeout_when_absent_on_chain_allows_safe_resubmission(
    tmp_path: Path,
) -> None:
    """Timeout antes da inclusão on-chain verifica ausência via GetReceipt e permite reenvio único."""
    db_path = tmp_path / "timeout_absent.db"
    transport = FaultInjectableJunoTransport()
    transport.timeout_before_anchoring = True

    event = _sample_event(seq=303)
    pub_hex, low_sig = sign_receipt_low_s(
        7, event.source_chain, event.receipt_hash, event.timestamp
    )

    with SqliteEffectLedger(db_path) as ledger:
        relayer = AnchorRelayer(
            config=_make_config(db_path),
            transport=transport,
            ledger=ledger,
        )
        res_timeout = relayer.relay_event(
            event=event,
            emitter_pubkey_hex=pub_hex,
            signature=low_sig,
        )
        assert res_timeout.status == "REJECTED"
        assert res_timeout.reason_code == REJECTED_RPC_UNAVAILABLE
        assert transport.submit_calls == 1
        assert len(ledger.list_pending_reconciliation()) == 1

        # Rede recupera: reconciliação confirma ausência on-chain e conclui ancoragem.
        transport.timeout_before_anchoring = False
        res_retry = relayer.relay_event(
            event=event,
            emitter_pubkey_hex=pub_hex,
            signature=low_sig,
        )
        assert res_retry.status == "ANCHORED"
        assert transport.query_receipt_calls == 1
        assert transport.submit_calls == 2
        assert ledger.list_pending_reconciliation() == []


def test_reconciliation_rpc_failure_fails_closed_without_resubmitting(
    tmp_path: Path,
) -> None:
    """Falha ao consultar ReceiptAnchor durante reconciliação falha fechado sem reenviar."""
    db_path = tmp_path / "reconcile_rpc_fail.db"
    transport = FaultInjectableJunoTransport()
    transport.timeout_before_anchoring = True

    event = _sample_event(seq=404)
    pub_hex, low_sig = sign_receipt_low_s(
        7, event.source_chain, event.receipt_hash, event.timestamp
    )

    with SqliteEffectLedger(db_path) as ledger:
        relayer = AnchorRelayer(
            config=_make_config(db_path),
            transport=transport,
            ledger=ledger,
        )
        relayer.relay_event(event=event, emitter_pubkey_hex=pub_hex, signature=low_sig)
        assert transport.submit_calls == 1

        transport.timeout_before_anchoring = False
        transport.fail_query_receipt = True
        res = relayer.relay_event(event=event, emitter_pubkey_hex=pub_hex, signature=low_sig)
        assert res.status == "REJECTED"
        assert res.reason_code == REJECTED_RPC_UNAVAILABLE
        assert transport.query_receipt_calls == 1
        assert transport.submit_calls == 1  # Não reenviou sem confirmar estado on-chain!
        assert len(ledger.list_pending_reconciliation()) == 1


def test_idempotency_key_and_removal_of_volatile_memory_tracking(tmp_path: Path) -> None:
    """Verifica derivação determinística da chave e remoção de pending_queue/tracked_receipts."""
    event = _sample_event(seq=505)
    digest = canonical_receipt_digest(event.source_chain, event.receipt_hash, event.timestamp)
    k1 = compute_idempotency_key(
        receipt_digest=digest,
        chain_id="uni-7",
        contract_addr="juno1contractA",
    )
    k2 = compute_idempotency_key(
        receipt_digest=digest,
        chain_id="juno-1",
        contract_addr="juno1contractA",
    )
    k3 = compute_idempotency_key(
        receipt_digest=digest,
        chain_id="uni-7",
        contract_addr="juno1contractB",
    )
    assert len(k1) == 64
    assert k1 != k2
    assert k1 != k3
    assert k2 != k3

    db_path = tmp_path / "volatile_removed.db"
    with SqliteEffectLedger(db_path) as ledger:
        relayer = AnchorRelayer(
            config=_make_config(db_path),
            transport=FaultInjectableJunoTransport(),
            ledger=ledger,
        )
        assert not hasattr(relayer, "pending_queue")
        assert not hasattr(relayer, "tracked_receipts")


def test_relayer_ledger_scrubs_expired_confirmed_details(tmp_path: Path) -> None:
    """Scrubbing após TTL redata `details` de efeitos CONFIRMED preservando `idempotency_key` contra replay."""
    db_path = tmp_path / "relayer_scrub_ttl.db"
    transport = FaultInjectableJunoTransport()

    event_expired = _sample_event(seq=601)
    pub_exp, sig_exp = sign_receipt_low_s(
        7, event_expired.source_chain, event_expired.receipt_hash, event_expired.timestamp
    )
    event_fresh = _sample_event(seq=602)
    pub_fresh, sig_fresh = sign_receipt_low_s(
        7, event_fresh.source_chain, event_fresh.receipt_hash, event_fresh.timestamp
    )
    event_pending = _sample_event(seq=603)
    pub_pend, sig_pend = sign_receipt_low_s(
        7, event_pending.source_chain, event_pending.receipt_hash, event_pending.timestamp
    )

    with SqliteEffectLedger(db_path) as ledger:
        assert isinstance(ledger, EffectLedger)
        relayer = AnchorRelayer(
            config=_make_config(db_path),
            transport=transport,
            ledger=ledger,
        )

        # 1. Ancora dois eventos confirmados e deixa um terceiro em RECONCILIATION_REQUIRED.
        res_expired = relayer.relay_event(
            event=event_expired, emitter_pubkey_hex=pub_exp, signature=sig_exp
        )
        assert res_expired.status == "ANCHORED"

        res_fresh = relayer.relay_event(
            event=event_fresh, emitter_pubkey_hex=pub_fresh, signature=sig_fresh
        )
        assert res_fresh.status == "ANCHORED"

        transport.timeout_before_anchoring = True
        res_pending = relayer.relay_event(
            event=event_pending, emitter_pubkey_hex=pub_pend, signature=sig_pend
        )
        assert res_pending.status == "REJECTED"
        transport.timeout_before_anchoring = False

        key_expired = relayer.compute_event_idempotency_key(event_expired)
        key_fresh = relayer.compute_event_idempotency_key(event_fresh)
        key_pending = relayer.compute_event_idempotency_key(event_pending)

        # Define `details` sensíveis e timestamps determinísticos para testar expiração seletiva.
        expired_details = "payload-sensivel-confirmed-expired-601"
        fresh_details = "payload-sensivel-confirmed-fresh-602"
        pending_details = "payload-sensivel-reconciliation-pending-603"
        with sqlite3.connect(db_path) as raw_conn:
            raw_conn.execute(
                "UPDATE anchor_effects SET details = ?, updated_at = ? WHERE idempotency_key = ?",
                (expired_details, 1_000.0, key_expired),
            )
            raw_conn.execute(
                "UPDATE anchor_effects SET details = ?, updated_at = ? WHERE idempotency_key = ?",
                (fresh_details, 1_950.0, key_fresh),
            )
            raw_conn.execute(
                "UPDATE anchor_effects SET details = ?, updated_at = ? WHERE idempotency_key = ?",
                (pending_details, 1_000.0, key_pending),
            )
            raw_conn.commit()

        # Validação fail-closed para TTL inválido.
        with pytest.raises(ValueError, match="max_age_seconds"):
            ledger.scrub_expired_terminal_payloads(max_age_seconds=-5.0, now_epoch=2_000.0)

        scrub_receipt = ledger.scrub_expired_terminal_payloads(
            max_age_seconds=500.0,
            now_epoch=2_000.0,
        )
        assert isinstance(scrub_receipt, LedgerScrubReceipt)
        assert scrub_receipt.scrubbed_rows == 1
        assert scrub_receipt.scrubbed_fields == 1
        assert scrub_receipt.cutoff_epoch == 1_500.0
        assert scrub_receipt.redacted_marker == REDACTED_AFTER_TTL_MARKER

        expected_redacted = (
            f"{REDACTED_AFTER_TTL_MARKER}:sha256:"
            f"{hashlib.sha256(expired_details.encode('utf-8')).hexdigest()}"
        )

        rec_expired = ledger.get(key_expired)
        assert rec_expired is not None
        assert rec_expired.state == AnchorEffectState.CONFIRMED
        assert rec_expired.details == expected_redacted
        assert rec_expired.tx_hash == "DIRECT_TX_1"
        assert rec_expired.juno_sequence == 1

        rec_fresh = ledger.get(key_fresh)
        assert rec_fresh is not None
        assert rec_fresh.details == fresh_details

        rec_pending = ledger.get(key_pending)
        assert rec_pending is not None
        assert rec_pending.state == AnchorEffectState.RECONCILIATION_REQUIRED
        assert rec_pending.details == pending_details

        # Segunda execução com mesmo cutoff é idempotente (zero alterações adicionais).
        second_receipt = ledger.scrub_expired_terminal_payloads(
            max_age_seconds=500.0,
            now_epoch=2_000.0,
        )
        assert second_receipt.scrubbed_rows == 0
        assert second_receipt.scrubbed_fields == 0

        # Replay tardio após scrubbing continua bloqueado sem nova submissão on-chain.
        submit_calls_before = transport.submit_calls
        replay_res = relayer.relay_event(
            event=event_expired, emitter_pubkey_hex=pub_exp, signature=sig_exp
        )
        assert replay_res.status == "ANCHORED"
        assert replay_res.juno_tx_hash == "DIRECT_TX_1"
        assert transport.submit_calls == submit_calls_before


def test_relayer_ledger_purges_expired_confirmed_and_preserves_reconciliation(
    tmp_path: Path,
) -> None:
    """Purga TTL do relayer expurga apenas `CONFIRMED` expirados e preserva `PREPARED`, `BROADCASTED` e `RECONCILIATION_REQUIRED`."""
    db_path = tmp_path / "relayer_ttl_purge.db"
    now_epoch = 2_000_000.0
    max_age_seconds = 3_600.0
    expired_ts = now_epoch - max_age_seconds - 15.0
    fresh_ts = now_epoch - 30.0

    with SqliteEffectLedger(db_path) as ledger:
        assert isinstance(ledger, EffectLedger)

        def _reserve_key(seq: int) -> str:
            ev = _sample_event(seq=seq)
            digest = canonical_receipt_digest(ev.source_chain, ev.receipt_hash, ev.timestamp)
            key = compute_idempotency_key(
                receipt_digest=digest,
                chain_id="uni-7",
                contract_addr="juno1receiptanchorcontract",
            )
            _, created = ledger.reserve(
                idempotency_key=key,
                receipt_hash=ev.receipt_hash,
                source_chain=ev.source_chain,
                chain_id="uni-7",
                contract_addr="juno1receiptanchorcontract",
            )
            assert created is True
            return key

        key_confirmed_old = _reserve_key(601)
        ledger.mark_broadcasted(key_confirmed_old, tx_hash="TX_OLD_CONFIRMED")
        ledger.mark_confirmed(
            key_confirmed_old,
            tx_hash="TX_OLD_CONFIRMED",
            juno_sequence=1,
            juno_mmr_root=ZERO_BYTES32_HEX,
        )

        key_confirmed_fresh = _reserve_key(602)
        ledger.mark_broadcasted(key_confirmed_fresh, tx_hash="TX_FRESH_CONFIRMED")
        ledger.mark_confirmed(
            key_confirmed_fresh,
            tx_hash="TX_FRESH_CONFIRMED",
            juno_sequence=2,
            juno_mmr_root=ZERO_BYTES32_HEX,
        )

        key_prepared_old = _reserve_key(603)

        key_broadcasted_old = _reserve_key(604)
        ledger.mark_broadcasted(key_broadcasted_old, tx_hash="TX_OLD_BROADCASTED")

        key_recon_old = _reserve_key(605)
        ledger.mark_reconciliation_required(
            key_recon_old,
            reason_code=REJECTED_RPC_UNAVAILABLE,
            details="timeout_on_broadcast",
        )

        with sqlite3.connect(db_path) as raw_conn:
            for old_key in (
                key_confirmed_old,
                key_prepared_old,
                key_broadcasted_old,
                key_recon_old,
            ):
                raw_conn.execute(
                    "UPDATE anchor_effects SET created_at = ?, updated_at = ? WHERE idempotency_key = ?",
                    (expired_ts, expired_ts, old_key),
                )
            raw_conn.execute(
                "UPDATE anchor_effects SET created_at = ?, updated_at = ? WHERE idempotency_key = ?",
                (fresh_ts, fresh_ts, key_confirmed_fresh),
            )
            raw_conn.commit()

        # Parâmetros inválidos falham fechado.
        for invalid_ttl in (0.0, -10.0, float("nan"), float("inf")):
            with pytest.raises(ValueError, match="FAIL_CLOSED"):
                ledger.purge_expired_terminal(max_age_seconds=invalid_ttl, now_epoch=now_epoch)

        receipt = ledger.purge_expired_terminal(
            max_age_seconds=max_age_seconds,
            now_epoch=now_epoch,
        )
        assert isinstance(receipt, RelayerLedgerPurgeReceipt)
        assert receipt.purged_effects == 1
        assert receipt.preserved_non_terminal == 3
        assert receipt.cutoff_epoch == pytest.approx(now_epoch - max_age_seconds)

        assert ledger.get(key_confirmed_old) is None

        fresh_rec = ledger.get(key_confirmed_fresh)
        assert fresh_rec is not None
        assert fresh_rec.state == AnchorEffectState.CONFIRMED

        prep_rec = ledger.get(key_prepared_old)
        assert prep_rec is not None
        assert prep_rec.state == AnchorEffectState.PREPARED

        bcast_rec = ledger.get(key_broadcasted_old)
        assert bcast_rec is not None
        assert bcast_rec.state == AnchorEffectState.BROADCASTED

        recon_rec = ledger.get(key_recon_old)
        assert recon_rec is not None
        assert recon_rec.state == AnchorEffectState.RECONCILIATION_REQUIRED
        pending = ledger.list_pending_reconciliation()
        assert [item.idempotency_key for item in pending] == [key_recon_old]


def test_relayer_boot_enforces_configured_ledger_retention_ttl(tmp_path: Path) -> None:
    """No boot de `AnchorRelayer` e `JunoAnchorRelayer`, `ledger_retention_seconds` expurga `CONFIRMED` expirados após reconciliação."""
    import time

    from arkhe_juno_relayer.relayer import JunoAnchorRelayer
    from arkhe_juno_relayer.transport import JunoRelayerConfig

    # 1. Validação fail-closed para `ledger_retention_seconds` inválido.
    for invalid_ttl in (0, -60, True, False, 1.5):
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            JunoRelayerConfig(
                contract_address="juno1receiptanchorcontract",
                from_key="arkhe-relayer",
                ledger_retention_seconds=invalid_ttl,  # type: ignore[arg-type]
            )
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            AnchorRelayerConfig(
                juno_contract_address="juno1receiptanchorcontract",
                relayer_address="juno1relayer",
                trust_declaration=CANONICAL_MANIFEST_V1,
                ledger_retention_seconds=invalid_ttl,  # type: ignore[arg-type]
            )

    db_path = tmp_path / "relayer_boot_purge.sqlite3"
    now_epoch = time.time()
    expired_ts = now_epoch - 7_200.0
    fresh_ts = now_epoch - 30.0

    with SqliteEffectLedger(db_path) as seed_ledger:
        for key, seq in (
            ("idem-boot-confirmed-old", 701),
            ("idem-boot-confirmed-fresh", 702),
            ("idem-boot-broadcasted-old", 703),
        ):
            ev = _sample_event(seq=seq)
            _, created = seed_ledger.reserve(
                idempotency_key=key,
                receipt_hash=ev.receipt_hash,
                source_chain=ev.source_chain,
                chain_id="uni-7",
                contract_addr="juno1receiptanchorcontract",
            )
            assert created is True

        seed_ledger.mark_broadcasted("idem-boot-confirmed-old", tx_hash="TX_BOOT_OLD")
        seed_ledger.mark_confirmed(
            "idem-boot-confirmed-old",
            tx_hash="TX_BOOT_OLD",
            juno_sequence=1,
            juno_mmr_root=ZERO_BYTES32_HEX,
        )
        seed_ledger.mark_broadcasted("idem-boot-confirmed-fresh", tx_hash="TX_BOOT_FRESH")
        seed_ledger.mark_confirmed(
            "idem-boot-confirmed-fresh",
            tx_hash="TX_BOOT_FRESH",
            juno_sequence=2,
            juno_mmr_root=ZERO_BYTES32_HEX,
        )
        seed_ledger.mark_broadcasted("idem-boot-broadcasted-old", tx_hash="TX_BOOT_CRASHED")

    with sqlite3.connect(db_path) as raw_conn:
        for old_key in ("idem-boot-confirmed-old", "idem-boot-broadcasted-old"):
            raw_conn.execute(
                "UPDATE anchor_effects SET created_at = ?, updated_at = ? WHERE idempotency_key = ?",
                (expired_ts, expired_ts, old_key),
            )
        raw_conn.execute(
            "UPDATE anchor_effects SET created_at = ?, updated_at = ? WHERE idempotency_key = ?",
            (fresh_ts, fresh_ts, "idem-boot-confirmed-fresh"),
        )
        raw_conn.commit()

    # 2. Boot de `AnchorRelayer` com `ledger_retention_seconds=3600` promove incompleto e expurga terminal expirado.
    transport = FaultInjectableJunoTransport()
    cfg = AnchorRelayerConfig(
        juno_contract_address="juno1receiptanchorcontract",
        relayer_address="juno1relayer",
        trust_declaration=CANONICAL_MANIFEST_V1,
        juno_chain_id="uni-7",
        transport_mode="direct",
        ledger_path=db_path,
        ledger_retention_seconds=3600,
    )
    relayer = AnchorRelayer(config=cfg, transport=transport)
    assert isinstance(relayer.last_purge_receipt, RelayerLedgerPurgeReceipt)
    assert relayer.last_purge_receipt.purged_effects == 1
    assert relayer.last_purge_receipt.preserved_non_terminal == 1
    assert relayer.ledger.get("idem-boot-confirmed-old") is None
    fresh_rec = relayer.ledger.get("idem-boot-confirmed-fresh")
    assert fresh_rec is not None and fresh_rec.state == AnchorEffectState.CONFIRMED
    recon_rec = relayer.ledger.get("idem-boot-broadcasted-old")
    assert recon_rec is not None and recon_rec.state == AnchorEffectState.RECONCILIATION_REQUIRED
    if isinstance(relayer.ledger, SqliteEffectLedger):
        relayer.ledger.close()

    # 3. Boot de `JunoAnchorRelayer` com `JunoRelayerConfig.ledger_retention_seconds` também expurga ledger acoplado.
    juno_db = tmp_path / "juno_relayer_boot_purge.sqlite3"
    with SqliteEffectLedger(juno_db) as juno_ledger:
        juno_ledger.reserve(
            idempotency_key="idem-juno-old",
            receipt_hash=_sample_event(seq=704).receipt_hash,
            source_chain="arbitrum",
            chain_id="uni-7",
            contract_addr="juno1receiptanchorcontract",
        )
        juno_ledger.mark_broadcasted("idem-juno-old", tx_hash="TX_JUNO_OLD")
        juno_ledger.mark_confirmed(
            "idem-juno-old",
            tx_hash="TX_JUNO_OLD",
            juno_sequence=3,
            juno_mmr_root=ZERO_BYTES32_HEX,
        )
        with sqlite3.connect(juno_db) as raw_conn:
            raw_conn.execute(
                "UPDATE anchor_effects SET created_at = ?, updated_at = ? WHERE idempotency_key = ?",
                (expired_ts, expired_ts, "idem-juno-old"),
            )
            raw_conn.commit()

        juno_cfg = JunoRelayerConfig(
            contract_address="juno1receiptanchorcontract",
            from_key="arkhe-relayer",
            chain_id="uni-7",
            ledger_retention_seconds=3600,
        )
        juno_relayer = JunoAnchorRelayer(juno_cfg, ledger=juno_ledger)
        assert isinstance(juno_relayer.last_purge_receipt, RelayerLedgerPurgeReceipt)
        assert juno_relayer.last_purge_receipt.purged_effects == 1
        assert juno_ledger.get("idem-juno-old") is None

