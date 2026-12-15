"""Testes unitários e ponta a ponta do `anchor_relayer.py` (Axelar GMP + `x/feepay`)."""

from __future__ import annotations

import base64
import importlib.util
import json
import sys
import unittest
import urllib.parse
from collections.abc import Mapping
from pathlib import Path
from typing import Any

# Garante importação direta tanto via pytest/uv quanto via python3 -m unittest sem exigir blake3.
_RELAYER_PATH = Path(__file__).resolve().parents[1] / "src" / "quadratic_agi" / "anchor_relayer.py"
try:
    from quadratic_agi import anchor_relayer as _relayer_mod
except (ImportError, SyntaxError):
    _spec = importlib.util.spec_from_file_location("anchor_relayer", _RELAYER_PATH)
    assert _spec is not None and _spec.loader is not None
    _relayer_mod = importlib.util.module_from_spec(_spec)
    sys.modules["anchor_relayer"] = _relayer_mod
    _spec.loader.exec_module(_relayer_mod)

CANONICAL_REJECTION_CODES = _relayer_mod.CANONICAL_REJECTION_CODES
DEFAULT_CHAIN_ID = _relayer_mod.DEFAULT_CHAIN_ID
DEFAULT_FEEPAY_WALLET_LIMIT = _relayer_mod.DEFAULT_FEEPAY_WALLET_LIMIT
DEFAULT_FEEPAY_ZERO_FEE = _relayer_mod.DEFAULT_FEEPAY_ZERO_FEE
RECEIPT_ANCHORED_TOPIC0 = _relayer_mod.RECEIPT_ANCHORED_TOPIC0
REJECTED_AXELAR_NOT_CONFIGURED = _relayer_mod.REJECTED_AXELAR_NOT_CONFIGURED
REJECTED_DUPLICATE_RECEIPT = _relayer_mod.REJECTED_DUPLICATE_RECEIPT
REJECTED_HIGH_S_SIGNATURE = _relayer_mod.REJECTED_HIGH_S_SIGNATURE
REJECTED_INVALID_TRUST_DECLARATION = _relayer_mod.REJECTED_INVALID_TRUST_DECLARATION
REJECTED_RATE_LIMIT_EXCEEDED = _relayer_mod.REJECTED_RATE_LIMIT_EXCEEDED
REJECTED_SPONSOR_EXHAUSTED = _relayer_mod.REJECTED_SPONSOR_EXHAUSTED
REJECTED_UNAUTHORIZED_AXELAR_SOURCE = _relayer_mod.REJECTED_UNAUTHORIZED_AXELAR_SOURCE
REJECTED_UNAUTHORIZED_RELAYER = _relayer_mod.REJECTED_UNAUTHORIZED_RELAYER
ZERO_BYTES32_HEX = _relayer_mod.ZERO_BYTES32_HEX
ActionGateEventWatcher = _relayer_mod.ActionGateEventWatcher
AnchorRelayer = _relayer_mod.AnchorRelayer
AnchorRelayerConfig = _relayer_mod.AnchorRelayerConfig
EvmReceiptEvent = _relayer_mod.EvmReceiptEvent
JunoReceiptAnchorClient = _relayer_mod.JunoReceiptAnchorClient
JunoRelayerConfig = _relayer_mod.JunoRelayerConfig
RelayerTelemetry = _relayer_mod.RelayerTelemetry
SECP256K1_N = _relayer_mod.SECP256K1_N
classify_fail_closed_rejection = _relayer_mod.classify_fail_closed_rejection
compute_mmr_root = _relayer_mod.compute_mmr_root
decode_receipt_anchored_log = _relayer_mod.decode_receipt_anchored_log
is_low_s = _relayer_mod.is_low_s
keccak256_hex = _relayer_mod.keccak256_hex
normalize_low_s = _relayer_mod.normalize_low_s
sign_receipt_low_s = _relayer_mod.sign_receipt_low_s
to_high_s = _relayer_mod.to_high_s
validate_trust_declaration = _relayer_mod.validate_trust_declaration


def _valid_trust_declaration() -> dict[str, Any]:
    """Espelho exato de `contracts/cosmwasm/receipt-anchor/axelar-trust-declaration.v1.json`."""
    return {
        "$schema": "./axelar-trust-declaration.schema.json",
        "schema_version": "1.0.0",
        "contract": "contracts/cosmwasm/receipt-anchor",
        "target_network": {
            "testnet_chain_id": "uni-7",
            "mainnet_chain_id": "juno-1",
            "feepay_wallet_limit": 100,
        },
        "transport_mode": "direct_relayer_with_staged_axelar_gmp",
        "direct_relayer_trust_assumption": (
            "Enquanto o hook Axelar GMP permanecer inativo, o modo de relayer direto depende "
            "de chaves de relayer gerenciadas pelo operador e listadas em allowed_relayers."
        ),
        "axelar_gmp_profile": {
            "status": "inactive_until_governance_activation",
            "validator_set_size": 50,
            "voting_mechanism": "quadratic_voting",
            "threshold": {
                "numerator": 2,
                "denominator": 3,
            },
            "activation_procedure": [
                "ExecuteMsg::AddAllowedRelayer com o endereço do contrato receptor Axelar GMP",
                "ExecuteMsg::ConfigureGmpReceiver com enabled=true sem migração de estado",
            ],
        },
        "reason_codes": [
            "REJECTED_HIGH_S_SIGNATURE",
            "REJECTED_RATE_LIMIT_EXCEEDED",
            "REJECTED_UNAUTHORIZED_RELAYER",
            "REJECTED_SPONSOR_EXHAUSTED",
            "REJECTED_AXELAR_NOT_CONFIGURED",
        ],
    }


class SimulatedJunoReceiptAnchor:
    """Simulador determinístico do contrato `ReceiptAnchor` + módulo `x/feepay` na Juno."""

    def __init__(
        self,
        *,
        allowed_relayers: set[str],
        allowed_source_chains: set[str],
        allowed_source_addresses: set[str],
        wallet_limit: int = DEFAULT_FEEPAY_WALLET_LIMIT,
        issuer_rate_limit: int = 1000,
    ) -> None:
        self.allowed_relayers = allowed_relayers
        self.allowed_source_chains = allowed_source_chains
        self.allowed_source_addresses = allowed_source_addresses
        self.wallet_limit = wallet_limit
        self.issuer_rate_limit = issuer_rate_limit
        self.wallet_tx_counts: dict[str, int] = {}
        self.issuer_counts: dict[str, int] = {}
        self.anchored_hashes: list[str] = []
        self.receipts: dict[str, dict[str, Any]] = {}
        self.sequence: int = 0
        self.latest_receipt_hash: str = ZERO_BYTES32_HEX
        self.mmr_root: str = ZERO_BYTES32_HEX

    def submit_axelar_gmp(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str,
    ) -> Mapping[str, Any]:
        # 1. Ante-handler x/feepay: impõe wallet_limit = 100 para chamadas fee-free.
        if fee == DEFAULT_FEEPAY_ZERO_FEE:
            used = self.wallet_tx_counts.get(sender_address, 0)
            if used >= self.wallet_limit:
                raise RuntimeError(
                    f"x/feepay wallet limit exceeded ({used}/{self.wallet_limit}) for {sender_address}"
                )

        # 2. Allowlist de relayers.
        if sender_address not in self.allowed_relayers:
            raise RuntimeError(f"{REJECTED_UNAUTHORIZED_RELAYER}: {sender_address}")

        gmp = execute_msg["execute_axelar_gmp"]
        source_chain = str(gmp["source_chain"]).lower()
        source_address = str(gmp["source_address"]).lower()
        if (
            source_chain not in self.allowed_source_chains
            or source_address not in self.allowed_source_addresses
        ):
            raise RuntimeError(
                f"{REJECTED_UNAUTHORIZED_AXELAR_SOURCE}: {source_chain}:{source_address}"
            )

        payload = json.loads(base64.b64decode(gmp["payload"]).decode("utf-8"))
        receipt_hash = payload["receipt_hash"]
        emitter = payload["emitter_address"]
        sig_bytes = base64.b64decode(payload["signature"])

        # 3. Rate limit por emissor.
        emitter_used = self.issuer_counts.get(emitter, 0)
        if emitter_used >= self.issuer_rate_limit:
            raise RuntimeError(f"{REJECTED_RATE_LIMIT_EXCEEDED}: {emitter}")

        # 4. Low-s estrito.
        if not is_low_s(sig_bytes):
            raise RuntimeError(f"{REJECTED_HIGH_S_SIGNATURE}: {emitter}")

        # 5. Duplicata.
        if receipt_hash in self.receipts:
            raise RuntimeError(f"{REJECTED_DUPLICATE_RECEIPT}: {receipt_hash}")

        # 6. Atualização atômica de estado.
        parent_hash = self.latest_receipt_hash
        self.sequence += 1
        self.anchored_hashes.append(receipt_hash)
        self.latest_receipt_hash = receipt_hash
        self.mmr_root = compute_mmr_root(self.anchored_hashes)
        self.receipts[receipt_hash] = {
            "source_chain": source_chain,
            "receipt_hash": receipt_hash,
            "parent_hash": parent_hash,
            "sequence": self.sequence,
            "mmr_root": self.mmr_root,
            "emitter_address": emitter,
        }
        self.issuer_counts[emitter] = emitter_used + 1
        if fee == DEFAULT_FEEPAY_ZERO_FEE:
            self.wallet_tx_counts[sender_address] = self.wallet_tx_counts.get(sender_address, 0) + 1

        return {"tx_hash": f"JUNO_TX_{self.sequence}", "contract": contract_address}

    def submit_anchor_receipt(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str,
    ) -> Mapping[str, Any]:
        if fee == DEFAULT_FEEPAY_ZERO_FEE:
            used = self.wallet_tx_counts.get(sender_address, 0)
            if used >= self.wallet_limit:
                raise RuntimeError(
                    f"x/feepay wallet limit exceeded ({used}/{self.wallet_limit}) for {sender_address}"
                )
        if sender_address not in self.allowed_relayers:
            raise RuntimeError(f"{REJECTED_UNAUTHORIZED_RELAYER}: {sender_address}")

        payload = execute_msg["anchor_receipt"]
        source_chain = str(payload["source_chain"]).lower()
        receipt_hash = payload["receipt_hash"]
        emitter = payload["emitter_address"]
        sig_bytes = base64.b64decode(payload["signature"])

        emitter_used = self.issuer_counts.get(emitter, 0)
        if emitter_used >= self.issuer_rate_limit:
            raise RuntimeError(f"{REJECTED_RATE_LIMIT_EXCEEDED}: {emitter}")
        if not is_low_s(sig_bytes):
            raise RuntimeError(f"{REJECTED_HIGH_S_SIGNATURE}: {emitter}")
        if receipt_hash in self.receipts:
            raise RuntimeError(f"{REJECTED_DUPLICATE_RECEIPT}: {receipt_hash}")

        parent_hash = self.latest_receipt_hash
        self.sequence += 1
        self.anchored_hashes.append(receipt_hash)
        self.latest_receipt_hash = receipt_hash
        self.mmr_root = compute_mmr_root(self.anchored_hashes)
        self.receipts[receipt_hash] = {
            "source_chain": source_chain,
            "receipt_hash": receipt_hash,
            "parent_hash": parent_hash,
            "sequence": self.sequence,
            "mmr_root": self.mmr_root,
            "emitter_address": emitter,
        }
        self.issuer_counts[emitter] = emitter_used + 1
        if fee == DEFAULT_FEEPAY_ZERO_FEE:
            self.wallet_tx_counts[sender_address] = self.wallet_tx_counts.get(sender_address, 0) + 1
        return {"tx_hash": f"JUNO_DIRECT_TX_{self.sequence}", "contract": contract_address}

    def query_anchor_state(self, *, contract_address: str) -> Mapping[str, Any]:
        return {
            "sequence": self.sequence,
            "latest_receipt_hash": self.latest_receipt_hash,
            "mmr_root": self.mmr_root,
        }

    def query_receipt(self, *, contract_address: str, receipt_hash: str) -> Mapping[str, Any]:
        return {"receipt": self.receipts.get(receipt_hash)}


class TestAnchorRelayer(unittest.TestCase):
    def test_keccak256_and_mmr_match_solidity_vectors(self) -> None:
        # Vetor canônico Ethereum: keccak256("") == 0xc5d2460186f7233c...
        self.assertEqual(
            keccak256_hex(b""),
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        self.assertEqual(
            RECEIPT_ANCHORED_TOPIC0,
            "0x9abe0d28dfaef3bc523ecadacf2e1259334157d7b30a9d68e486d56e6e2c5b82",
        )
        h1 = "0x" + ("11" * 32)
        h2 = "0x" + ("22" * 32)
        h3 = "0x" + ("33" * 32)
        self.assertEqual(compute_mmr_root([h1]), h1)
        p1 = keccak256_hex(bytes([0x11] * 32) + bytes([0x22] * 32))
        self.assertEqual(compute_mmr_root([h1, h2]), p1)
        expected_r3 = keccak256_hex(bytes.fromhex(p1[2:]) + bytes([0x33] * 32))
        self.assertEqual(compute_mmr_root([h1, h2, h3]), expected_r3)

    def test_low_s_normalization_converts_high_s_signatures(self) -> None:
        receipt_hash = "0x" + ("ab" * 32)
        _, low_sig = sign_receipt_low_s(7, "arbitrum", receipt_hash, 1_765_000_000)
        self.assertTrue(is_low_s(low_sig))

        high_sig = to_high_s(low_sig)
        self.assertFalse(is_low_s(high_sig))

        normalized, changed = normalize_low_s(high_sig)
        self.assertTrue(changed)
        self.assertTrue(is_low_s(normalized))
        self.assertEqual(normalized, low_sig)

        # Limites estritos de r: r == 0 e r >= SECP256K1_N devem falhar fechado.
        zero_r = (0).to_bytes(32, "big") + (1).to_bytes(32, "big")
        overflow_r = SECP256K1_N.to_bytes(32, "big") + (1).to_bytes(32, "big")
        self.assertFalse(is_low_s(zero_r))
        self.assertFalse(is_low_s(overflow_r))
        with self.assertRaises(ValueError):
            normalize_low_s(zero_r)
        with self.assertRaises(ValueError):
            normalize_low_s(overflow_r)

    def test_direct_junod_client_and_lcd_verification_use_uni7_defaults(self) -> None:
        cfg = JunoRelayerConfig(contract_address="juno1contract", from_key="arkhe-relayer")
        self.assertEqual(cfg.chain_id, "uni-7")
        self.assertEqual(
            classify_fail_closed_rejection("error: REJECTED_AXELAR_NOT_CONFIGURED"),
            REJECTED_AXELAR_NOT_CONFIGURED,
        )
        self.assertEqual(
            classify_fail_closed_rejection("error: REJECTED_DUPLICATE_RECEIPT"),
            REJECTED_DUPLICATE_RECEIPT,
        )

        captured_cmds: list[list[str]] = []

        class _Proc:
            returncode = 0
            stdout = json.dumps({"code": 0, "txhash": "TX_LCD_OK"})
            stderr = ""

        def _fake_runner(cmd: Any, _timeout: float) -> _Proc:
            captured_cmds.append(list(cmd))
            return _Proc()

        lcd_urls: list[str] = []

        def _fake_http_get(url: str, _timeout: float) -> dict[str, Any]:
            lcd_urls.append(url)
            decoded_query = base64.b64decode(urllib.parse.unquote(url.rsplit("/", 1)[-1])).decode(
                "utf-8"
            )
            if "get_anchor_state" in decoded_query:
                return {"data": {"sequence": 1, "mmr_root": "0x" + ("55" * 32)}}
            return {"data": {"receipt": {"receipt_hash": "0x" + ("55" * 32), "sequence": 1}}}

        client = JunoReceiptAnchorClient(
            lcd_url="https://lcd.uni.junonetwork.io",
            rpc_url="https://rpc.uni.junonetwork.io:443",
            contract_address="juno1contract",
            http_get=_fake_http_get,
            runner=_fake_runner,
        )
        self.assertEqual(client.chain_id, "uni-7")
        tx = client.submit_anchor_receipt(
            contract_address="juno1contract",
            sender_address="arkhe-relayer",
            execute_msg={"anchor_receipt": {"receipt_hash": "0x" + ("55" * 32)}},
        )
        self.assertEqual(tx["tx_hash"], "TX_LCD_OK")
        self.assertIn("--chain-id", captured_cmds[0])
        self.assertEqual(captured_cmds[0][captured_cmds[0].index("--chain-id") + 1], "uni-7")
        self.assertEqual(captured_cmds[0][captured_cmds[0].index("--fees") + 1], "0ujuno")

        state = client.query_anchor_state()
        receipt = client.query_receipt(receipt_hash="0x" + ("55" * 32))
        self.assertEqual(state["sequence"], 1)
        self.assertEqual(receipt["receipt"]["sequence"], 1)
        self.assertEqual(len(lcd_urls), 2)

    def test_trust_declaration_validation_fail_closed(self) -> None:
        valid = _valid_trust_declaration()
        self.assertTrue(validate_trust_declaration(valid).valid)
        self.assertEqual(DEFAULT_CHAIN_ID, "uni-7")

        # Casos parametrizados fail-closed contra o contrato axelar-trust-declaration.v1.json.
        invalid_cases: list[tuple[str, dict[str, Any]]] = []

        bad_validators = _valid_trust_declaration()
        bad_validators["axelar_gmp_profile"]["validator_set_size"] = 49
        invalid_cases.append(("validator_set_size_49", bad_validators))

        bad_voting = _valid_trust_declaration()
        bad_voting["axelar_gmp_profile"]["voting_mechanism"] = "linear_voting"
        invalid_cases.append(("voting_mechanism_linear", bad_voting))

        bad_quorum = _valid_trust_declaration()
        bad_quorum["axelar_gmp_profile"]["threshold"]["numerator"] = 1
        invalid_cases.append(("threshold_1_3", bad_quorum))

        bad_feepay = _valid_trust_declaration()
        bad_feepay["target_network"]["feepay_wallet_limit"] = 99
        invalid_cases.append(("feepay_wallet_limit_99", bad_feepay))

        bad_testnet = _valid_trust_declaration()
        bad_testnet["target_network"]["testnet_chain_id"] = "uni-6"
        invalid_cases.append(("retired_testnet_uni6", bad_testnet))

        missing_profile = _valid_trust_declaration()
        del missing_profile["axelar_gmp_profile"]
        invalid_cases.append(("missing_axelar_gmp_profile", missing_profile))

        missing_target = _valid_trust_declaration()
        del missing_target["target_network"]
        invalid_cases.append(("missing_target_network", missing_target))

        bad_hooks = _valid_trust_declaration()
        bad_hooks["cw_hooks_enabled"] = True
        invalid_cases.append(("cw_hooks_enabled_true", bad_hooks))

        for name, candidate in invalid_cases:
            with self.subTest(case=name):
                res = validate_trust_declaration(candidate)
                self.assertFalse(res.valid)
                self.assertEqual(res.reason_code, REJECTED_INVALID_TRUST_DECLARATION)

    def test_canonical_rejection_codes_cover_receipt_anchor_contract(self) -> None:
        expected_codes = {
            "REJECTED_UNAUTHORIZED_RELAYER",
            "REJECTED_UNAUTHORIZED_ADMIN",
            "REJECTED_UNKNOWN_EMITTER",
            "REJECTED_HIGH_S_SIGNATURE",
            "REJECTED_INVALID_SIGNATURE",
            "REJECTED_RATE_LIMIT_EXCEEDED",
            "REJECTED_INVALID_RATE_LIMIT",
            "REJECTED_AXELAR_NOT_CONFIGURED",
            "REJECTED_UNAUTHORIZED_AXELAR_SOURCE",
            "REJECTED_INVALID_TRUST_DECLARATION",
            "REJECTED_INVALID_AXELAR_PAYLOAD",
            "REJECTED_EMPTY_ALLOWLIST",
            "REJECTED_EMPTY_EMITTER_ALLOWLIST",
            "REJECTED_INVALID_EMITTER_PUBKEY",
            "REJECTED_INVALID_INPUT",
            "REJECTED_DUPLICATE_RECEIPT",
            "REJECTED_UNEXPECTED_FUNDS",
            "REJECTED_SPONSOR_EXHAUSTED",
        }
        self.assertTrue(expected_codes.issubset(CANONICAL_REJECTION_CODES))

    def test_direct_transport_mode_submits_anchor_receipt_and_rejects_duplicates(self) -> None:
        relayer_addr = "juno1directrelayer00000000000000000000000000"
        action_gate = "0x1234567890abcdef1234567890abcdef12345678"
        juno = SimulatedJunoReceiptAnchor(
            allowed_relayers={relayer_addr},
            allowed_source_chains={"arbitrum"},
            allowed_source_addresses={action_gate},
        )
        telemetry = RelayerTelemetry()
        relayer = AnchorRelayer(
            config=AnchorRelayerConfig(
                juno_contract_address="juno1contract0000000000000000000000000000000",
                relayer_address=relayer_addr,
                trust_declaration=_valid_trust_declaration(),
                transport_mode="direct",
            ),
            transport=juno,
            telemetry=telemetry,
        )
        r_hash = "0x" + ("44" * 32)
        event = EvmReceiptEvent(
            source_chain="arbitrum",
            source_address=action_gate,
            receipt_hash=r_hash,
            parent_hash=ZERO_BYTES32_HEX,
            model_id=ZERO_BYTES32_HEX,
            chat_seed=ZERO_BYTES32_HEX,
            evm_sequence=1,
            evm_mmr_root=r_hash,
            block_number=1,
            tx_hash=r_hash,
            timestamp=1_765_000_500,
        )
        pub_hex, low_sig = sign_receipt_low_s(7, "arbitrum", r_hash, event.timestamp)
        first = relayer.relay_event(event=event, emitter_pubkey_hex=pub_hex, signature=low_sig)
        self.assertEqual(first.status, "ANCHORED")
        self.assertEqual(first.juno_tx_hash, "JUNO_DIRECT_TX_1")

        dup = relayer.relay_event(event=event, emitter_pubkey_hex=pub_hex, signature=low_sig)
        self.assertEqual(dup.status, "REJECTED")
        self.assertEqual(dup.reason_code, REJECTED_DUPLICATE_RECEIPT)
        self.assertEqual(telemetry.rejection_counts[REJECTED_DUPLICATE_RECEIPT], 1)

    def test_evm_event_watcher_decodes_and_deduplicates_logs(self) -> None:
        receipt_hash = "0x" + ("11" * 32)
        parent_hash = ZERO_BYTES32_HEX
        model_id = "0x" + ("aa" * 32)
        chat_seed = "0x" + ("bb" * 32)
        mmr_root = receipt_hash
        data_hex = "0x" + ("bb" * 32) + (1).to_bytes(32, "big").hex() + ("11" * 32)
        fake_log = {
            "address": "0x1234567890abcdef1234567890abcdef12345678",
            "topics": [RECEIPT_ANCHORED_TOPIC0, receipt_hash, parent_hash, model_id],
            "data": data_hex,
            "blockNumber": "0x10",
            "transactionHash": "0x" + ("cc" * 32),
            "timestamp": 1_765_000_123,
        }

        decoded = decode_receipt_anchored_log(
            fake_log, source_chain="arbitrum", timestamp=1_765_000_123
        )
        self.assertEqual(decoded.receipt_hash, receipt_hash)
        self.assertEqual(decoded.chat_seed, chat_seed)
        self.assertEqual(decoded.evm_sequence, 1)
        self.assertEqual(decoded.evm_mmr_root, mmr_root)

        watcher = ActionGateEventWatcher(
            rpc_url="http://localhost:8545",
            source_chain="arbitrum",
            anchor_contract_address="0x1234567890abcdef1234567890abcdef12345678",
            rpc_call=lambda _m, _p: [fake_log],
        )
        first = watcher.poll_new_events()
        second = watcher.poll_new_events()
        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 0)
        self.assertEqual(watcher.last_processed_block, 17)

    def test_feepay_100_tx_succeed_and_101_fails_closed_with_telemetry(self) -> None:
        relayer_addr = "juno1axelaribc000000000000000000000000000000"
        action_gate = "0x1234567890abcdef1234567890abcdef12345678"
        juno = SimulatedJunoReceiptAnchor(
            allowed_relayers={relayer_addr},
            allowed_source_chains={"arbitrum"},
            allowed_source_addresses={action_gate},
            wallet_limit=100,
        )
        telemetry = RelayerTelemetry()
        relayer = AnchorRelayer(
            config=AnchorRelayerConfig(
                juno_contract_address="juno1contract0000000000000000000000000000000",
                relayer_address=relayer_addr,
                trust_declaration=_valid_trust_declaration(),
                feepay_wallet_limit=100,
            ),
            transport=juno,
            telemetry=telemetry,
        )

        # Transações 1..100 sucedem com taxa zero (`0ujuno`).
        for i in range(1, 101):
            r_hash = f"0x{i:064x}"
            event = EvmReceiptEvent(
                source_chain="arbitrum",
                source_address=action_gate,
                receipt_hash=r_hash,
                parent_hash=ZERO_BYTES32_HEX,
                model_id=ZERO_BYTES32_HEX,
                chat_seed=ZERO_BYTES32_HEX,
                evm_sequence=i,
                evm_mmr_root=r_hash,
                block_number=i,
                tx_hash=f"0x{i:064x}",
                timestamp=1_765_000_000 + i,
            )
            pub_hex, low_sig = sign_receipt_low_s(7, "arbitrum", r_hash, event.timestamp)
            # Envia a primeira assinatura em high-s para exercitar normalização automática.
            sig_to_send = to_high_s(low_sig) if i == 1 else low_sig
            res = relayer.relay_event(
                event=event, emitter_pubkey_hex=pub_hex, signature=sig_to_send
            )
            self.assertEqual(res.status, "ANCHORED")
            self.assertEqual(res.fee_paid, DEFAULT_FEEPAY_ZERO_FEE)
            self.assertEqual(res.juno_sequence, i)

        self.assertEqual(telemetry.anchored_total, 100)
        self.assertEqual(telemetry.normalized_low_s_total, 1)
        self.assertEqual(juno.sequence, 100)

        # Transação 101 falha fechado com REJECTED_SPONSOR_EXHAUSTED e preserva recibo na fila pendente.
        r_hash_101 = f"0x{101:064x}"
        event_101 = EvmReceiptEvent(
            source_chain="arbitrum",
            source_address=action_gate,
            receipt_hash=r_hash_101,
            parent_hash=f"0x{100:064x}",
            model_id=ZERO_BYTES32_HEX,
            chat_seed=ZERO_BYTES32_HEX,
            evm_sequence=101,
            evm_mmr_root=r_hash_101,
            block_number=101,
            tx_hash=r_hash_101,
            timestamp=1_765_000_101,
        )
        pub_hex, sig_101 = sign_receipt_low_s(7, "arbitrum", r_hash_101, event_101.timestamp)
        res_101 = relayer.relay_event(
            event=event_101, emitter_pubkey_hex=pub_hex, signature=sig_101
        )
        self.assertEqual(res_101.status, "PENDING_SPONSOR")
        self.assertEqual(res_101.reason_code, REJECTED_SPONSOR_EXHAUSTED)
        self.assertEqual(len(relayer.pending_queue), 1)
        self.assertEqual(telemetry.rejection_counts[REJECTED_SPONSOR_EXHAUSTED], 1)

    def test_adversarial_rejections_emit_structured_telemetry_without_state_mutation(self) -> None:
        relayer_addr = "juno1axelaribc000000000000000000000000000000"
        action_gate = "0x1234567890abcdef1234567890abcdef12345678"
        juno = SimulatedJunoReceiptAnchor(
            allowed_relayers={relayer_addr},
            allowed_source_chains={"arbitrum"},
            allowed_source_addresses={action_gate},
            wallet_limit=100,
            issuer_rate_limit=1,
        )
        telemetry = RelayerTelemetry()
        relayer = AnchorRelayer(
            config=AnchorRelayerConfig(
                juno_contract_address="juno1contract0000000000000000000000000000000",
                relayer_address=relayer_addr,
                trust_declaration=_valid_trust_declaration(),
                auto_normalize_low_s=False,
            ),
            transport=juno,
            telemetry=telemetry,
        )

        # 1. Spoofing de cadeia Axelar -> REJECTED_UNAUTHORIZED_AXELAR_SOURCE.
        spoof_event = EvmReceiptEvent(
            source_chain="evil-chain",
            source_address=action_gate,
            receipt_hash="0x" + ("11" * 32),
            parent_hash=ZERO_BYTES32_HEX,
            model_id=ZERO_BYTES32_HEX,
            chat_seed=ZERO_BYTES32_HEX,
            evm_sequence=1,
            evm_mmr_root="0x" + ("11" * 32),
            block_number=1,
            tx_hash="0x" + ("11" * 32),
            timestamp=1_765_000_001,
        )
        pub_hex, sig = sign_receipt_low_s(
            9, "evil-chain", spoof_event.receipt_hash, spoof_event.timestamp
        )
        r_spoof = relayer.relay_event(event=spoof_event, emitter_pubkey_hex=pub_hex, signature=sig)
        self.assertEqual(r_spoof.reason_code, REJECTED_UNAUTHORIZED_AXELAR_SOURCE)

        # 2. Assinatura high-s com auto_normalize_low_s=False -> REJECTED_HIGH_S_SIGNATURE.
        valid_event = EvmReceiptEvent(
            source_chain="arbitrum",
            source_address=action_gate,
            receipt_hash="0x" + ("22" * 32),
            parent_hash=ZERO_BYTES32_HEX,
            model_id=ZERO_BYTES32_HEX,
            chat_seed=ZERO_BYTES32_HEX,
            evm_sequence=1,
            evm_mmr_root="0x" + ("22" * 32),
            block_number=2,
            tx_hash="0x" + ("22" * 32),
            timestamp=1_765_000_002,
        )
        pub_hex, valid_sig = sign_receipt_low_s(
            9, "arbitrum", valid_event.receipt_hash, valid_event.timestamp
        )
        r_high_s = relayer.relay_event(
            event=valid_event,
            emitter_pubkey_hex=pub_hex,
            signature=to_high_s(valid_sig),
        )
        self.assertEqual(r_high_s.reason_code, REJECTED_HIGH_S_SIGNATURE)
        self.assertEqual(juno.sequence, 0)

        # 3. Envio válido -> sucesso (sequence = 1); segundo recibo excede rate limit -> REJECTED_RATE_LIMIT_EXCEEDED.
        r_ok = relayer.relay_event(
            event=valid_event, emitter_pubkey_hex=pub_hex, signature=valid_sig
        )
        self.assertEqual(r_ok.status, "ANCHORED")
        self.assertEqual(juno.sequence, 1)

        event_2 = EvmReceiptEvent(
            source_chain="arbitrum",
            source_address=action_gate,
            receipt_hash="0x" + ("33" * 32),
            parent_hash=valid_event.receipt_hash,
            model_id=ZERO_BYTES32_HEX,
            chat_seed=ZERO_BYTES32_HEX,
            evm_sequence=2,
            evm_mmr_root="0x" + ("33" * 32),
            block_number=3,
            tx_hash="0x" + ("33" * 32),
            timestamp=1_765_000_003,
        )
        _, sig_2 = sign_receipt_low_s(9, "arbitrum", event_2.receipt_hash, event_2.timestamp)
        r_rate = relayer.relay_event(event=event_2, emitter_pubkey_hex=pub_hex, signature=sig_2)
        self.assertEqual(r_rate.reason_code, REJECTED_RATE_LIMIT_EXCEEDED)

        snap = telemetry.snapshot()
        self.assertEqual(snap["rejection_counts"][REJECTED_UNAUTHORIZED_AXELAR_SOURCE], 1)
        self.assertEqual(snap["rejection_counts"][REJECTED_HIGH_S_SIGNATURE], 1)
        self.assertEqual(snap["rejection_counts"][REJECTED_RATE_LIMIT_EXCEEDED], 1)
        self.assertEqual(juno.sequence, 1)


if __name__ == "__main__":
    unittest.main()
