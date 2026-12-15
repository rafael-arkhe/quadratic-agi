"""Testes automatizados do relayer duplo fator BN254 Groth16 + TEE WAVS/SGX."""

from __future__ import annotations

import unittest
from dataclasses import replace
from typing import Any

import blake3
from quadratic_agi.relayer import (
    APPROVED,
    BN254_PRIME_Q,
    CAP_DUAL_FACTOR_BN254_TEE,
    PROOF_SCHEME_BN254_GROTH16_TEE_V1,
    REJECTED_DEPRECATED_PROOF_SCHEME,
    REJECTED_INVALID_TEE_ATTESTATION,
    REJECTED_INVALID_ZK_PROOF,
    REJECTED_MISSING_TEE_ATTESTATION,
    Bn254Groth16Proof,
    DualFactorBundle,
    DualFactorRelayer,
    RelayerPolicy,
    WavsSgxSignature,
    WavsSgxTeeAttestation,
    derive_tee_report_data,
)


class _RecordingTransport:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def broadcast(self, target_chain: str, payload: dict[str, Any]) -> str:
        self.calls.append((target_chain, payload))
        return "0x" + "ab" * 32


class DualFactorRelayerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 1_797_156_960
        self.digest_hex = "0x" + "42" * 32
        self.pinned_measurement = "aa" * 64
        self.unpinned_measurement = "bb" * 64
        self.signer1 = "03" + "11" * 32
        self.signer2 = "02" + "22" * 32
        self.rogue_signer = "02" + "99" * 32

        self.policy = RelayerPolicy(
            pinned_measurements={self.pinned_measurement},
            authorized_wavs_signers={self.signer1, self.signer2},
            quorum_threshold=2,
            max_collateral_age_secs=3600,
            allowed_tcb_statuses={"UpToDate"},
        )
        self.relayer = DualFactorRelayer(self.policy)
        self.transport = _RecordingTransport()

        self.valid_zk = Bn254Groth16Proof(
            a=(
                "0x24f253a56d4badbe5f105ae102f14cf23ecb3a3892640ed1edb49c9d9e45d063",
                "0x1392ab50e020ade3c6069f16bf09d1ac4ebe686a3063ce392a0ea2b7ec03f6b1",
            ),
            b=(
                (
                    "0x112481cb92f08c33f3b41dd04d01cccc74ea26dd31f17f3da66b624dd5ccc074",
                    "0x14550237c376595b16cb8a6107729731c341634464ba1a15c239e2047f0cc083",
                ),
                (
                    "0x2d6a1707745972d09054b5098b7abe2433d727e336a1f9933f9aa14748ad594e",
                    "0x255420d4a7200beb753a7ea90439f5790e06d7082c75c77ea40771acdc81643e",
                ),
            ),
            c=(
                "0x2021969d1cd45d72a95faad17f234ad34692d1dd74b9f314441943502707824b",
                "0x1748c5485ac67483b1ee386c9d8fd8e0464a97a8a1136ef2891055b54b61bddf",
            ),
            public_inputs=(
                "0x000000000000000000000000000000000000000000000000123456789abcdef0",
                "0x000000000000000000000000000000000000000000000000000000000000002a",
            ),
        )

        rd = derive_tee_report_data(bytes.fromhex("42" * 32)).hex()
        self.valid_tee = WavsSgxTeeAttestation(
            digest_hex=self.digest_hex,
            report_data_hex=rd,
            enclave_measurement_hex=self.pinned_measurement,
            collateral_fetched_at=self.now - 60,
            tcb_status="UpToDate",
            signatures=(
                WavsSgxSignature(self.signer1, "aa" * 64),
                WavsSgxSignature(self.signer2, "bb" * 64),
            ),
        )

        self.valid_bundle = DualFactorBundle(
            proof_scheme_id=PROOF_SCHEME_BN254_GROTH16_TEE_V1,
            action_digest_hex=self.digest_hex,
            zk_proof=self.valid_zk,
            tee_attestation=self.valid_tee,
            target_chain="juno-mainnet-v30-v31",
        )

    def test_report_data_matches_arkhe_tee_blake3_spec(self) -> None:
        payload = bytes.fromhex("42" * 32)
        rd = derive_tee_report_data(payload)
        self.assertEqual(len(rd), 64)
        self.assertEqual(rd[:32], blake3.blake3(b"ARKHE-TEE" + payload).digest())
        self.assertEqual(rd[32:], b"\x00" * 32)

    def test_valid_dual_factor_submission_juno_and_evm(self) -> None:
        juno_receipt = self.relayer.submit(self.valid_bundle, self.transport, self.now)
        self.assertTrue(juno_receipt.accepted)
        self.assertEqual(juno_receipt.reason_code, APPROVED)
        self.assertIsNotNone(juno_receipt.payload)
        assert juno_receipt.payload is not None
        self.assertIn("verify_dual_factor", juno_receipt.payload)

        evm_bundle = replace(
            self.valid_bundle,
            target_chain="evm-sepolia",
            block_number=100,
            state_root="0x" + "12" * 32,
        )
        evm_receipt = self.relayer.submit(evm_bundle, self.transport, self.now)
        self.assertTrue(evm_receipt.accepted)
        self.assertEqual(evm_receipt.reason_code, APPROVED)
        assert evm_receipt.payload is not None
        self.assertEqual(evm_receipt.payload["method"], "settleBlockWithProof")
        self.assertNotIn("capabilityFlags", evm_receipt.payload)
        self.assertEqual(len(self.transport.calls), 2)

    def test_evm_action_submission_uses_execute_request_v2_and_capability_flags(self) -> None:
        evm_action_bundle = replace(
            self.valid_bundle,
            target_chain="evm-sepolia",
            block_number=None,
            model_id="0x" + "55" * 32,
        )
        res = self.relayer.submit(evm_action_bundle, self.transport, self.now)
        self.assertTrue(res.accepted)
        self.assertEqual(res.reason_code, APPROVED)
        assert res.payload is not None
        self.assertEqual(res.payload["method"], "executeRequestV2")
        self.assertEqual(res.payload["capabilityFlags"], CAP_DUAL_FACTOR_BN254_TEE)
        self.assertEqual(len(self.transport.calls), 1)

    def test_rejects_missing_tee_attestation_fail_closed(self) -> None:
        no_tee = replace(self.valid_bundle, tee_attestation=None)
        res = self.relayer.submit(no_tee, self.transport, self.now)
        self.assertFalse(res.accepted)
        self.assertEqual(res.reason_code, REJECTED_MISSING_TEE_ATTESTATION)
        self.assertEqual(len(self.transport.calls), 0)

    def test_rejects_invalid_zk_proof_out_of_field(self) -> None:
        bad_zk = replace(self.valid_zk, a=(hex(BN254_PRIME_Q), self.valid_zk.a[1]))
        bad_bundle = replace(self.valid_bundle, zk_proof=bad_zk)
        res = self.relayer.submit(bad_bundle, self.transport, self.now)
        self.assertFalse(res.accepted)
        self.assertEqual(res.reason_code, REJECTED_INVALID_ZK_PROOF)
        self.assertEqual(len(self.transport.calls), 0)

    def test_rejects_stale_tee_collateral(self) -> None:
        stale_tee = replace(self.valid_tee, collateral_fetched_at=self.now - 7200)
        res = self.relayer.submit(
            replace(self.valid_bundle, tee_attestation=stale_tee),
            self.transport,
            self.now,
        )
        self.assertFalse(res.accepted)
        self.assertEqual(res.reason_code, REJECTED_INVALID_TEE_ATTESTATION)

    def test_rejects_unpinned_enclave_measurement(self) -> None:
        unpinned_tee = replace(self.valid_tee, enclave_measurement_hex=self.unpinned_measurement)
        res = self.relayer.submit(
            replace(self.valid_bundle, tee_attestation=unpinned_tee),
            self.transport,
            self.now,
        )
        self.assertFalse(res.accepted)
        self.assertEqual(res.reason_code, REJECTED_INVALID_TEE_ATTESTATION)

    def test_rejects_duplicate_and_unauthorized_wavs_signers(self) -> None:
        dup_tee = replace(
            self.valid_tee,
            signatures=(
                WavsSgxSignature(self.signer1, "aa" * 64),
                WavsSgxSignature(self.signer1, "bb" * 64),
            ),
        )
        self.assertEqual(
            self.relayer.submit(
                replace(self.valid_bundle, tee_attestation=dup_tee),
                self.transport,
                self.now,
            ).reason_code,
            REJECTED_INVALID_TEE_ATTESTATION,
        )

        rogue_tee = replace(
            self.valid_tee,
            signatures=(
                WavsSgxSignature(self.signer1, "aa" * 64),
                WavsSgxSignature(self.rogue_signer, "bb" * 64),
            ),
        )
        self.assertEqual(
            self.relayer.submit(
                replace(self.valid_bundle, tee_attestation=rogue_tee),
                self.transport,
                self.now,
            ).reason_code,
            REJECTED_INVALID_TEE_ATTESTATION,
        )

    def test_rejects_deprecated_proof_scheme_and_allows_rotation(self) -> None:
        self.relayer.deprecate_scheme(PROOF_SCHEME_BN254_GROTH16_TEE_V1)
        res = self.relayer.submit(self.valid_bundle, self.transport, self.now)
        self.assertFalse(res.accepted)
        self.assertEqual(res.reason_code, REJECTED_DEPRECATED_PROOF_SCHEME)
        self.assertEqual(len(self.transport.calls), 0)

        new_scheme = "PROOF_SCHEME_BLS12_381_TEE_V2"
        self.relayer.register_scheme(new_scheme)
        rotated = replace(self.valid_bundle, proof_scheme_id=new_scheme)
        ok_res = self.relayer.submit(rotated, self.transport, self.now)
        self.assertTrue(ok_res.accepted)
        self.assertEqual(ok_res.reason_code, APPROVED)


if __name__ == "__main__":
    unittest.main()
