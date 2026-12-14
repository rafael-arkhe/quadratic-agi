"""
Testes das mitigações.

Cada mitigação é verificada nos três eixos:
  1. Estado epistêmico das suposições (fail-closed sem fixtures externos).
  2. Nível de coerção.
  3. Adotabilidade (só True se todas as críticas estão verificadas).
"""

import hashlib
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from q_agi.core.mitigations import (
    _SECP256K1_G,
    _SECP256K1_N,
    BLOCKS_PER_DAY,
    CoercionLevel,
    FalsifierRunner,
    FixtureFalsifierRunner,
    _decode_compact_target,
    _hash160,
    _ripemd160_pure,
    _secp256k1_mul,
    _sha256d,
    _tagged_hash,
    adoptable_mitigations,
    all_mitigations,
    bip322_tagged_hash,
    compute_bip322_to_sign_sighash,
    compute_bip322_to_spend_txid,
    make_hourglass_v2,
    make_pacts,
    make_quantum_agile,
    mitigation_report,
    verify_mitigation,
)


def _mine_block_header(merkle_root: bytes, nbits: int = 0x207FFFFF) -> bytes:
    """Constrói cabeçalho Bitcoin de 80 bytes com merkle_root em [36:68] e PoW válido."""
    target = _decode_compact_target(nbits)
    assert target is not None
    prefix = (
        (0x20000000).to_bytes(4, "little")  # nVersion
        + (b"\x00" * 32)  # hashPrevBlock
        + merkle_root  # hashMerkleRoot [36:68]
        + (1714521600).to_bytes(4, "little")  # nTime
        + nbits.to_bytes(4, "little")  # nBits [72:76]
    )
    for nonce in range(100_000):
        header = prefix + nonce.to_bytes(4, "little")
        if int.from_bytes(_sha256d(header), "little") <= target:
            return header
    raise AssertionError("Falha ao minerar cabeçalho de teste")


def _sign_bip340(secret_int: int, msg: bytes) -> tuple[bytes, bytes]:
    """Assina mensagem de 32 bytes com Schnorr BIP-340 determinístico para testes P2TR."""
    p_point = _secp256k1_mul(_SECP256K1_G, secret_int)
    assert p_point is not None
    d = secret_int if p_point[1] % 2 == 0 else _SECP256K1_N - secret_int
    pk_xonly = p_point[0].to_bytes(32, "big")
    t = bytes(
        a ^ b
        for a, b in zip(
            d.to_bytes(32, "big"),
            _tagged_hash(b"BIP0340/aux", b"\x00" * 32),
        )
    )
    k0 = int.from_bytes(_tagged_hash(b"BIP0340/nonce", t + pk_xonly + msg), "big") % _SECP256K1_N
    assert k0 != 0
    r_point = _secp256k1_mul(_SECP256K1_G, k0)
    assert r_point is not None
    k = k0 if r_point[1] % 2 == 0 else _SECP256K1_N - k0
    r_bytes = r_point[0].to_bytes(32, "big")
    e = (
        int.from_bytes(_tagged_hash(b"BIP0340/challenge", r_bytes + pk_xonly + msg), "big")
        % _SECP256K1_N
    )
    s = (k + e * d) % _SECP256K1_N
    return pk_xonly, r_bytes + s.to_bytes(32, "big")


def _build_valid_fixtures() -> dict:
    # BIP-322: tagged hash vectors + virtual tx secp256k1 P2WPKH signature
    sk = ec.derive_private_key(0x11223344556677889900AABBCCDDEEFF, ec.SECP256K1())
    pk_compressed = sk.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint,
    )
    script_pubkey_hex = "0014" + _hash160(pk_compressed).hex()
    message = "PACTs control proof"
    to_spend_txid = compute_bip322_to_spend_txid(message, script_pubkey_hex)
    sighash = compute_bip322_to_sign_sighash(to_spend_txid, script_pubkey_hex)
    sig = sk.sign(
        sighash,
        ec.ECDSA(utils.Prehashed(hashes.SHA256())),
    )

    # OpenTimestamps: Merkle path com SHA256d + cabeçalho de 80 bytes com PoW válido + OP_RETURN
    commitment = _sha256d(b"pacts-empirical-commitment-v1")
    sibling_1 = _sha256d(b"ots-sibling-1")
    sibling_2 = _sha256d(b"ots-sibling-2")
    level_1 = _sha256d(commitment + sibling_1)
    merkle_root = _sha256d(sibling_2 + level_1)
    block_header = _mine_block_header(merkle_root)
    op_return_script = b"\x6a\x20" + commitment

    # Privacy: salted commitments for identical address + timing batch com timestamps reais
    salt_1 = bytes.fromhex("11" * 32)
    salt_2 = bytes.fromhex("22" * 32)
    addr = "bc1qexampleaddress000000000000000000000000"
    comm_1 = hashlib.sha256(addr.encode("utf-8") + salt_1).digest()
    comm_2 = hashlib.sha256(addr.encode("utf-8") + salt_2).digest()

    return {
        "bip322": {
            "test_vectors": [
                {
                    "message": "",
                    "expected_tagged_hash": "c90c269c4f8fcbe6880f72a721ddfbf1914268a794cbb21cfafee13770ae19f1",
                },
                {
                    "message": "Hello World",
                    "expected_tagged_hash": "f0eb03b1a75ac6d9847f55c624a99169b5dccba2a31f5b23bea77ba270de0a7a",
                },
            ],
            "signature_proofs": [
                {
                    "message": message,
                    "script_pubkey_hex": script_pubkey_hex,
                    "prevout_txid": "00" * 32,
                    "prevout_vout": 0xFFFFFFFF,
                    "to_spend_txid": to_spend_txid,
                    "public_key_hex": pk_compressed.hex(),
                    "signature_hex": sig.hex(),
                }
            ],
        },
        "opentimestamps": {
            "merkle_proofs": [
                {
                    "commitment_hex": commitment.hex(),
                    "merkle_path": [
                        {"position": "right", "hash_hex": sibling_1.hex()},
                        {"position": "left", "hash_hex": sibling_2.hex()},
                    ],
                    "expected_merkle_root_hex": merkle_root.hex(),
                    "block_header_hex": block_header.hex(),
                    "block_height": 890123,
                }
            ],
            "op_return_outputs": [
                {
                    "script_pubkey_hex": op_return_script.hex(),
                    "expected_commitment_hex": commitment.hex(),
                    "max_standard_bytes": 83,
                }
            ],
        },
        "privacy": {
            "commitment_samples": [
                {
                    "address": addr,
                    "salt_hex": salt_1.hex(),
                    "commitment_hex": comm_1.hex(),
                },
                {
                    "address": addr,
                    "salt_hex": salt_2.hex(),
                    "commitment_hex": comm_2.hex(),
                },
            ],
            "timing_batches": [
                {
                    "window_seconds": 600,
                    "commitments_in_batch": 4,
                    "commitment_timestamps": [
                        1714521600,
                        1714521720,
                        1714521900,
                        1714522150,
                    ],
                }
            ],
        },
        "nist_pqc": {
            "families": [
                {
                    "family": "hash_based",
                    "algorithm": "SLH-DSA-128s",
                    "standard": "FIPS 205",
                    "public_key_bytes": 32,
                    "signature_bytes": 7856,
                },
                {
                    "family": "module_lattice",
                    "algorithm": "ML-DSA-65",
                    "standard": "FIPS 204",
                    "public_key_bytes": 1952,
                    "signature_bytes": 3309,
                },
                {
                    "family": "ntru_lattice",
                    "algorithm": "FN-DSA-512",
                    "standard": "FIPS 206 (draft)",
                    "public_key_bytes": 897,
                    "signature_bytes": 666,
                },
            ],
            "benchmarks": {
                "ecdsa_signature_bytes": 64,
                "measurements": [
                    {
                        "algorithm": "FN-DSA-512",
                        "signature_bytes": 666,
                        "sign_ms": 0.42,
                        "verify_ms": 0.08,
                    },
                    {
                        "algorithm": "ML-DSA-65",
                        "signature_bytes": 3309,
                        "sign_ms": 0.31,
                        "verify_ms": 0.12,
                    },
                    {
                        "algorithm": "SLH-DSA-128s",
                        "signature_bytes": 7856,
                        "sign_ms": 48.2,
                        "verify_ms": 1.15,
                    },
                ],
            },
        },
    }


# ---------------------------------------------------------------------
# PACTs — fail-closed sem fixtures e verificação com fixtures empíricos
# ---------------------------------------------------------------------


def test_pacts_no_coercion():
    m = make_pacts()
    assert m.coercion == CoercionLevel.NONE
    assert m.requires_fork is False


def test_pacts_not_adoptable_without_stark():
    m = make_pacts()
    assert m.adoptable is False
    critical = [a.name for a in m.critical_assumptions()]
    assert "stark_verification_support" in critical


def test_pacts_fails_closed_without_external_fixtures():
    m = make_pacts()
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["bip322_signing"] == "conjecture"
    assert statuses["opentimestamps_anchoring"] == "conjecture"
    assert statuses["privacy_preservation"] == "conjecture"
    assert statuses["stark_verification_support"] == "conjecture"


def test_pacts_verified_with_empirical_fixtures():
    fixtures = _build_valid_fixtures()
    runner = FixtureFalsifierRunner(fixtures)
    assert isinstance(runner, FalsifierRunner)

    m = make_pacts(runner=runner)
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["bip322_signing"] == "verified"
    assert statuses["opentimestamps_anchoring"] == "verified"
    assert statuses["privacy_preservation"] == "verified"
    assert statuses["stark_verification_support"] == "conjecture"
    assert m.adoptable is False


def test_pacts_partial_when_only_subset_of_fixtures_provided():
    fixtures = _build_valid_fixtures()
    del fixtures["bip322"]["signature_proofs"]
    del fixtures["privacy"]["timing_batches"]
    runner = FixtureFalsifierRunner(fixtures)

    m = make_pacts(runner=runner)
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["bip322_signing"] == "partial"
    assert statuses["privacy_preservation"] == "partial"


def test_pacts_falsified_on_tampered_bip322_and_ots_fixtures():
    fixtures = _build_valid_fixtures()
    # Corrupt BIP-322 secp256k1 signature
    bad_sig = bytearray.fromhex(fixtures["bip322"]["signature_proofs"][0]["signature_hex"])
    bad_sig[-1] ^= 0xFF
    fixtures["bip322"]["signature_proofs"][0]["signature_hex"] = bad_sig.hex()

    # Corrupt OpenTimestamps Merkle root
    fixtures["opentimestamps"]["merkle_proofs"][0]["expected_merkle_root_hex"] = "00" * 32

    runner = FixtureFalsifierRunner(fixtures)
    m = make_pacts(runner=runner)
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["bip322_signing"] == "falsified"
    assert statuses["opentimestamps_anchoring"] == "falsified"


def test_bip322_to_spend_txid_official_vectors():
    # Vetores oficiais do BIP-322 para bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l
    spk = "00142b05d564e6a7a33c087f16e0f730d1440123799d"
    assert (
        compute_bip322_to_spend_txid("", spk)
        == "c5680aa69bb8d860bf82d4e9cd3504b55dde018de765a91bb566283c545a99a7"
    )
    assert (
        compute_bip322_to_spend_txid("Hello World", spk)
        == "b79d196740ad5217771c1098fc4a4b51e0535c32236c71f1ea4d61a2d603352b"
    )


def test_bip322_supports_p2pk_p2pkh_p2wpkh_and_p2tr():
    sk = ec.derive_private_key(0xCAFEBABE12345678, ec.SECP256K1())
    pk_comp = sk.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint,
    )
    pk_uncomp = sk.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )

    p2pk_spk = "21" + pk_comp.hex() + "ac"
    p2pkh_spk = "76a914" + _hash160(pk_uncomp).hex() + "88ac"
    p2wpkh_spk = "0014" + _hash160(pk_comp).hex()

    proofs = []
    for msg, spk, pk_bytes in [
        ("p2pk proof", p2pk_spk, pk_comp),
        ("p2pkh proof", p2pkh_spk, pk_uncomp),
        ("p2wpkh proof", p2wpkh_spk, pk_comp),
    ]:
        txid = compute_bip322_to_spend_txid(msg, spk)
        sighash = compute_bip322_to_sign_sighash(txid, spk)
        sig = sk.sign(sighash, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        proofs.append(
            {
                "message": msg,
                "script_pubkey_hex": spk,
                "prevout_txid": "00" * 32,
                "prevout_vout": 0xFFFFFFFF,
                "to_spend_txid": txid,
                "public_key_hex": pk_bytes.hex(),
                "signature_hex": sig.hex(),
            }
        )

    # P2TR com Schnorr BIP-340
    p2tr_secret = 0xDEADBEEF99887766
    p2tr_pk_xonly, _ = _sign_bip340(p2tr_secret, b"\x00" * 32)
    p2tr_spk = "5120" + p2tr_pk_xonly.hex()
    p2tr_txid = compute_bip322_to_spend_txid("p2tr proof", p2tr_spk)
    p2tr_sighash = compute_bip322_to_sign_sighash(p2tr_txid, p2tr_spk)
    p2tr_pk_xonly, p2tr_sig = _sign_bip340(p2tr_secret, p2tr_sighash)
    proofs.append(
        {
            "message": "p2tr proof",
            "script_pubkey_hex": p2tr_spk,
            "prevout_txid": "00" * 32,
            "prevout_vout": 0xFFFFFFFF,
            "to_spend_txid": p2tr_txid,
            "public_key_hex": p2tr_pk_xonly.hex(),
            "signature_hex": p2tr_sig.hex(),
        }
    )

    fixtures = _build_valid_fixtures()
    fixtures["bip322"]["signature_proofs"] = proofs
    runner = FixtureFalsifierRunner(fixtures)
    m = make_pacts(runner=runner)
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["bip322_signing"] == "verified"


def test_bip322_rejects_unbound_public_key():
    fixtures = _build_valid_fixtures()
    # Assina o to_spend_txid com OUTRA chave secp256k1 que não deriva script_pubkey_hex
    other_sk = ec.derive_private_key(0x9999999999999999, ec.SECP256K1())
    other_pk = other_sk.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint,
    )
    proof = fixtures["bip322"]["signature_proofs"][0]
    other_sighash = compute_bip322_to_sign_sighash(
        proof["to_spend_txid"],
        proof["script_pubkey_hex"],
    )
    other_sig = other_sk.sign(
        other_sighash,
        ec.ECDSA(utils.Prehashed(hashes.SHA256())),
    )
    proof["public_key_hex"] = other_pk.hex()
    proof["signature_hex"] = other_sig.hex()

    runner = FixtureFalsifierRunner(fixtures)
    m = make_pacts(runner=runner)
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["bip322_signing"] == "falsified"


def test_bip322_rejects_raw_to_spend_txid_signature():
    sk = ec.derive_private_key(0xCAFEBABE12345678, ec.SECP256K1())
    pk_comp = sk.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint,
    )
    pk_uncomp = sk.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )

    p2pk_spk = "21" + pk_comp.hex() + "ac"
    p2pkh_spk = "76a914" + _hash160(pk_uncomp).hex() + "88ac"
    p2wpkh_spk = "0014" + _hash160(pk_comp).hex()

    for msg, spk, pk_bytes in [
        ("p2pk raw", p2pk_spk, pk_comp),
        ("p2pkh raw", p2pkh_spk, pk_uncomp),
        ("p2wpkh raw", p2wpkh_spk, pk_comp),
    ]:
        txid = compute_bip322_to_spend_txid(msg, spk)
        raw_sig = sk.sign(bytes.fromhex(txid), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        fixtures = _build_valid_fixtures()
        fixtures["bip322"]["signature_proofs"] = [
            {
                "message": msg,
                "script_pubkey_hex": spk,
                "prevout_txid": "00" * 32,
                "prevout_vout": 0xFFFFFFFF,
                "to_spend_txid": txid,
                "public_key_hex": pk_bytes.hex(),
                "signature_hex": raw_sig.hex(),
            }
        ]
        m = make_pacts(runner=FixtureFalsifierRunner(fixtures))
        statuses = {a.name: a.status for a in m.assumptions}
        assert statuses["bip322_signing"] == "falsified"

    # P2TR assinado sobre to_spend_txid bruto também deve ser rejeitado
    p2tr_secret = 0xDEADBEEF99887766
    p2tr_pk_xonly, _ = _sign_bip340(p2tr_secret, b"\x00" * 32)
    p2tr_spk = "5120" + p2tr_pk_xonly.hex()
    p2tr_txid = compute_bip322_to_spend_txid("p2tr raw", p2tr_spk)
    p2tr_pk_xonly, raw_p2tr_sig = _sign_bip340(p2tr_secret, bytes.fromhex(p2tr_txid))
    fixtures = _build_valid_fixtures()
    fixtures["bip322"]["signature_proofs"] = [
        {
            "message": "p2tr raw",
            "script_pubkey_hex": p2tr_spk,
            "prevout_txid": "00" * 32,
            "prevout_vout": 0xFFFFFFFF,
            "to_spend_txid": p2tr_txid,
            "public_key_hex": p2tr_pk_xonly.hex(),
            "signature_hex": raw_p2tr_sig.hex(),
        }
    ]
    m = make_pacts(runner=FixtureFalsifierRunner(fixtures))
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["bip322_signing"] == "falsified"


def test_bip322_rejects_unsupported_script_pubkey_and_invalid_hex():
    valid_txid = "aa" * 32
    p2sh_spk = "a914" + ("11" * 20) + "87"

    with pytest.raises(ValueError):
        compute_bip322_to_sign_sighash(valid_txid, p2sh_spk)
    with pytest.raises(ValueError):
        compute_bip322_to_sign_sighash("not-hex", "0014" + ("22" * 20))
    with pytest.raises(ValueError):
        compute_bip322_to_sign_sighash("aa" * 16, "0014" + ("22" * 20))

    fixtures = _build_valid_fixtures()
    txid = compute_bip322_to_spend_txid("p2sh", p2sh_spk)
    fixtures["bip322"]["signature_proofs"][0]["message"] = "p2sh"
    fixtures["bip322"]["signature_proofs"][0]["script_pubkey_hex"] = p2sh_spk
    fixtures["bip322"]["signature_proofs"][0]["to_spend_txid"] = txid
    runner = FixtureFalsifierRunner(fixtures)
    assert runner.run("PACTs", "bip322_signing", "signature_verification") is False


def test_ripemd160_pure_fallback_matches_vectors(monkeypatch):
    assert _ripemd160_pure(b"").hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    assert _ripemd160_pure(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    assert _ripemd160_pure(b"message digest").hex() == "5d0689ef49d2fae572b881b123a85ffa21595f36"

    # Simula ambiente OpenSSL sem ripemd160 e valida que HASH160 segue determinístico
    expected = _hash160(b"secp256k1-pubkey-test")
    orig_new = hashlib.new

    def _no_ripemd160(name, *args, **kwargs):
        if name.lower() == "ripemd160":
            raise ValueError("unsupported hash type ripemd160")
        return orig_new(name, *args, **kwargs)

    monkeypatch.setattr(hashlib, "new", _no_ripemd160)
    assert _hash160(b"secp256k1-pubkey-test") == expected


def test_ots_rejects_tampered_block_header_invalid_pow_and_legacy_fixture():
    # 1. Cabeçalho com raiz Merkle adulterada
    fixtures_bad_root = _build_valid_fixtures()
    hdr = bytearray.fromhex(
        fixtures_bad_root["opentimestamps"]["merkle_proofs"][0]["block_header_hex"]
    )
    hdr[36] ^= 0xFF
    fixtures_bad_root["opentimestamps"]["merkle_proofs"][0]["block_header_hex"] = hdr.hex()
    m_root = make_pacts(runner=FixtureFalsifierRunner(fixtures_bad_root))
    assert (
        next(a for a in m_root.assumptions if a.name == "opentimestamps_anchoring").status
        == "falsified"
    )

    # 2. Cabeçalho com PoW impossível (alvo extremamente difícil sem nonce válido)
    fixtures_bad_pow = _build_valid_fixtures()
    hdr_pow = bytearray.fromhex(
        fixtures_bad_pow["opentimestamps"]["merkle_proofs"][0]["block_header_hex"]
    )
    hdr_pow[72:76] = (0x03000001).to_bytes(4, "little")
    fixtures_bad_pow["opentimestamps"]["merkle_proofs"][0]["block_header_hex"] = hdr_pow.hex()
    m_pow = make_pacts(runner=FixtureFalsifierRunner(fixtures_bad_pow))
    assert (
        next(a for a in m_pow.assumptions if a.name == "opentimestamps_anchoring").status
        == "falsified"
    )

    # 3. Fixture legado sem block_header_hex falha fechado sem exceção
    fixtures_legacy = _build_valid_fixtures()
    del fixtures_legacy["opentimestamps"]["merkle_proofs"][0]["block_header_hex"]
    runner_legacy = FixtureFalsifierRunner(fixtures_legacy)
    assert (
        runner_legacy.run("PACTs", "opentimestamps_anchoring", "opentimestamps_merkle_proof")
        is False
    )


def test_privacy_timing_rejects_violated_window_mismatched_count_and_legacy_fixture():
    # 1. Janela violada: max - min > window_seconds
    fixtures_win = _build_valid_fixtures()
    fixtures_win["privacy"]["timing_batches"][0]["commitment_timestamps"] = [1000, 1700]
    fixtures_win["privacy"]["timing_batches"][0]["commitments_in_batch"] = 2
    m_win = make_pacts(runner=FixtureFalsifierRunner(fixtures_win))
    assert (
        next(a for a in m_win.assumptions if a.name == "privacy_preservation").status == "falsified"
    )

    # 2. Contagem divergente de commitment_timestamps
    fixtures_cnt = _build_valid_fixtures()
    fixtures_cnt["privacy"]["timing_batches"][0]["commitments_in_batch"] = 99
    m_cnt = make_pacts(runner=FixtureFalsifierRunner(fixtures_cnt))
    assert (
        next(a for a in m_cnt.assumptions if a.name == "privacy_preservation").status == "falsified"
    )

    # 3. k-anonimato insuficiente (< 2 timestamps)
    fixtures_k1 = _build_valid_fixtures()
    fixtures_k1["privacy"]["timing_batches"][0]["commitment_timestamps"] = [1000]
    fixtures_k1["privacy"]["timing_batches"][0]["commitments_in_batch"] = 1
    m_k1 = make_pacts(runner=FixtureFalsifierRunner(fixtures_k1))
    assert (
        next(a for a in m_k1.assumptions if a.name == "privacy_preservation").status == "falsified"
    )

    # 4. Fixture legado sem commitment_timestamps falha fechado sem exceção
    fixtures_legacy = _build_valid_fixtures()
    del fixtures_legacy["privacy"]["timing_batches"][0]["commitment_timestamps"]
    runner_legacy = FixtureFalsifierRunner(fixtures_legacy)
    assert runner_legacy.run("PACTs", "privacy_preservation", "timing_analysis") is False


# ---------------------------------------------------------------------
# Hourglass V2
# ---------------------------------------------------------------------


def test_hourglass_mild_coercion():
    m = make_hourglass_v2()
    assert m.coercion == CoercionLevel.MILD
    assert m.requires_fork is True


def test_hourglass_not_adoptable():
    m = make_hourglass_v2()
    assert m.adoptable is False
    critical = [a.name for a in m.critical_assumptions()]
    assert "soft_fork_consensus" in critical
    assert "fee_market_emerges" in critical


def test_hourglass_no_confiscation_conjecture():
    m = make_hourglass_v2()
    a = next(a for a in m.assumptions if a.name == "no_confiscation")
    assert a.status == "conjecture"


def test_hourglass_p2pk_count_partial():
    m = make_hourglass_v2()
    a = next(a for a in m.assumptions if a.name == "p2pk_address_count")
    assert a.status == "partial"
    assert a.value == 34_000


def test_hourglass_v2_daily_rate_and_236_day_drainage():
    assert BLOCKS_PER_DAY == 144
    m = make_hourglass_v2()
    assert "144 gastos P2PK/dia" in m.description
    assert "7.200 BTC/dia" in m.description
    assert "236 dias" in m.description
    assert "32 anos" not in m.description

    p2pk_count = next(a for a in m.assumptions if a.name == "p2pk_address_count")
    total_p2pk = next(a for a in m.assumptions if a.name == "total_p2pk_btc")
    drain_days = p2pk_count.value / BLOCKS_PER_DAY
    assert 235.0 <= drain_days <= 237.0
    assert total_p2pk.value / (BLOCKS_PER_DAY * 50.0) == pytest.approx(drain_days)

    # Valores incoerentes com o prazo de drenagem falsificam p2pk_rate_math_check
    p2pk_count.value = 100_000
    total_p2pk.value = 5_000_000
    verify_mitigation(m)
    assert p2pk_count.status == "falsified"


# ---------------------------------------------------------------------
# Quantum-Agile
# ---------------------------------------------------------------------


def test_quantum_agile_no_coercion():
    m = make_quantum_agile()
    assert m.coercion == CoercionLevel.NONE


def test_quantum_agile_not_adoptable():
    m = make_quantum_agile()
    assert m.adoptable is False


def test_quantum_agile_fails_closed_without_external_fixtures():
    m = make_quantum_agile()
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["multiple_pqc_families"] == "conjecture"
    assert statuses["signature_size_overhead"] == "conjecture"


def test_quantum_agile_verified_with_nist_pqc_fixtures(tmp_path):
    fixtures = _build_valid_fixtures()
    fixture_dir = tmp_path / "fixtures"
    fixture_dir.mkdir()
    (fixture_dir / "nist_pqc.json").write_text(json.dumps(fixtures["nist_pqc"]), encoding="utf-8")
    runner = FixtureFalsifierRunner.from_path(fixture_dir)

    m = make_quantum_agile(runner=runner)
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["multiple_pqc_families"] == "verified"
    assert statuses["signature_size_overhead"] == "verified"


def test_quantum_agile_falsified_on_insufficient_families_or_bad_overhead():
    fixtures = _build_valid_fixtures()
    fixtures["nist_pqc"]["families"] = fixtures["nist_pqc"]["families"][:2]
    fixtures["nist_pqc"]["benchmarks"]["measurements"][0]["signature_bytes"] = (
        64  # ratio 1.0 < 10.0
    )

    runner = FixtureFalsifierRunner(fixtures)
    m = make_quantum_agile(runner=runner)
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["multiple_pqc_families"] == "falsified"
    assert statuses["signature_size_overhead"] == "falsified"


# ---------------------------------------------------------------------
# Catálogo
# ---------------------------------------------------------------------


def test_all_mitigations_count():
    ms = all_mitigations()
    assert len(ms) == 3
    assert set(ms.keys()) == {"pacts", "hourglass_v2", "quantum_agile"}


def test_no_mitigation_adoptable():
    """Nenhuma mitigação tem todas as suposições críticas verificadas."""
    adoptable = adoptable_mitigations()
    assert len(adoptable) == 0


def test_mitigation_report_structure():
    r = mitigation_report()
    for name, report in r.items():
        assert "status" in report
        assert "coercion" in report
        assert "requires_fork" in report
        assert "adoptable" in report
        assert "critical_assumptions" in report
        assert isinstance(report["critical_assumptions"], list)


def test_coercion_gradient():
    """PACTs < Hourglass < BIP-361 < Burn em termos de coerção."""
    pacts = make_pacts()
    hourglass = make_hourglass_v2()
    order = [CoercionLevel.NONE, CoercionLevel.MILD, CoercionLevel.HIGH, CoercionLevel.CONFISCATORY]
    assert order.index(pacts.coercion) < order.index(hourglass.coercion)


@pytest.mark.parametrize("status", ["partial", "conjecture", "falsified"])
def test_mitigation_not_adoptable_for_any_non_verified_status(status):
    from q_agi.core.mitigations import Assumption, Mitigation, VerificationStatus

    m = Mitigation(
        name="test_mitigation",
        description="teste estrito de adoptable",
        assumptions=[
            Assumption(name="a_ok", claim="ok", status=VerificationStatus.VERIFIED),
            Assumption(name="a_block", claim="block", status=status),
        ],
    )
    assert m.adoptable is False
    assert [a.name for a in m.critical_assumptions()] == ["a_block"]


def test_mitigation_adoptable_only_when_all_verified():
    from q_agi.core.mitigations import Assumption, Mitigation, VerificationStatus

    empty_m = Mitigation(name="empty", description="sem suposições", assumptions=[])
    assert empty_m.adoptable is False

    verified_m = Mitigation(
        name="verified_m",
        description="todas verificadas",
        assumptions=[
            Assumption(name="a1", claim="c1", status=VerificationStatus.VERIFIED),
            Assumption(name="a2", claim="c2", status="verified"),
        ],
    )
    assert verified_m.adoptable is True
    assert verified_m.critical_assumptions() == []


def test_mitigation_assumption_rejects_typo_status():
    from q_agi.core.mitigations import Assumption

    with pytest.raises(ValueError, match="Estado epistémico inválido"):
        Assumption(name="a1", claim="c1", status="verifed")
