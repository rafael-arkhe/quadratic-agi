"""
Mitigações para a ameaça quântica ao Bitcoin.

Três famílias, cada uma com um perfil de risco distinto:

  PACTs (Paradigm, Maio 2026)
    Camada voluntária, opt-in, sem fork. O detentor gera um salt secreto,
    uma prova BIP-322, e ancora o compromisso via OpenTimestamps. Se o
    Bitcoin implementar um sunset soft fork, o detentor submete uma
    STARK proof para resgatar moedas sem revelar chave, endereço ou
    timestamp. Custo: zero. Coerção: zero. Fork: nenhum.

  Hourglass V2 (Hunter Beast, BIP-360)
    Restrição de consenso: 1 P2PK spend por bloco (~144 BTC/dia).
    Requer soft fork. Objectivo: impedir dump de 300k BTC num único
    bloco. Não confisca, não queima. 32 anos para mover 1.7M BTC.

  Quantum-Agile (Zenodo, Maio 2026)
    Arquitectura de escolha: múltiplas famílias PQC, múltiplos
    parameter sets. Evita monocultura algorítmica. Migração como
    processo de risco gerido pelo utilizador, não selecção única
    irreversível.

Referências:
  - Paradigm (Maio 2026): PACTs proposal
  - BIP-360: Hourglass spending rules
  - Zenodo (Maio 2026): Quantum-Agile Bitcoin
  - Glassnode (Maio 2026): 30.2% da oferta exposta
"""

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Protocol, Union, runtime_checkable

from arkhe_attestation import _native

from .epistemic import Assumption, VerificationStatus
from .exposure import ExposureModel
from .verifier import AssumptionVerifier, Falsifier


class MitigationStatus(Enum):
    PROPOSED = "proposed"
    TESTNET = "testnet"
    ACTIVATED = "activated"
    REJECTED = "rejected"


class CoercionLevel(Enum):
    """Grau de coerção que a mitigação impõe ao detentor."""
    NONE = "none"           # PACTs: opt-in puro
    MILD = "mild"           # Hourglass: restringe taxa, não confisca
    HIGH = "high"           # BIP-361: congela fundos não migrados
    CONFISCATORY = "confiscatory"  # Burn: destrói fundos


@dataclass
class Mitigation:
    """
    Uma mitigação com perfil de risco, coerção e falsificadores.

    O campo `adoptable` só é True quando existe pelo menos uma suposição
    e todas as suposições têm status estritamente `VerificationStatus.VERIFIED`.
    Qualquer suposição em `partial`, `conjecture` ou `falsified` bloqueia a adopção.
    """
    name: str
    description: str
    status: MitigationStatus = MitigationStatus.PROPOSED
    coercion: CoercionLevel = CoercionLevel.NONE
    requires_fork: bool = False
    assumptions: List[Assumption] = field(default_factory=list)
    references: List[str] = field(default_factory=list)

    def critical_assumptions(self) -> List[Assumption]:
        """Suposições não verificadas que bloqueiam a adopção da mitigação."""
        return [
            a for a in self.assumptions
            if a.status != VerificationStatus.VERIFIED
        ]

    @property
    def adoptable(self) -> bool:
        return len(self.assumptions) > 0 and len(self.critical_assumptions()) == 0

    def report(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "status": self.status.value,
            "coercion": self.coercion.value,
            "requires_fork": self.requires_fork,
            "adoptable": self.adoptable,
            "assumptions": {
                a.name: {
                    "claim": a.claim,
                    "value": a.value,
                    "unit": a.unit,
                    "status": a.status.value,
                    "falsifiers": a.falsifiers,
                    "source": a.source,
                }
                for a in self.assumptions
            },
            "critical_assumptions": [
                a.name for a in self.critical_assumptions()
            ],
            "references": self.references,
        }


# =====================================================================
# Protocolo plugável de executores de falsificadores com evidência externa
# =====================================================================

_BIP322_TAG = b"BIP0322-signed-message"
_OP_RETURN_OPCODE = 0x6A
_MAX_STANDARD_OP_RETURN_BYTES = 83
_MLDSA65_PK_LEN = 1952
_MLDSA65_SIG_LEN = 3309


def bip322_tagged_hash(message: str) -> str:
    """Calcula o tagged hash BIP-322: SHA256(SHA256(tag) || SHA256(tag) || msg)."""
    tag_hash = hashlib.sha256(_BIP322_TAG).digest()
    return hashlib.sha256(tag_hash + tag_hash + message.encode("utf-8")).hexdigest()


def compute_bip322_to_spend_txid(
    message: str,
    script_pubkey_hex: str,
    prevout_txid: str = "00" * 32,
    prevout_vout: int = 0xFFFFFFFF,
) -> str:
    """Calcula o txid determinístico da transação virtual BIP-322 `to_spend`."""
    prevout_bytes = bytes.fromhex(prevout_txid) + prevout_vout.to_bytes(4, "little")
    script_bytes = bytes.fromhex(script_pubkey_hex)
    msg_hash = bytes.fromhex(bip322_tagged_hash(message))
    return hashlib.sha256(
        hashlib.sha256(prevout_bytes + script_bytes + msg_hash).digest()
    ).hexdigest()


@runtime_checkable
class FalsifierRunner(Protocol):
    """Protocolo plugável para executores de falsificadores com evidências externas."""

    def supports(
        self,
        mitigation_name: str,
        assumption_name: str,
        falsifier_name: str,
    ) -> bool:
        """Retorna True se o executor possui fixture/evidência para este falsificador."""
        ...

    def run(
        self,
        mitigation_name: str,
        assumption_name: str,
        falsifier_name: str,
    ) -> bool:
        """Executa verificação empírica offline sobre a evidência externa."""
        ...


class FixtureFalsifierRunner:
    """
    Executor determinístico offline de falsificadores externos sobre fixtures locais.

    Suporta bundles JSON para:
      - `bip322`: `test_vectors` e `signature_proofs`
      - `opentimestamps`: `merkle_proofs` e `op_return_outputs`
      - `privacy`: `commitment_samples` e `timing_batches`
      - `nist_pqc`: `families` e `benchmarks`

    Falha fechado: quando uma seção de fixture está ausente ou vazia, `supports()`
    retorna False e a suposição permanece em `partial` ou `conjecture`.
    """

    def __init__(self, fixtures: Mapping[str, Any]):
        self.fixtures: Dict[str, Any] = dict(fixtures)

    @classmethod
    def from_path(cls, path: Union[str, Path]) -> "FixtureFalsifierRunner":
        target = Path(path)
        if target.is_file():
            data = json.loads(target.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Arquivo de fixtures deve conter um objeto JSON")
            return cls(data)
        if target.is_dir():
            merged: Dict[str, Any] = {}
            for json_file in sorted(target.glob("*.json")):
                content = json.loads(json_file.read_text(encoding="utf-8"))
                if not isinstance(content, dict):
                    raise ValueError(
                        f"Fixture '{json_file.name}' deve conter um objeto JSON"
                    )
                merged[json_file.stem] = content
            return cls(merged)
        raise FileNotFoundError(f"Caminho de fixtures não encontrado: {target}")

    def _section(self, domain: str, key: str) -> Any:
        block = self.fixtures.get(domain)
        if not isinstance(block, Mapping):
            return None
        return block.get(key)

    def supports(
        self,
        mitigation_name: str,
        assumption_name: str,
        falsifier_name: str,
    ) -> bool:
        lookup = {
            ("PACTs", "bip322_signing", "bip322_test_vector"): ("bip322", "test_vectors"),
            ("PACTs", "bip322_signing", "signature_verification"): ("bip322", "signature_proofs"),
            ("PACTs", "opentimestamps_anchoring", "opentimestamps_merkle_proof"): ("opentimestamps", "merkle_proofs"),
            ("PACTs", "opentimestamps_anchoring", "op_return_scan"): ("opentimestamps", "op_return_outputs"),
            ("PACTs", "privacy_preservation", "correlation_analysis"): ("privacy", "commitment_samples"),
            ("PACTs", "privacy_preservation", "timing_analysis"): ("privacy", "timing_batches"),
            ("Quantum-Agile", "multiple_pqc_families", "nist_pqc_standards"): ("nist_pqc", "families"),
            ("Quantum-Agile", "signature_size_overhead", "signature_size_measurement"): ("nist_pqc", "benchmarks"),
        }
        loc = lookup.get((mitigation_name, assumption_name, falsifier_name))
        if loc is None:
            return False
        data = self._section(*loc)
        if isinstance(data, list):
            return len(data) > 0
        if isinstance(data, Mapping):
            return len(data) > 0
        return False

    def run(
        self,
        mitigation_name: str,
        assumption_name: str,
        falsifier_name: str,
    ) -> bool:
        dispatch = {
            ("PACTs", "bip322_signing", "bip322_test_vector"): self._verify_bip322_vectors,
            ("PACTs", "bip322_signing", "signature_verification"): self._verify_bip322_signatures,
            ("PACTs", "opentimestamps_anchoring", "opentimestamps_merkle_proof"): self._verify_ots_merkle_proofs,
            ("PACTs", "opentimestamps_anchoring", "op_return_scan"): self._verify_op_return_outputs,
            ("PACTs", "privacy_preservation", "correlation_analysis"): self._verify_privacy_correlation,
            ("PACTs", "privacy_preservation", "timing_analysis"): self._verify_privacy_timing,
            ("Quantum-Agile", "multiple_pqc_families", "nist_pqc_standards"): self._verify_nist_pqc_families,
            ("Quantum-Agile", "signature_size_overhead", "signature_size_measurement"): self._verify_pqc_benchmarks,
        }
        handler = dispatch.get((mitigation_name, assumption_name, falsifier_name))
        if handler is None:
            return False
        return handler()

    def _verify_bip322_vectors(self) -> bool:
        vectors = self._section("bip322", "test_vectors")
        if not isinstance(vectors, list) or not vectors:
            return False
        for entry in vectors:
            if not isinstance(entry, Mapping):
                return False
            msg = entry.get("message")
            expected = entry.get("expected_tagged_hash")
            if not isinstance(msg, str) or not isinstance(expected, str) or len(expected) != 64:
                return False
            if not hmac.compare_digest(bip322_tagged_hash(msg), expected.lower()):
                return False
        return True

    def _verify_bip322_signatures(self) -> bool:
        proofs = self._section("bip322", "signature_proofs")
        if not isinstance(proofs, list) or not proofs:
            return False
        for proof in proofs:
            if not isinstance(proof, Mapping):
                return False
            message = proof.get("message")
            script_pubkey_hex = proof.get("script_pubkey_hex")
            prevout_txid = proof.get("prevout_txid")
            prevout_vout = proof.get("prevout_vout")
            to_spend_txid = proof.get("to_spend_txid")
            pk_hex = proof.get("public_key_hex")
            sig_hex = proof.get("signature_hex")

            if not isinstance(message, str) or not isinstance(script_pubkey_hex, str) or not script_pubkey_hex:
                return False
            if prevout_txid != "00" * 32 or prevout_vout != 0xFFFFFFFF:
                return False
            if not isinstance(to_spend_txid, str) or not isinstance(pk_hex, str) or not isinstance(sig_hex, str):
                return False
            try:
                expected_txid = compute_bip322_to_spend_txid(
                    message=message,
                    script_pubkey_hex=script_pubkey_hex,
                    prevout_txid=prevout_txid,
                    prevout_vout=prevout_vout,
                )
                pk = bytes.fromhex(pk_hex)
                sig = bytes.fromhex(sig_hex)
                txid_bytes = bytes.fromhex(to_spend_txid)
            except ValueError:
                return False
            if not hmac.compare_digest(expected_txid, to_spend_txid.lower()):
                return False
            if not _native.verify_ed25519(pk, txid_bytes, sig, [pk]):
                return False
        return True

    def _verify_ots_merkle_proofs(self) -> bool:
        proofs = self._section("opentimestamps", "merkle_proofs")
        if not isinstance(proofs, list) or not proofs:
            return False
        for proof in proofs:
            if not isinstance(proof, Mapping):
                return False
            commitment_hex = proof.get("commitment_hex")
            expected_root_hex = proof.get("expected_merkle_root_hex")
            path = proof.get("merkle_path")
            block_height = proof.get("block_height")
            if (
                not isinstance(commitment_hex, str)
                or not isinstance(expected_root_hex, str)
                or not isinstance(path, list)
                or not path
                or not isinstance(block_height, int)
                or isinstance(block_height, bool)
                or block_height <= 0
            ):
                return False
            try:
                current = bytes.fromhex(commitment_hex)
                expected_root = bytes.fromhex(expected_root_hex)
            except ValueError:
                return False
            if len(current) != 32 or len(expected_root) != 32:
                return False
            for step in path:
                if not isinstance(step, Mapping):
                    return False
                pos = step.get("position")
                sibling_hex = step.get("hash_hex")
                if pos not in ("left", "right") or not isinstance(sibling_hex, str):
                    return False
                try:
                    sibling = bytes.fromhex(sibling_hex)
                except ValueError:
                    return False
                if len(sibling) != 32:
                    return False
                if pos == "left":
                    current = hashlib.sha256(sibling + current).digest()
                else:
                    current = hashlib.sha256(current + sibling).digest()
            if not hmac.compare_digest(current, expected_root):
                return False
        return True

    def _verify_op_return_outputs(self) -> bool:
        outputs = self._section("opentimestamps", "op_return_outputs")
        if not isinstance(outputs, list) or not outputs:
            return False
        for out in outputs:
            if not isinstance(out, Mapping):
                return False
            script_hex = out.get("script_pubkey_hex")
            expected_hex = out.get("expected_commitment_hex")
            max_bytes = out.get("max_standard_bytes", _MAX_STANDARD_OP_RETURN_BYTES)
            if (
                not isinstance(script_hex, str)
                or not isinstance(expected_hex, str)
                or not isinstance(max_bytes, int)
                or isinstance(max_bytes, bool)
                or max_bytes <= 0
            ):
                return False
            try:
                script = bytes.fromhex(script_hex)
                expected_commitment = bytes.fromhex(expected_hex)
            except ValueError:
                return False
            if len(expected_commitment) != 32:
                return False
            if len(script) < 34 or len(script) > min(max_bytes, _MAX_STANDARD_OP_RETURN_BYTES):
                return False
            if script[0] != _OP_RETURN_OPCODE or script[1] != 32:
                return False
            if not hmac.compare_digest(script[2:34], expected_commitment):
                return False
        return True

    def _verify_privacy_correlation(self) -> bool:
        samples = self._section("privacy", "commitment_samples")
        if not isinstance(samples, list) or len(samples) < 2:
            return False
        seen_salts = set()
        seen_commitments = set()
        for sample in samples:
            if not isinstance(sample, Mapping):
                return False
            address = sample.get("address")
            salt_hex = sample.get("salt_hex")
            commitment_hex = sample.get("commitment_hex")
            if (
                not isinstance(address, str)
                or not address
                or not isinstance(salt_hex, str)
                or not isinstance(commitment_hex, str)
            ):
                return False
            try:
                salt = bytes.fromhex(salt_hex)
                commitment = bytes.fromhex(commitment_hex)
            except ValueError:
                return False
            if len(salt) < 32 or len(commitment) != 32:
                return False
            expected = hashlib.sha256(address.encode("utf-8") + salt).digest()
            if not hmac.compare_digest(expected, commitment):
                return False
            if salt in seen_salts or commitment in seen_commitments:
                return False
            seen_salts.add(salt)
            seen_commitments.add(commitment)
        return True

    def _verify_privacy_timing(self) -> bool:
        batches = self._section("privacy", "timing_batches")
        if not isinstance(batches, list) or not batches:
            return False
        for batch in batches:
            if not isinstance(batch, Mapping):
                return False
            window = batch.get("window_seconds")
            count = batch.get("commitments_in_batch")
            if (
                not isinstance(window, int)
                or isinstance(window, bool)
                or window <= 0
                or not isinstance(count, int)
                or isinstance(count, bool)
                or count < 2
            ):
                return False
        return True

    def _verify_nist_pqc_families(self) -> bool:
        families = self._section("nist_pqc", "families")
        if not isinstance(families, list) or not families:
            return False
        distinct_families = set()
        for entry in families:
            if not isinstance(entry, Mapping):
                return False
            family = entry.get("family")
            algorithm = entry.get("algorithm")
            standard = entry.get("standard")
            pk_bytes = entry.get("public_key_bytes")
            sig_bytes = entry.get("signature_bytes")
            if (
                not isinstance(family, str)
                or not family.strip()
                or not isinstance(algorithm, str)
                or not algorithm.strip()
                or not isinstance(standard, str)
                or not standard.strip()
                or not isinstance(pk_bytes, int)
                or isinstance(pk_bytes, bool)
                or pk_bytes <= 0
                or not isinstance(sig_bytes, int)
                or isinstance(sig_bytes, bool)
                or sig_bytes <= 0
            ):
                return False
            if algorithm.upper() == "ML-DSA-65":
                if pk_bytes != _MLDSA65_PK_LEN or sig_bytes != _MLDSA65_SIG_LEN:
                    return False
            distinct_families.add(family.strip().lower())
        return len(distinct_families) >= 3

    def _verify_pqc_benchmarks(self) -> bool:
        benchmarks = self._section("nist_pqc", "benchmarks")
        if not isinstance(benchmarks, Mapping):
            return False
        ecdsa_bytes = benchmarks.get("ecdsa_signature_bytes")
        measurements = benchmarks.get("measurements")
        if (
            not isinstance(ecdsa_bytes, int)
            or isinstance(ecdsa_bytes, bool)
            or ecdsa_bytes <= 0
            or not isinstance(measurements, list)
            or not measurements
        ):
            return False
        for item in measurements:
            if not isinstance(item, Mapping):
                return False
            sig_bytes = item.get("signature_bytes")
            sign_ms = item.get("sign_ms")
            verify_ms = item.get("verify_ms")
            if (
                not isinstance(sig_bytes, int)
                or isinstance(sig_bytes, bool)
                or sig_bytes <= 0
                or not isinstance(sign_ms, (int, float))
                or isinstance(sign_ms, bool)
                or sign_ms <= 0
                or not isinstance(verify_ms, (int, float))
                or isinstance(verify_ms, bool)
                or verify_ms <= 0
            ):
                return False
            ratio = sig_bytes / ecdsa_bytes
            if not (10.0 <= ratio <= 125.0):
                return False
        return True


def register_mitigation_falsifiers(
    mitigation: Mitigation,
    verifier: Optional[AssumptionVerifier] = None,
    prefix: str = "",
    runner: Optional[FalsifierRunner] = None,
) -> AssumptionVerifier:
    """
    Registra as suposições e falsificadores executáveis de uma mitigação.

    Falsificadores que dependem de evidência empírica externa (BIP-322,
    OpenTimestamps, privacidade, benchmarks NIST PQC) só são registrados quando
    um `FalsifierRunner` compatível fornece fixtures locais determinísticos;
    caso contrário, falham fechado mantendo a suposição em `partial` ou `conjecture`.
    """
    v = verifier if verifier is not None else AssumptionVerifier()

    def _key(name: str) -> str:
        return f"{prefix}{name}" if prefix else name

    assumptions_by_name = {a.name: a for a in mitigation.assumptions}
    registered_local: set[tuple[str, str]] = set()
    for assumption in mitigation.assumptions:
        v.declare_assumption(_key(assumption.name), assumption.falsifiers)

    if mitigation.name == "Hourglass V2":
        p2pk_count = assumptions_by_name.get("p2pk_address_count")
        total_p2pk = assumptions_by_name.get("total_p2pk_btc")
        if p2pk_count is not None:
            # chain_analysis_p2pk_census requer evidência externa -> PARTIAL sem fixture.
            v.register(Falsifier(
                name="p2pk_rate_math_check",
                assumption=_key("p2pk_address_count"),
                fn=lambda: (
                    p2pk_count.value is not None
                    and p2pk_count.value > 0
                    and total_p2pk is not None
                    and total_p2pk.value is not None
                    and abs((p2pk_count.value * 50.0) - total_p2pk.value) < 1e-6
                ),
                description="Valida consistência matemática entre 34k endereços P2PK × 50 BTC = 1.7M BTC",
            ))
            registered_local.add(("p2pk_address_count", "p2pk_rate_math_check"))
        if total_p2pk is not None:
            # utxo_set_scan e script_type_census requerem evidência externa -> PARTIAL sem fixture.
            v.register(Falsifier(
                name="p2pk_total_consistency",
                assumption=_key("total_p2pk_btc"),
                fn=lambda: (
                    total_p2pk.value is not None
                    and 0 < total_p2pk.value <= ExposureModel().structural_btc
                ),
                description="Valida que 1.7M BTC em P2PK não excede a exposição estrutural total",
            ))
            registered_local.add(("total_p2pk_btc", "p2pk_total_consistency"))
        if "no_confiscation" in assumptions_by_name:
            v.register(Falsifier(
                name="consensus_rule_inspection",
                assumption=_key("no_confiscation"),
                fn=lambda: (
                    mitigation.coercion
                    not in (CoercionLevel.HIGH, CoercionLevel.CONFISCATORY)
                ),
                description="Verifica que o perfil de coerção não é confiscatório nem congelamento",
            ))
            registered_local.add(("no_confiscation", "consensus_rule_inspection"))

    if runner is not None:
        for assumption in mitigation.assumptions:
            for falsifier_name in assumption.falsifiers:
                if (assumption.name, falsifier_name) in registered_local:
                    continue
                if runner.supports(mitigation.name, assumption.name, falsifier_name):
                    v.register(Falsifier(
                        name=falsifier_name,
                        assumption=_key(assumption.name),
                        fn=(
                            lambda m=mitigation.name, a=assumption.name, f=falsifier_name:
                            runner.run(m, a, f)
                        ),
                        description=(
                            f"Falsificador externo ({falsifier_name}) para "
                            f"{mitigation.name}.{assumption.name}"
                        ),
                    ))

    return v


def verify_mitigation(
    mitigation: Mitigation,
    runner: Optional[FalsifierRunner] = None,
) -> AssumptionVerifier:
    """Executa falsificadores da mitigação e atualiza o estado de cada suposição."""
    v = register_mitigation_falsifiers(mitigation, runner=runner)
    v.run_all()
    for assumption in mitigation.assumptions:
        assumption.status = v.status(assumption.name)
    return v


# =====================================================================
# PACTs — Provable Address-Control Timestamps
# =====================================================================

def make_pacts(runner: Optional[FalsifierRunner] = None) -> Mitigation:
    """
    PACTs: camada voluntária para preservar opção de resgate.

    Mecanismo (Paradigm, Maio 2026):
      1. Detentor gera um salt secreto de 256 bits.
      2. Assina uma mensagem BIP-322 provando controle do scriptPubKey.
      3. Anchora o hash do compromisso via OpenTimestamps (OP_RETURN).
      4. Se o Bitcoin implementar um sunset soft fork, submete uma
         STARK proof para resgatar sem revelar chave, endereço ou data.

    Custo: zero. Fork: nenhum. Coerção: nenhuma.
    """
    mitigation = Mitigation(
        name="PACTs",
        description=(
            "Timestamp de prova de controle de endereço antes da ameaça "
            "quântica. Resgate futuro via STARK proof sem revelar chave."
        ),
        status=MitigationStatus.PROPOSED,
        coercion=CoercionLevel.NONE,
        requires_fork=False,
        assumptions=[
            Assumption(
                name="stark_verification_support",
                claim="O Bitcoin implementará suporte a verificação STARK",
                value=None,
                unit="",
                falsifiers=[],
                source="Requer consenso comunitário futuro",
            ),
            Assumption(
                name="bip322_signing",
                claim="BIP-322 permite assinar prova de controle sem mover fundos",
                value=None,
                unit="",
                falsifiers=["bip322_test_vector", "signature_verification"],
                source="BIP-322 é um standard adoptado",
            ),
            Assumption(
                name="opentimestamps_anchoring",
                claim="OpenTimestamps ancora hashes em OP_RETURN sem revelar conteúdo",
                value=None,
                unit="",
                falsifiers=["opentimestamps_merkle_proof", "op_return_scan"],
                source="OpenTimestamps é um serviço trustless em produção",
            ),
            Assumption(
                name="privacy_preservation",
                claim="O compromisso não revela endereço, montante ou timestamp",
                value=None,
                unit="",
                falsifiers=["correlation_analysis", "timing_analysis"],
                source="Requer análise de privacidade formal",
            ),
        ],
        references=[
            "Paradigm (Maio 2026): PACTs proposal",
            "BIP-322: Generic Signed Message Format",
        ],
    )
    verify_mitigation(mitigation, runner=runner)
    return mitigation


# =====================================================================
# Hourglass V2 — restrição de taxa P2PK
# =====================================================================

def make_hourglass_v2(runner: Optional[FalsifierRunner] = None) -> Mitigation:
    """
    Hourglass V2: 1 P2PK spend por bloco (~144 BTC/dia).

    Mecanismo (BIP-360, Hunter Beast):
      - Cada bloco pode incluir no máximo 1 P2PK output como input.
      - Nenhum P2PK output pode ser criado para endereços não gastos.
      - Nenhum P2PK output pode ser criado a partir de outros output types.

    Efeito: 1.7M BTC em P2PK levam ~32 anos a mover, em vez de horas.
    Não confisca, não queima. Cria um mercado de taxas para P2PK spends.

    Requer soft fork.
    """
    mitigation = Mitigation(
        name="Hourglass V2",
        description=(
            "Restrição de consenso: 1 P2PK spend por bloco (~144 BTC/dia). "
            "Impede dump de 300k BTC num único bloco sem confiscar fundos."
        ),
        status=MitigationStatus.PROPOSED,
        coercion=CoercionLevel.MILD,
        requires_fork=True,
        assumptions=[
            Assumption(
                name="p2pk_address_count",
                claim="Existem ~34.000 endereços P2PK com média de 50 BTC",
                value=34_000,
                unit="endereços",
                falsifiers=["p2pk_rate_math_check", "chain_analysis_p2pk_census"],
                source="BIP-360 draft",
            ),
            Assumption(
                name="total_p2pk_btc",
                claim="1.7M BTC em endereços P2PK vulneráveis",
                value=1_700_000,
                unit="BTC",
                falsifiers=["p2pk_total_consistency", "utxo_set_scan", "script_type_census"],
                source="BIP-360, Coinbase Advisory Council",
            ),
            Assumption(
                name="no_confiscation",
                claim="A restrição não confisca nem queima fundos",
                value=None,
                unit="",
                falsifiers=["consensus_rule_inspection"],
                source="A regra limita taxa, não propriedade",
            ),
            Assumption(
                name="fee_market_emerges",
                claim="Múltiplos atacantes competem por slots, criando fee market",
                value=None,
                unit="",
                falsifiers=[],
                source="Game theory: requer análise multi-agente",
            ),
            Assumption(
                name="soft_fork_consensus",
                claim="A comunidade Bitcoin aceitará o soft fork",
                value=None,
                unit="",
                falsifiers=[],
                source="Governança descentralizada, sem prazo",
            ),
        ],
        references=[
            "BIP-360: Hourglass spending rules",
            "Hunter Beast (Março 2026): Hourglass V2 proposal",
        ],
    )
    verify_mitigation(mitigation, runner=runner)
    return mitigation


# =====================================================================
# Quantum-Agile — arquitectura de escolha
# =====================================================================

def make_quantum_agile(runner: Optional[FalsifierRunner] = None) -> Mitigation:
    """
    Quantum-Agile: múltiplas famílias PQC, múltiplos parameter sets.

    Mecanismo (Zenodo, Maio 2026):
      - O protocolo suporta N famílias de assinaturas pós-quânticas.
      - O utilizador escolhe o perfil de segurança proporcional ao valor.
      - Cold storage de alto valor: múltiplas assinaturas heterogéneas.
      - Wallets de alta frequência: opções de menor custo.

    Objectivo: evitar monocultura algorítmica. Se uma família PQC for
    quebrada no futuro, as outras sobrevivem.

    Não requer fork único — requer framework de verificação extensível.
    """
    mitigation = Mitigation(
        name="Quantum-Agile",
        description=(
            "Arquitectura de escolha: múltiplas famílias PQC, múltiplos "
            "parameter sets. Evita monocultura algorítmica."
        ),
        status=MitigationStatus.PROPOSED,
        coercion=CoercionLevel.NONE,
        requires_fork=True,  # requer soft fork para o framework
        assumptions=[
            Assumption(
                name="multiple_pqc_families",
                claim="Existem ≥3 famílias PQC maduras (hash-based, lattice, code-based)",
                value=3,
                unit="famílias",
                falsifiers=["nist_pqc_standards"],
                source="NIST PQC: SLH-DSA, ML-DSA, FN-DSA",
            ),
            Assumption(
                name="signature_size_overhead",
                claim="Assinaturas PQC são 10–120× maiores que ECDSA",
                value=None,
                unit="",
                falsifiers=["signature_size_measurement"],
                source="NIST PQC standard sizes",
            ),
            Assumption(
                name="block_space_impact",
                claim="Assinaturas maiores não sobrecarregam o espaço de blocos",
                value=None,
                unit="",
                falsifiers=["block_space_simulation"],
                source="Requer modelação de taxas e throughput",
            ),
            Assumption(
                name="user_choice_framework",
                claim="O protocolo pode suportar escolha de perfil sem fork por algoritmo",
                value=None,
                unit="",
                falsifiers=[],
                source="Requer extensão do script system",
            ),
        ],
        references=[
            "Zenodo (Maio 2026): Quantum-Agile Bitcoin",
            "NIST PQC: SLH-DSA, ML-DSA, FN-DSA",
        ],
    )
    verify_mitigation(mitigation, runner=runner)
    return mitigation


# =====================================================================
# Catálogo
# =====================================================================

def all_mitigations(runner: Optional[FalsifierRunner] = None) -> Dict[str, Mitigation]:
    return {
        "pacts": make_pacts(runner=runner),
        "hourglass_v2": make_hourglass_v2(runner=runner),
        "quantum_agile": make_quantum_agile(runner=runner),
    }


def adoptable_mitigations(runner: Optional[FalsifierRunner] = None) -> Dict[str, Mitigation]:
    """Mitigações cujas suposições críticas estão todas verificadas."""
    return {
        name: m for name, m in all_mitigations(runner=runner).items()
        if m.adoptable
    }


def mitigation_report(runner: Optional[FalsifierRunner] = None) -> dict:
    return {
        name: m.report()
        for name, m in all_mitigations(runner=runner).items()
    }
