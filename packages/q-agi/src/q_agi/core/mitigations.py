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
from typing import Dict, List, Optional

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
# Falsificadores locais executáveis para mitigações
# =====================================================================

_BIP322_TAG = b"BIP0322-signed-message"
_BIP322_VECTORS = {
    "": "c90c269c4f8fcbe6880f72a721ddfbf1914268a794cbb21cfafee13770ae19f1",
    "Hello World": "f0eb03b1a75ac6d9847f55c624a99169b5dccba2a31f5b23bea77ba270de0a7a",
}


def _bip322_tagged_hash(message: str) -> str:
    tag_hash = hashlib.sha256(_BIP322_TAG).digest()
    return hashlib.sha256(tag_hash + tag_hash + message.encode("utf-8")).hexdigest()


def _verify_bip322_test_vector() -> bool:
    return all(
        _bip322_tagged_hash(msg) == expected
        for msg, expected in _BIP322_VECTORS.items()
    )


def register_mitigation_falsifiers(
    mitigation: Mitigation,
    verifier: Optional[AssumptionVerifier] = None,
    prefix: str = "",
) -> AssumptionVerifier:
    """Registra as suposições e falsificadores executáveis de uma mitigação."""
    v = verifier if verifier is not None else AssumptionVerifier()

    def _key(name: str) -> str:
        return f"{prefix}{name}" if prefix else name

    assumptions_by_name = {a.name: a for a in mitigation.assumptions}
    for assumption in mitigation.assumptions:
        v.declare_assumption(_key(assumption.name), assumption.falsifiers)

    if mitigation.name == "PACTs":
        if "bip322_signing" in assumptions_by_name:
            # Apenas o vetor de teste oficial BIP-322 é verificável localmente;
            # signature_verification exige verificação real de assinatura -> PARTIAL.
            v.register(Falsifier(
                name="bip322_test_vector",
                assumption=_key("bip322_signing"),
                fn=_verify_bip322_test_vector,
                description="Valida vetores de teste oficiais de tagged hash BIP-322",
            ))
        # opentimestamps_anchoring e privacy_preservation exigem verificação externa
        # (prova on-chain e análise formal de privacidade) -> permanecem CONJECTURE.

    elif mitigation.name == "Hourglass V2":
        p2pk_count = assumptions_by_name.get("p2pk_address_count")
        total_p2pk = assumptions_by_name.get("total_p2pk_btc")
        if p2pk_count is not None:
            # chain_analysis_p2pk_census requer varredura externa da blockchain -> PARTIAL.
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
        if total_p2pk is not None:
            # utxo_set_scan e script_type_census requerem nó Bitcoin completo -> PARTIAL.
            v.register(Falsifier(
                name="p2pk_total_consistency",
                assumption=_key("total_p2pk_btc"),
                fn=lambda: (
                    total_p2pk.value is not None
                    and 0 < total_p2pk.value <= ExposureModel().structural_btc
                ),
                description="Valida que 1.7M BTC em P2PK não excede a exposição estrutural total",
            ))
        # no_confiscation exige inspeção formal das regras de consenso -> CONJECTURE.

    elif mitigation.name == "Quantum-Agile":
        # multiple_pqc_families, signature_size_overhead, block_space_impact e
        # user_choice_framework exigem medição/verificação externa -> permanecem CONJECTURE.
        pass

    return v


def verify_mitigation(mitigation: Mitigation) -> AssumptionVerifier:
    """Executa falsificadores da mitigação e actualiza o estado de cada suposição."""
    v = register_mitigation_falsifiers(mitigation)
    v.run_all()
    for assumption in mitigation.assumptions:
        assumption.status = v.status(assumption.name)
    return v


# =====================================================================
# PACTs — Provable Address-Control Timestamps
# =====================================================================

def make_pacts() -> Mitigation:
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
    verify_mitigation(mitigation)
    return mitigation


# =====================================================================
# Hourglass V2 — restrição de taxa P2PK
# =====================================================================

def make_hourglass_v2() -> Mitigation:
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
    verify_mitigation(mitigation)
    return mitigation


# =====================================================================
# Quantum-Agile — arquitectura de escolha
# =====================================================================

def make_quantum_agile() -> Mitigation:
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
    verify_mitigation(mitigation)
    return mitigation


# =====================================================================
# Catálogo
# =====================================================================

def all_mitigations() -> Dict[str, Mitigation]:
    return {
        "pacts": make_pacts(),
        "hourglass_v2": make_hourglass_v2(),
        "quantum_agile": make_quantum_agile(),
    }


def adoptable_mitigations() -> Dict[str, Mitigation]:
    """Mitigações cujas suposições críticas estão todas verificadas."""
    return {
        name: m for name, m in all_mitigations().items()
        if m.adoptable
    }


def mitigation_report() -> dict:
    return {
        name: m.report()
        for name, m in all_mitigations().items()
    }
