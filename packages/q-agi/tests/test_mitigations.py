"""
Testes das mitigações.

Cada mitigação é verificada nos três eixos:
  1. Estado epistémico das suposições.
  2. Nível de coerção.
  3. Adoptabilidade (só True se todas as críticas estão verificadas).
"""
import pytest
from q_agi.core.mitigations import (
    make_pacts, make_hourglass_v2, make_quantum_agile,
    all_mitigations, adoptable_mitigations, mitigation_report,
    CoercionLevel, MitigationStatus,
)


# ---------------------------------------------------------------------
# PACTs
# ---------------------------------------------------------------------

def test_pacts_no_coercion():
    m = make_pacts()
    assert m.coercion == CoercionLevel.NONE
    assert m.requires_fork is False


def test_pacts_not_adoptable_without_stark():
    m = make_pacts()
    # stark_verification_support é conjecture
    assert m.adoptable is False
    critical = [a.name for a in m.critical_assumptions()]
    assert "stark_verification_support" in critical


def test_pacts_bip322_partial():
    m = make_pacts()
    a = next(a for a in m.assumptions if a.name == "bip322_signing")
    assert a.status == "partial"


def test_pacts_opentimestamps_and_privacy_conjecture():
    m = make_pacts()
    ots = next(a for a in m.assumptions if a.name == "opentimestamps_anchoring")
    assert ots.status == "conjecture"
    privacy = next(a for a in m.assumptions if a.name == "privacy_preservation")
    assert privacy.status == "conjecture"
    assert len(privacy.falsifiers) > 0


# ---------------------------------------------------------------------
# Hourglass V2
# ---------------------------------------------------------------------

def test_hourglass_mild_coercion():
    m = make_hourglass_v2()
    assert m.coercion == CoercionLevel.MILD
    assert m.requires_fork is True


def test_hourglass_not_adoptable():
    m = make_hourglass_v2()
    # soft_fork_consensus e fee_market_emerges são conjecture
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


# ---------------------------------------------------------------------
# Quantum-Agile
# ---------------------------------------------------------------------

def test_quantum_agile_no_coercion():
    m = make_quantum_agile()
    assert m.coercion == CoercionLevel.NONE


def test_quantum_agile_not_adoptable():
    m = make_quantum_agile()
    # block_space_impact e user_choice_framework são conjecture
    assert m.adoptable is False


def test_quantum_agile_pqc_assumptions_conjecture():
    m = make_quantum_agile()
    families = next(a for a in m.assumptions
                    if a.name == "multiple_pqc_families")
    assert families.status == "conjecture"
    assert families.value == 3
    overhead = next(a for a in m.assumptions
                    if a.name == "signature_size_overhead")
    assert overhead.status == "conjecture"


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
    assert len(adoptable) == 0, (
        "Se alguma mitigação é adoptável, actualizar este teste e "
        "documentar qual."
    )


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
    # Ordem: NONE < MILD < HIGH < CONFISCATORY
    order = [CoercionLevel.NONE, CoercionLevel.MILD,
             CoercionLevel.HIGH, CoercionLevel.CONFISCATORY]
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
