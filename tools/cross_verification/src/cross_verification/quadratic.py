from q_agi.core.verifier import AssumptionVerifier, Falsifier
from quadratic_agi.core.quadratic_audit_v7 import audit


def register_quadratic_falsifiers(
    v: AssumptionVerifier,
):
    """
    Registra falsificadores que tratam os pins do quadratic-agi
    como suposições verificáveis.

    Cada pin é uma afirmação. Cada teste do quadratic-agi é um
    falsificador executável. O q-agi pode correr o conjunto e
    declarar o estado epistémico dos pins.
    """
    v.register(
        Falsifier(
            name="k3_counts_falsifier",
            assumption="quadratic_agi_k3_counts",
            fn=lambda: _check_k3(),
            description="Verifica 1107/33/1074 via audit(3)",
        )
    )
    v.register(
        Falsifier(
            name="k4_escapes_falsifier",
            assumption="quadratic_agi_k4_escapes",
            fn=lambda: _check_k4_escapes(),
            description="Verifica 13256/4512 via audit(4)",
        )
    )
    v.register(
        Falsifier(
            name="bound_violations_falsifier",
            assumption="quadratic_agi_bound_zero",
            fn=lambda: _check_bound(),
            description="Verifica bound_violations == 0 em k=3,4",
        )
    )


def _check_k3():
    r = audit(3, timeout=120, verbose=False)
    if r is None or r.get("timed_out") is not False:
        return False
    return r.get("total") == 1107 and r.get("affine") == 33 and r.get("degree2") == 1074


def _check_k4_escapes():
    r = audit(4, timeout=600, verbose=False)
    if r is None or r.get("timed_out") is not False:
        return False
    return r.get("escapes_coset") == 13256 and r.get("escapes_agl") == 4512


def _check_bound():
    for k, timeout in ((3, 120), (4, 600)):
        r = audit(k, timeout=timeout, verbose=False)
        if r is None or r.get("timed_out") is not False:
            return False
        if "bound_violations" not in r or r["bound_violations"] != 0:
            return False
    return True
