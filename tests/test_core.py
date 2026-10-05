from quadratic_agi.core.quadratic_audit_v4 import (
    is_affine_subspace_or_coset,
    popcount,
    span_of_diffs,
)


def test_popcount():
    assert popcount(0) == 0
    assert popcount(7) == 3


def test_span_of_diffs():
    assert span_of_diffs({0, 1}) == frozenset({0, 1})
    assert span_of_diffs({0, 1, 2, 3}) == frozenset({0, 1, 2, 3})


def test_affine_subspace():
    assert is_affine_subspace_or_coset({0, 1, 2, 3})
    assert not is_affine_subspace_or_coset({0, 1, 2})
