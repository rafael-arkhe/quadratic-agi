"""
conftest.py — configuração global do pytest.

Fornece a flag --run-very-slow que controla se os testes muito
lentos (k=5, ~18 min) são executados. Por omissão, são skipped.

Uso:
    pytest                        → fast + slow, very_slow skipped
    pytest --run-very-slow        → tudo, incluindo k=5
    pytest --run-very-slow -m very_slow → apenas k=5
"""

import pytest


def pytest_addoption(parser):
    parser.addoption(
        "--run-very-slow",
        action="store_true",
        default=False,
        help="executa testes very_slow (k=5, ~18 min)",
    )


def pytest_collection_modifyitems(config, items):
    if config.getoption("--run-very-slow"):
        return
    skip = pytest.mark.skip(
        reason="very_slow tests need --run-very-slow (k=5, ~18 min)"
    )
    for item in items:
        if "very_slow" in item.keywords:
            item.add_marker(skip)
