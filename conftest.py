import pytest


def pytest_configure(config):
    config.addinivalue_line("markers", "slow: mark test as slow")
    config.addinivalue_line("markers", "very_slow: mark test as very slow")


def pytest_addoption(parser):
    parser.addoption(
        "--run-very-slow",
        action="store_true",
        default=False,
        help="Run very slow tests",
    )


def pytest_collection_modifyitems(config, items):
    if config.getoption("--run-very-slow"):
        return
    skip_very_slow = pytest.mark.skip(reason="need --run-very-slow option to run")
    for item in items:
        if "very_slow" in item.keywords:
            item.add_marker(skip_very_slow)
