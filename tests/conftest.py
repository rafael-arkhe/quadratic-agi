"""Guarda anti-skip fail-closed para execuções de pytest nos gates de CI.

Ativado por `--fail-on-skip` ou pela variável de ambiente `ARKHE_FAIL_ON_SKIP=1`.
Quando ativo, converte qualquer sessão com `skipped > 0` em código de saída `1`
(`pytest.ExitCode.TESTS_FAILED`) no hook `pytest_sessionfinish`.

Nota de isolamento de TCB: este módulo importa apenas biblioteca padrão e `pytest`,
sem carregar `agi_core` ou `arkhe_runtime`.
"""

from __future__ import annotations

import os
import sys
from typing import Any

import pytest

_ENV_VAR_NAME = "ARKHE_FAIL_ON_SKIP"
_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})


class _SkipCounterPlugin:
    """Contabiliza skips reais de execução e coleta (excluindo `xfail`)."""

    def __init__(self) -> None:
        self.skipped_count = 0

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.skipped and not hasattr(report, "wasxfail"):
            self.skipped_count += 1

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        if report.skipped:
            self.skipped_count += 1


_SKIP_COUNTER_KEY = pytest.StashKey[_SkipCounterPlugin]()
_FAIL_MESSAGE_KEY = pytest.StashKey[str | None]()


def _is_fail_on_skip_enabled(config: pytest.Config) -> bool:
    if bool(config.getoption("--fail-on-skip", default=False)):
        return True
    raw_env = os.environ.get(_ENV_VAR_NAME, "").strip().lower()
    return raw_env in _TRUTHY_ENV_VALUES


def pytest_addoption(parser: pytest.Parser) -> None:
    """Registra a opção `--fail-on-skip` na CLI do pytest."""
    parser.addoption(
        "--fail-on-skip",
        action="store_true",
        default=False,
        help=(
            "Falha com código de saída 1 (fail-closed) se qualquer teste for pulado "
            "(também ativável via variável de ambiente ARKHE_FAIL_ON_SKIP=1)."
        ),
    )


def pytest_configure(config: pytest.Config) -> None:
    """Inicializa o contador de skips da sessão."""
    counter = _SkipCounterPlugin()
    config.stash[_SKIP_COUNTER_KEY] = counter
    config.stash[_FAIL_MESSAGE_KEY] = None
    config.pluginmanager.register(counter, name="arkhe_fail_on_skip_counter")


def pytest_unconfigure(config: pytest.Config) -> None:
    """Remove o plugin interno ao encerrar a sessão."""
    counter = config.stash.get(_SKIP_COUNTER_KEY, None)
    if counter is not None and config.pluginmanager.is_registered(counter):
        config.pluginmanager.unregister(counter)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int | pytest.ExitCode) -> None:
    """Converte `skipped > 0` em código de saída `1` quando o guarda anti-skip está ativo."""
    del exitstatus  # Avalia `session.exitstatus`, que é a fonte autoritativa para o pytest.
    if not _is_fail_on_skip_enabled(session.config):
        return

    terminalreporter: Any = session.config.pluginmanager.get_plugin("terminalreporter")
    terminal_skipped = (
        len(terminalreporter.stats.get("skipped", [])) if terminalreporter is not None else 0
    )
    counter = session.config.stash.get(_SKIP_COUNTER_KEY, None)
    counter_skipped = counter.skipped_count if counter is not None else 0
    skipped_count = max(terminal_skipped, counter_skipped)

    if skipped_count > 0:
        message = (
            f"FAIL_CLOSED: {skipped_count} teste(s) pulado(s) com guarda anti-skip ativa "
            f"(--fail-on-skip / {_ENV_VAR_NAME}=1)."
        )
        session.config.stash[_FAIL_MESSAGE_KEY] = message
        if session.exitstatus == pytest.ExitCode.OK:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
        if terminalreporter is None:
            print(message, file=sys.stderr)


def pytest_terminal_summary(
    terminalreporter: Any,
    exitstatus: int | pytest.ExitCode,
    config: pytest.Config,
) -> None:
    """Exibe no resumo do pytest o motivo da falha fail-closed por skip."""
    del exitstatus
    message = config.stash.get(_FAIL_MESSAGE_KEY, None)
    if message:
        terminalreporter.write_sep("=", "Guarda Anti-Skip (fail-closed)", red=True, bold=True)
        terminalreporter.write_line(message, red=True, bold=True)
