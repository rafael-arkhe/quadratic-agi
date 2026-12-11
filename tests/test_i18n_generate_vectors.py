"""Tests for i18n catalog resolution and structured error codes in generate_vectors.py."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import arkhe_l10n  # noqa: E402
import generate_vectors  # noqa: E402


def test_locale_precedence_arkhe_lang_over_lang_over_pt_br():
    assert arkhe_l10n.resolve_locale("", "") == "pt-BR"
    assert arkhe_l10n.resolve_locale("", "C.UTF-8") == "pt-BR"
    assert arkhe_l10n.resolve_locale("", "en_US.UTF-8") == "en-US"
    assert arkhe_l10n.resolve_locale("pt-BR", "en_US.UTF-8") == "pt-BR"
    assert arkhe_l10n.resolve_locale("en-US", "pt_BR.UTF-8") == "en-US"


def test_cbor_errors_include_structured_codes_and_localize(monkeypatch):
    monkeypatch.delenv("ARKHE_LANG", raising=False)
    monkeypatch.setenv("LANG", "C.UTF-8")
    with pytest.raises(ValueError) as exc_pt:
        generate_vectors.encode_canonical_cbor(3.14)
    assert "CBOR_FLOAT_FORBIDDEN" in str(exc_pt.value)
    assert "ponto flutuante" in str(exc_pt.value)

    monkeypatch.setenv("ARKHE_LANG", "en-US")
    with pytest.raises(ValueError) as exc_en:
        generate_vectors.encode_canonical_cbor(3.14)
    assert "CBOR_FLOAT_FORBIDDEN" in str(exc_en.value)
    assert "Floats are forbidden" in str(exc_en.value)


def test_cli_help_localizes_in_pt_br_and_en_us():
    base_env = {k: v for k, v in os.environ.items() if k not in {"ARKHE_LANG", "LANG"}}
    base_env["LANG"] = "C.UTF-8"

    pt_help = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "generate_vectors.py"), "--help"],
        env=base_env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Gerador determinístico" in pt_help.stdout

    en_env = dict(base_env, ARKHE_LANG="en-US")
    en_help = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "generate_vectors.py"), "--help"],
        env=en_env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Deterministic generator" in en_help.stdout
