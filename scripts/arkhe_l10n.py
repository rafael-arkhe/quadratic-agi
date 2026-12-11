"""Carregador JSON leve de localização para scripts Python do Arkhe.

Precedência de resolução de idioma:
  1. ARKHE_LANG
  2. LANG
  3. Fallback determinístico para pt-BR
"""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

LOCALES_DIR = Path(__file__).resolve().parent.parent / "locales"
DEFAULT_LOCALE = "pt-BR"


@lru_cache(maxsize=4)
def _load_catalog(locale: str) -> dict[str, str]:
    path = LOCALES_DIR / f"{locale}.json"
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def normalize_locale_tag(raw: str | None) -> str | None:
    if not raw:
        return None
    trimmed = raw.strip()
    if not trimmed:
        return None
    base = trimmed.split(".", 1)[0].split("@", 1)[0].strip().replace("_", "-").lower()
    if not base or base in {"c", "posix"}:
        return None
    if base == "en" or base.startswith("en-"):
        return "en-US"
    if base == "pt" or base.startswith("pt-"):
        return "pt-BR"
    return None


def resolve_locale(
    arkhe_lang: str | None = None,
    lang: str | None = None,
) -> str:
    env_arkhe = os.environ.get("ARKHE_LANG") if arkhe_lang is None else arkhe_lang
    env_lang = os.environ.get("LANG") if lang is None else lang
    return (
        normalize_locale_tag(env_arkhe)
        or normalize_locale_tag(env_lang)
        or DEFAULT_LOCALE
    )


def t(key: str, locale: str | None = None) -> str:
    active = locale or resolve_locale()
    catalog = _load_catalog(active)
    if key in catalog:
        return catalog[key]
    fallback = _load_catalog(DEFAULT_LOCALE)
    return fallback.get(key, key)


def t_fmt(key: str, locale: str | None = None, **kwargs: Any) -> str:
    template = t(key, locale=locale)
    for name, value in kwargs.items():
        template = template.replace(f"{{{name}}}", str(value))
    return template
