"""Política imutável de verificação e protocolo de provedor de chaves do `quadratic-agi`.

Centraliza as regras fail-closed compartilhadas entre governança (`governance.py`),
atestação ML-DSA-65 (`train/attestation.py`) e evidências RSI BIP-340 (`train/evidence.py`),
separando o perfil padrão estrito de produção (`VerificationPolicy.strict()`) de perfis
explícitos de laboratório não produtivos (`VerificationPolicy.lab()`).
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
import os
from typing import Any, Optional, Protocol, Sequence, runtime_checkable

import blake3

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

DEFAULT_ALLOWED_COGNITIVE_ACTIONS: tuple[str, ...] = (
    "MAINTAIN_STEADY_STATE",
    "OPTIMIZE_CONGESTION",
    "COLLECT_METRICS",
)

DEFAULT_BLOCKED_ANCHORS: tuple[str, ...] = ("CRITICAL_STRESS",)

NON_PRODUCTION_TAG: tuple[str, str] = ("non_production", "true")


class KeyProviderError(ValueError):
    """Erro fail-closed ao resolver ou validar chaves criptográficas."""


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def validate_bip340_secret_key_bytes(secret_key: bytes) -> bytes:
    """Valida que a chave secreta BIP-340 tem 32 bytes e escalar válido em secp256k1."""
    if not isinstance(secret_key, (bytes, bytearray)):
        raise KeyProviderError("Chave secreta BIP-340 deve ser bytes.")
    raw = bytes(secret_key)
    if len(raw) != 32:
        raise KeyProviderError(
            f"Chave secreta BIP-340 deve ter exatamente 32 bytes, obtido {len(raw)}."
        )
    scalar = int.from_bytes(raw, "big")
    if scalar <= 0 or scalar >= SECP256K1_N:
        raise KeyProviderError(
            "Chave secreta BIP-340 fora do intervalo válido do escalar secp256k1 [1, n-1]."
        )
    return raw


def parse_bip340_secret_key_hex(key_hex: str) -> bytes:
    """Converte e valida uma chave secreta BIP-340 em formato hexadecimal (64 caracteres)."""
    if not isinstance(key_hex, str):
        raise KeyProviderError("Chave secreta BIP-340 hexadecimal deve ser string.")
    cleaned = key_hex.strip()
    if len(cleaned) != 64:
        raise KeyProviderError(
            f"Chave secreta BIP-340 hexadecimal deve ter 64 caracteres, obtido {len(cleaned)}."
        )
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise KeyProviderError(f"Chave secreta BIP-340 hexadecimal inválida: {exc}") from exc
    return validate_bip340_secret_key_bytes(raw)


def generate_ephemeral_bip340_secret_key() -> bytes:
    """Gera uma chave secreta BIP-340 efêmera válida via CSPRNG do sistema (`os.urandom`)."""
    while True:
        candidate = os.urandom(32)
        scalar = int.from_bytes(candidate, "big")
        if 1 <= scalar < SECP256K1_N:
            return candidate


def _normalize_str_tuple(values: Sequence[str], field_name: str) -> tuple[str, ...]:
    if isinstance(values, (str, bytes, bytearray)):
        raise ValueError(f"{field_name} deve ser uma sequência de strings, não string isolada.")
    result = tuple(str(v) for v in values)
    if any(not item.strip() for item in result):
        raise ValueError(f"{field_name} não pode conter itens vazios.")
    return result


@dataclass(frozen=True)
class VerificationPolicy:
    """Política imutável de verificação compartilhada pelos módulos do `quadratic-agi`.

    Instanciar `VerificationPolicy()` sem argumentos sempre produz o perfil estrito
    de produção (`VerificationPolicy.strict()`).
    """

    allow_deterministic_fallback: bool = False
    require_non_empty_constraints: bool = True
    allowed_cognitive_actions: tuple[str, ...] = DEFAULT_ALLOWED_COGNITIVE_ACTIONS
    require_all_episodes_passed: bool = True
    require_explicit_trusted_keys: bool = True
    require_evaluator_receipt: bool = True
    blocked_anchors: tuple[str, ...] = DEFAULT_BLOCKED_ANCHORS
    max_prediction_error: float = 0.5
    allow_ephemeral_signing_key: bool = False
    profile_name: str = "strict"
    is_production: bool = True

    def __post_init__(self) -> None:
        normalized_actions = _normalize_str_tuple(
            self.allowed_cognitive_actions, "allowed_cognitive_actions"
        )
        normalized_anchors = _normalize_str_tuple(self.blocked_anchors, "blocked_anchors")
        object.__setattr__(self, "allowed_cognitive_actions", normalized_actions)
        object.__setattr__(self, "blocked_anchors", normalized_anchors)

        if not isinstance(self.profile_name, str) or not self.profile_name.strip():
            raise ValueError("profile_name deve ser uma string não vazia.")
        if (
            isinstance(self.max_prediction_error, bool)
            or not isinstance(self.max_prediction_error, (int, float))
            or not math.isfinite(float(self.max_prediction_error))
            or float(self.max_prediction_error) < 0.0
        ):
            raise ValueError(
                f"max_prediction_error inválido: {self.max_prediction_error!r}"
            )
        object.__setattr__(self, "max_prediction_error", float(self.max_prediction_error))

        if self.is_production and self.allow_ephemeral_signing_key:
            raise ValueError(
                "allow_ephemeral_signing_key=True não é permitido em política de produção."
            )

    @classmethod
    def strict(cls) -> "VerificationPolicy":
        """Retorna o perfil padrão estrito de produção (fail-closed)."""
        return cls()

    @classmethod
    def lab(
        cls,
        *,
        allow_deterministic_fallback: bool = False,
        allow_ephemeral_signing_key: bool = True,
        require_non_empty_constraints: bool = True,
        require_all_episodes_passed: bool = True,
        require_explicit_trusted_keys: bool = True,
        require_evaluator_receipt: bool = True,
        allowed_cognitive_actions: Sequence[str] = DEFAULT_ALLOWED_COGNITIVE_ACTIONS,
        blocked_anchors: Sequence[str] = DEFAULT_BLOCKED_ANCHORS,
        max_prediction_error: float = 0.5,
    ) -> "VerificationPolicy":
        """Retorna um perfil explícito de laboratório não produtivo.

        Artefatos emitidos sob este perfil recebem marcação explícita de modo não
        produtivo e são rejeitados por qualquer portão em modo estrito.
        """
        return cls(
            allow_deterministic_fallback=allow_deterministic_fallback,
            require_non_empty_constraints=require_non_empty_constraints,
            allowed_cognitive_actions=tuple(allowed_cognitive_actions),
            require_all_episodes_passed=require_all_episodes_passed,
            require_explicit_trusted_keys=require_explicit_trusted_keys,
            require_evaluator_receipt=require_evaluator_receipt,
            blocked_anchors=tuple(blocked_anchors),
            max_prediction_error=max_prediction_error,
            allow_ephemeral_signing_key=allow_ephemeral_signing_key,
            profile_name="lab",
            is_production=False,
        )

    def is_action_allowed(self, action: str) -> bool:
        """Indica se a ação cognitiva está na lista de ações permitidas."""
        return action in self.allowed_cognitive_actions

    def is_anchor_blocked(self, anchor: str) -> bool:
        """Indica se a âncora cognitiva está bloqueada pela política."""
        return anchor in self.blocked_anchors

    def canonical_dict(self) -> dict[str, Any]:
        """Representação canônica determinística da política para auditoria."""
        return {
            "allow_deterministic_fallback": self.allow_deterministic_fallback,
            "allow_ephemeral_signing_key": self.allow_ephemeral_signing_key,
            "allowed_cognitive_actions": list(self.allowed_cognitive_actions),
            "blocked_anchors": list(self.blocked_anchors),
            "is_production": self.is_production,
            "max_prediction_error": self.max_prediction_error,
            "profile_name": self.profile_name,
            "require_all_episodes_passed": self.require_all_episodes_passed,
            "require_evaluator_receipt": self.require_evaluator_receipt,
            "require_explicit_trusted_keys": self.require_explicit_trusted_keys,
            "require_non_empty_constraints": self.require_non_empty_constraints,
        }

    def digest(self) -> str:
        """Retorna o resumo BLAKE3 hexadecimal (64 caracteres) da política."""
        return blake3.blake3(_canonical_json_bytes(self.canonical_dict())).hexdigest()


@runtime_checkable
class KeyProvider(Protocol):
    """Protocolo de abstração para chaves confiáveis ML-DSA-65 e assinadores BIP-340."""

    def get_trusted_mldsa65_keys(self) -> tuple[bytes, ...]:
        """Retorna as chaves públicas ML-DSA-65 confiáveis para verificação."""
        ...

    def get_bip340_signing_key(self) -> Optional[bytes]:
        """Retorna a chave secreta BIP-340 (32 bytes) ou None se não configurada."""
        ...


class StaticKeyProvider:
    """Provedor de chaves baseado em segredos explícitos validados em memória."""

    is_ephemeral: bool = False

    def __init__(
        self,
        *,
        trusted_mldsa65_keys: Sequence[bytes] = (),
        bip340_signing_key: Optional[bytes] = None,
        bip340_signing_key_hex: Optional[str] = None,
    ) -> None:
        if bip340_signing_key is not None and bip340_signing_key_hex is not None:
            raise KeyProviderError(
                "Forneça apenas bip340_signing_key ou bip340_signing_key_hex, não ambos."
            )

        if isinstance(trusted_mldsa65_keys, (bytes, bytearray, str)):
            raise KeyProviderError(
                "trusted_mldsa65_keys deve ser uma sequência de chaves em bytes."
            )
        validated_mldsa: list[bytes] = []
        for key in trusted_mldsa65_keys:
            if not isinstance(key, (bytes, bytearray)) or len(key) == 0:
                raise KeyProviderError("Chave pública ML-DSA-65 confiável inválida ou vazia.")
            validated_mldsa.append(bytes(key))
        self._trusted_mldsa65_keys: tuple[bytes, ...] = tuple(validated_mldsa)

        if bip340_signing_key_hex is not None:
            self._bip340_signing_key: Optional[bytes] = parse_bip340_secret_key_hex(
                bip340_signing_key_hex
            )
        elif bip340_signing_key is not None:
            self._bip340_signing_key = validate_bip340_secret_key_bytes(bip340_signing_key)
        else:
            self._bip340_signing_key = None

    def get_trusted_mldsa65_keys(self) -> tuple[bytes, ...]:
        return self._trusted_mldsa65_keys

    def get_bip340_signing_key(self) -> Optional[bytes]:
        return self._bip340_signing_key


class EnvKeyProvider:
    """Provedor de chaves baseado em variáveis de ambiente explícitas e validadas."""

    is_ephemeral: bool = False

    def __init__(
        self,
        *,
        mldsa65_trusted_keys_env: str = "ARKHE_TRUSTED_MLDSA65_KEYS",
        bip340_signing_key_env: str = "ARKHE_BIP340_SIGNING_KEY_HEX",
    ) -> None:
        self.mldsa65_trusted_keys_env = mldsa65_trusted_keys_env
        self.bip340_signing_key_env = bip340_signing_key_env

    def get_trusted_mldsa65_keys(self) -> tuple[bytes, ...]:
        raw = os.environ.get(self.mldsa65_trusted_keys_env, "").strip()
        if not raw:
            return ()
        keys: list[bytes] = []
        for idx, part in enumerate(raw.split(",")):
            token = part.strip()
            if not token:
                raise KeyProviderError(
                    f"Chave ML-DSA-65 vazia na posição {idx} de {self.mldsa65_trusted_keys_env}."
                )
            try:
                decoded = bytes.fromhex(token)
            except ValueError as exc:
                raise KeyProviderError(
                    f"Chave ML-DSA-65 hexadecimal inválida em {self.mldsa65_trusted_keys_env}: {exc}"
                ) from exc
            if not decoded:
                raise KeyProviderError(
                    f"Chave ML-DSA-65 decodificada vazia em {self.mldsa65_trusted_keys_env}."
                )
            keys.append(decoded)
        return tuple(keys)

    def get_bip340_signing_key(self) -> Optional[bytes]:
        raw = os.environ.get(self.bip340_signing_key_env)
        if raw is None or not raw.strip():
            return None
        return parse_bip340_secret_key_hex(raw)


class EphemeralLabKeyProvider:
    """Provedor explícito não produtivo com chave BIP-340 efêmera gerada por CSPRNG.

    Nunca deriva chaves de `seed`, `mode` ou dados públicos. É rejeitado por
    políticas de produção (`VerificationPolicy.strict()`).
    """

    is_ephemeral: bool = True

    def __init__(self, *, trusted_mldsa65_keys: Sequence[bytes] = ()) -> None:
        if isinstance(trusted_mldsa65_keys, (bytes, bytearray, str)):
            raise KeyProviderError(
                "trusted_mldsa65_keys deve ser uma sequência de chaves em bytes."
            )
        validated: list[bytes] = []
        for key in trusted_mldsa65_keys:
            if not isinstance(key, (bytes, bytearray)) or len(key) == 0:
                raise KeyProviderError("Chave pública ML-DSA-65 confiável inválida ou vazia.")
            validated.append(bytes(key))
        self._trusted_mldsa65_keys: tuple[bytes, ...] = tuple(validated)
        self._bip340_signing_key: bytes = generate_ephemeral_bip340_secret_key()

    def get_trusted_mldsa65_keys(self) -> tuple[bytes, ...]:
        return self._trusted_mldsa65_keys

    def get_bip340_signing_key(self) -> Optional[bytes]:
        return self._bip340_signing_key


__all__ = [
    "DEFAULT_ALLOWED_COGNITIVE_ACTIONS",
    "DEFAULT_BLOCKED_ANCHORS",
    "NON_PRODUCTION_TAG",
    "SECP256K1_N",
    "EnvKeyProvider",
    "EphemeralLabKeyProvider",
    "KeyProvider",
    "KeyProviderError",
    "StaticKeyProvider",
    "VerificationPolicy",
    "generate_ephemeral_bip340_secret_key",
    "parse_bip340_secret_key_hex",
    "validate_bip340_secret_key_bytes",
]
