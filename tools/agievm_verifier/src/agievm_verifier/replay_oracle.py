"""Contrato e schema do oráculo diferencial canônico para `IChatModel.replay()`.

Define as constantes de domínio, estruturas de dados e protocolo de verificação
diferencial compartilhados entre `rafael-arkhe/arkhe-chain` (`contracts/agievm/`)
e `rafael-arkhe/quadratic-agi` (`tools/agievm_verifier/`), ancorados em
`agievm-replay-oracle-v1.json`.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from .abi import Answer, keccak256

REPLAY_ORACLE_SCHEMA_VERSION: str = "agievm-replay-oracle-v1"
REPLAY_ORACLE_DOMAIN_SEPARATOR: str = "ARKHE_AGIEVM_REPLAY_ORACLE_V1"
REPLAY_ORACLE_DOMAIN_TAG: bytes = keccak256(REPLAY_ORACLE_DOMAIN_SEPARATOR.encode("utf-8"))

ERR_REPLAY_TRANSCRIPT_MISMATCH: str = "REPLAY_TRANSCRIPT_MISMATCH"
ERR_REPLAY_SEED_MISMATCH: str = "REPLAY_SEED_MISMATCH"
ERR_REPLAY_READ_MISMATCH: str = "REPLAY_READ_MISMATCH"
ERR_REPLAY_REPLY_HASH_MISMATCH: str = "REPLAY_REPLY_HASH_MISMATCH"
ERR_REPLAY_CALLDATA_MISMATCH: str = "REPLAY_CALLDATA_MISMATCH"
ERR_REPLAY_ANSWER_ABI_MISMATCH: str = "REPLAY_ANSWER_ABI_MISMATCH"


@dataclass(frozen=True)
class ReplayOracleVector:
    """Caso canônico de teste/paridade do oráculo diferencial `IChatModel.replay()`."""

    case_id: str
    description: str
    prompt: bytes
    prompt_hash: bytes
    seed: bytes
    expected_read: bytes
    expected_read_hash: bytes
    expected_reply: bytes
    expected_reply_hash: bytes
    replay_calldata: bytes
    answer_abi_encoded: bytes
    transcript_hash: bytes


@dataclass(frozen=True)
class ReplayOracleSuite:
    """Conjunto canônico carregado de `agievm-replay-oracle-v1.json`."""

    schema_version: str
    domain_separator: str
    domain_tag: bytes
    replay_selector: bytes
    model_card: str
    seed_salt: bytes
    default_reply: bytes
    vectors: tuple[ReplayOracleVector, ...]


@dataclass(frozen=True)
class ReplayOracleVerdict:
    """Resultado estruturado da verificação diferencial de `IChatModel.replay()`."""

    valid: bool
    reason_code: str
    transcript_hash: bytes
    reply_hash: bytes
    detail: str = ""


class ReplayOracleError(ValueError):
    """Erro fail-closed levantado em divergência de transcrição ou hash de `replay()`."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = ERR_REPLAY_TRANSCRIPT_MISMATCH,
        reason_code: str = ERR_REPLAY_TRANSCRIPT_MISMATCH,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.reason_code = reason_code


@runtime_checkable
class ReplayDifferentialOracle(Protocol):
    """Protocolo canônico do oráculo diferencial entre Solidity `IChatModel.replay()` e Python."""

    def compute_transcript_hash(
        self,
        *,
        prompt: bytes,
        seed: bytes,
        answer: Answer,
    ) -> bytes:
        """Calcula o hash canônico da transcrição de `IChatModel.replay()`."""
        ...

    def verify_answer(
        self,
        *,
        prompt: bytes,
        expected_seed: bytes | str,
        answer: Answer,
        expected_reply_hash: bytes | str | None = None,
        expected_transcript_hash: bytes | str | None = None,
    ) -> ReplayOracleVerdict:
        """Valida fail-closed uma resposta `IChatModel.Answer` de `replay()`."""
        ...

    def verify_vector(
        self,
        vector: ReplayOracleVector,
        *,
        actual_answer: Answer | None = None,
    ) -> ReplayOracleVerdict:
        """Valida um vetor canônico completo (`replay_calldata`, ABI `Answer` e `transcript_hash`)."""
        ...


def load_canonical_replay_suite(path: Path | None = None) -> ReplayOracleSuite:
    """Carrega o conjunto canônico `agievm-replay-oracle-v1.json`."""
    raise NotImplementedError("Implementação pendente no Commit 2")


def compute_replay_transcript_hash(*, prompt: bytes, seed: bytes, answer: Answer) -> bytes:
    """Calcula `keccak256(abi.encode(DOMAIN_TAG, keccak256(prompt), seed, keccak256(read), keccak256(reply), answer.seed))`."""
    raise NotImplementedError("Implementação pendente no Commit 2")


def expected_replay_transcript_hash(
    *,
    prompt: bytes,
    seed: bytes | str,
    expected_reply_hash: bytes | str,
) -> bytes:
    """Deriva o `transcript_hash` canônico esperado para `(prompt, seed, expected_reply_hash)`."""
    raise NotImplementedError("Implementação pendente no Commit 2")


def verify_replay_answer(
    *,
    prompt: bytes,
    expected_seed: bytes | str,
    answer: Answer,
    expected_reply_hash: bytes | str | None = None,
    expected_transcript_hash: bytes | str | None = None,
) -> ReplayOracleVerdict:
    """Valida fail-closed `answer` retornado por `IChatModel.replay()`."""
    raise NotImplementedError("Implementação pendente no Commit 2")


def verify_canonical_replay_vector(
    vector: ReplayOracleVector,
    *,
    actual_answer: Answer | None = None,
) -> ReplayOracleVerdict:
    """Valida fail-closed o vetor canônico `ReplayOracleVector` contra `actual_answer`."""
    raise NotImplementedError("Implementação pendente no Commit 2")
