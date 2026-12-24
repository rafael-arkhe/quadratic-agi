"""Oráculo diferencial canônico para `IChatModel.replay()` (`agievm-replay-oracle-v1`).

Garante paridade criptográfica ponta a ponta entre `IChatModel.replay()` em
`rafael-arkhe/arkhe-chain` (`contracts/agievm/`) e o verificador independente
Python `agievm_verifier` em `rafael-arkhe/quadratic-agi`, sem dependências de
`arkhe` ou `web3` e sempre em modo fail-closed.
"""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .abi import (
    SELECTOR_REPLAY,
    Answer,
    bytes_to_hex,
    decode_answer,
    encode_answer,
    encode_replay,
    hex_to_bytes,
    keccak256,
)
from .agi_n1_receipt_canon import _loads_strict_json_object, assert_tcb_isolated

REPLAY_ORACLE_SCHEMA_VERSION: str = "agievm-replay-oracle-v1"
REPLAY_ORACLE_DOMAIN_SEPARATOR: str = "ARKHE_AGIEVM_REPLAY_ORACLE_V1"
REPLAY_ORACLE_DOMAIN_TAG: bytes = keccak256(REPLAY_ORACLE_DOMAIN_SEPARATOR.encode("utf-8"))
REPLAY_ORACLE_SUITE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "domain_separator",
        "domain_tag",
        "source_contract",
        "reference_model",
        "replay_signature",
        "replay_selector",
        "model_card",
        "seed_salt_label",
        "seed_salt",
        "default_reply_hex",
        "vectors",
    }
)
REPLAY_ORACLE_VECTOR_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "case_id",
        "description",
        "prompt_hex",
        "prompt_hash",
        "seed",
        "expected_read_hex",
        "expected_read_hash",
        "expected_reply_hex",
        "expected_reply_hash",
        "replay_calldata",
        "answer_abi_encoded",
        "transcript_hash",
    }
)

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

    def get_case(self, case_id: str) -> ReplayOracleVector:
        """Retorna um caso específico por `case_id` ou falha fechado se inexistente."""
        for vector in self.vectors:
            if vector.case_id == case_id:
                return vector
        raise ReplayOracleError(
            f"Caso canônico de replay não encontrado: {case_id!r}",
            error_code=ERR_REPLAY_TRANSCRIPT_MISMATCH,
            reason_code=ERR_REPLAY_TRANSCRIPT_MISMATCH,
        )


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


def _parse_vector_entry(entry: dict[str, Any]) -> ReplayOracleVector:
    if not isinstance(entry, dict):
        raise ReplayOracleError("Entrada de vetor canônico inválida (esperado objeto JSON)")
    unknown_vector_keys = sorted(
        str(key) for key in entry.keys() if key not in REPLAY_ORACLE_VECTOR_ALLOWED_KEYS
    )
    if unknown_vector_keys:
        raise ReplayOracleError(
            f"FAIL_CLOSED: chaves desconhecidas em item de vectors[]: "
            f"{', '.join(unknown_vector_keys)}"
        )
    try:
        return ReplayOracleVector(
            case_id=str(entry["case_id"]),
            description=str(entry.get("description", "")),
            prompt=hex_to_bytes(str(entry["prompt_hex"])),
            prompt_hash=hex_to_bytes(str(entry["prompt_hash"]), expected_len=32),
            seed=hex_to_bytes(str(entry["seed"]), expected_len=32),
            expected_read=hex_to_bytes(str(entry["expected_read_hex"])),
            expected_read_hash=hex_to_bytes(str(entry["expected_read_hash"]), expected_len=32),
            expected_reply=hex_to_bytes(str(entry["expected_reply_hex"])),
            expected_reply_hash=hex_to_bytes(str(entry["expected_reply_hash"]), expected_len=32),
            replay_calldata=hex_to_bytes(str(entry["replay_calldata"])),
            answer_abi_encoded=hex_to_bytes(str(entry["answer_abi_encoded"])),
            transcript_hash=hex_to_bytes(str(entry["transcript_hash"]), expected_len=32),
        )
    except (KeyError, ValueError) as exc:
        raise ReplayOracleError(f"Vetor canônico de replay malformado: {exc}") from exc


def load_canonical_replay_suite(path: Path | None = None) -> ReplayOracleSuite:
    """Carrega e valida o cabeçalho estrutural do conjunto canônico `agievm-replay-oracle-v1.json`."""
    assert_tcb_isolated(allow_receipt_kernel=False)
    if path is not None:
        raw_text = path.read_text(encoding="utf-8")
    else:
        raw_text = (
            resources.files("agievm_verifier")
            .joinpath("vectors", "agievm-replay-oracle-v1.json")
            .read_text(encoding="utf-8")
        )
    try:
        doc = _loads_strict_json_object(raw_text, context="vetor canônico de replay")
    except ValueError as exc:
        raise ReplayOracleError(f"JSON inválido no vetor canônico de replay: {exc}") from exc

    unknown_root_keys = sorted(
        str(key) for key in doc.keys() if key not in REPLAY_ORACLE_SUITE_ALLOWED_KEYS
    )
    if unknown_root_keys:
        raise ReplayOracleError(
            f"FAIL_CLOSED: chaves desconhecidas no vetor canônico de replay: "
            f"{', '.join(unknown_root_keys)}"
        )

    schema_version = doc.get("schema_version")
    if schema_version != REPLAY_ORACLE_SCHEMA_VERSION:
        raise ReplayOracleError(
            f"schema_version inválido no vetor de replay: esperado {REPLAY_ORACLE_SCHEMA_VERSION!r}, "
            f"obtido {schema_version!r}"
        )

    domain_separator = str(doc.get("domain_separator", ""))
    if domain_separator != REPLAY_ORACLE_DOMAIN_SEPARATOR:
        raise ReplayOracleError(
            f"domain_separator inválido no vetor de replay: esperado {REPLAY_ORACLE_DOMAIN_SEPARATOR!r}, "
            f"obtido {domain_separator!r}"
        )

    domain_tag = hex_to_bytes(str(doc.get("domain_tag", "")), expected_len=32)
    if domain_tag != REPLAY_ORACLE_DOMAIN_TAG:
        raise ReplayOracleError(
            f"domain_tag diverge do canônico: esperado {bytes_to_hex(REPLAY_ORACLE_DOMAIN_TAG)}, "
            f"obtido {bytes_to_hex(domain_tag)}"
        )

    replay_selector = hex_to_bytes(str(doc.get("replay_selector", "")), expected_len=4)
    if replay_selector != SELECTOR_REPLAY:
        raise ReplayOracleError(
            f"replay_selector diverge de IChatModel.replay(bytes,bytes32): "
            f"esperado {bytes_to_hex(SELECTOR_REPLAY)}, obtido {bytes_to_hex(replay_selector)}"
        )

    raw_vectors = doc.get("vectors")
    if not isinstance(raw_vectors, list) or not raw_vectors:
        raise ReplayOracleError("Campo 'vectors' ausente ou vazio no vetor canônico de replay")

    vectors = tuple(_parse_vector_entry(item) for item in raw_vectors)
    return ReplayOracleSuite(
        schema_version=schema_version,
        domain_separator=domain_separator,
        domain_tag=domain_tag,
        replay_selector=replay_selector,
        model_card=str(doc.get("model_card", "")),
        seed_salt=hex_to_bytes(str(doc.get("seed_salt", "")), expected_len=32),
        default_reply=hex_to_bytes(str(doc.get("default_reply_hex", "0x"))),
        vectors=vectors,
    )


def compute_replay_transcript_hash(*, prompt: bytes, seed: bytes | str, answer: Answer) -> bytes:
    """Calcula `keccak256(abi.encode(DOMAIN_TAG, keccak256(prompt), seed, keccak256(read), keccak256(reply), answer.seed))`."""
    seed_bytes = hex_to_bytes(seed, expected_len=32)
    answer_seed_bytes = hex_to_bytes(answer.seed, expected_len=32)
    return keccak256(
        REPLAY_ORACLE_DOMAIN_TAG
        + keccak256(prompt)
        + seed_bytes
        + keccak256(answer.read)
        + keccak256(answer.reply)
        + answer_seed_bytes
    )


def expected_replay_transcript_hash(
    *,
    prompt: bytes,
    seed: bytes | str,
    expected_reply_hash: bytes | str,
) -> bytes:
    """Deriva o `transcript_hash` canônico esperado para `(prompt, seed, expected_reply_hash)`."""
    seed_bytes = hex_to_bytes(seed, expected_len=32)
    reply_hash_bytes = hex_to_bytes(expected_reply_hash, expected_len=32)
    prompt_hash = keccak256(prompt)
    return keccak256(
        REPLAY_ORACLE_DOMAIN_TAG
        + prompt_hash
        + seed_bytes
        + prompt_hash
        + reply_hash_bytes
        + seed_bytes
    )


def verify_replay_answer(
    *,
    prompt: bytes,
    expected_seed: bytes | str,
    answer: Answer,
    expected_reply_hash: bytes | str | None = None,
    expected_transcript_hash: bytes | str | None = None,
) -> ReplayOracleVerdict:
    """Valida fail-closed `answer` retornado por `IChatModel.replay()`."""
    assert_tcb_isolated(allow_receipt_kernel=False)
    exp_seed = hex_to_bytes(expected_seed, expected_len=32)
    actual_reply_hash = keccak256(answer.reply)
    actual_transcript_hash = compute_replay_transcript_hash(
        prompt=prompt,
        seed=exp_seed,
        answer=answer,
    )

    if answer.seed != exp_seed:
        raise ReplayOracleError(
            f"replay().seed ({bytes_to_hex(answer.seed)}) "
            f"diverge de chat_seed ({bytes_to_hex(exp_seed)})",
            error_code=ERR_REPLAY_TRANSCRIPT_MISMATCH,
            reason_code=ERR_REPLAY_SEED_MISMATCH,
        )

    if answer.read != prompt:
        raise ReplayOracleError(
            "replay().read diverge do prompt original",
            error_code=ERR_REPLAY_TRANSCRIPT_MISMATCH,
            reason_code=ERR_REPLAY_READ_MISMATCH,
        )

    if expected_reply_hash is not None:
        exp_reply = hex_to_bytes(expected_reply_hash, expected_len=32)
        if actual_reply_hash != exp_reply:
            raise ReplayOracleError(
                f"keccak256(replay().reply) ({bytes_to_hex(actual_reply_hash)}) "
                f"diverge de replyHash ({bytes_to_hex(exp_reply)})",
                error_code=ERR_REPLAY_TRANSCRIPT_MISMATCH,
                reason_code=ERR_REPLAY_REPLY_HASH_MISMATCH,
            )
        derived_expected_transcript = expected_replay_transcript_hash(
            prompt=prompt,
            seed=exp_seed,
            expected_reply_hash=exp_reply,
        )
        if actual_transcript_hash != derived_expected_transcript:
            raise ReplayOracleError(
                f"transcript_hash de replay ({bytes_to_hex(actual_transcript_hash)}) "
                f"diverge do esperado ({bytes_to_hex(derived_expected_transcript)})",
                error_code=ERR_REPLAY_TRANSCRIPT_MISMATCH,
                reason_code=ERR_REPLAY_TRANSCRIPT_MISMATCH,
            )

    if expected_transcript_hash is not None:
        exp_transcript = hex_to_bytes(expected_transcript_hash, expected_len=32)
        if actual_transcript_hash != exp_transcript:
            raise ReplayOracleError(
                f"transcript_hash de replay ({bytes_to_hex(actual_transcript_hash)}) "
                f"diverge do canônico ({bytes_to_hex(exp_transcript)})",
                error_code=ERR_REPLAY_TRANSCRIPT_MISMATCH,
                reason_code=ERR_REPLAY_TRANSCRIPT_MISMATCH,
            )

    return ReplayOracleVerdict(
        valid=True,
        reason_code="REPLAY_OK",
        transcript_hash=actual_transcript_hash,
        reply_hash=actual_reply_hash,
    )


def verify_canonical_replay_vector(
    vector: ReplayOracleVector,
    *,
    actual_answer: Answer | None = None,
) -> ReplayOracleVerdict:
    """Valida fail-closed um vetor canônico `ReplayOracleVector` contra ABI e `transcript_hash`."""
    assert_tcb_isolated(allow_receipt_kernel=False)
    if keccak256(vector.prompt) != vector.prompt_hash:
        raise ReplayOracleError(
            f"[{vector.case_id}] prompt_hash diverge de keccak256(prompt)",
            error_code=ERR_REPLAY_TRANSCRIPT_MISMATCH,
            reason_code=ERR_REPLAY_TRANSCRIPT_MISMATCH,
        )

    encoded_calldata = encode_replay(vector.prompt, vector.seed)
    if encoded_calldata != vector.replay_calldata:
        raise ReplayOracleError(
            f"[{vector.case_id}] replay_calldata ABI diverge do vetor canônico",
            error_code=ERR_REPLAY_TRANSCRIPT_MISMATCH,
            reason_code=ERR_REPLAY_CALLDATA_MISMATCH,
        )

    decoded_canonical_answer = decode_answer(vector.answer_abi_encoded)
    if encode_answer(decoded_canonical_answer) != vector.answer_abi_encoded:
        raise ReplayOracleError(
            f"[{vector.case_id}] answer_abi_encoded não preserva roundtrip canônico",
            error_code=ERR_REPLAY_TRANSCRIPT_MISMATCH,
            reason_code=ERR_REPLAY_ANSWER_ABI_MISMATCH,
        )
    if keccak256(vector.expected_read) != vector.expected_read_hash:
        raise ReplayOracleError(
            f"[{vector.case_id}] expected_read_hash diverge de keccak256(expected_read)",
            error_code=ERR_REPLAY_TRANSCRIPT_MISMATCH,
            reason_code=ERR_REPLAY_READ_MISMATCH,
        )
    if keccak256(vector.expected_reply) != vector.expected_reply_hash:
        raise ReplayOracleError(
            f"[{vector.case_id}] expected_reply_hash diverge de keccak256(expected_reply)",
            error_code=ERR_REPLAY_TRANSCRIPT_MISMATCH,
            reason_code=ERR_REPLAY_REPLY_HASH_MISMATCH,
        )

    target_answer = decoded_canonical_answer if actual_answer is None else actual_answer
    return verify_replay_answer(
        prompt=vector.prompt,
        expected_seed=vector.seed,
        answer=target_answer,
        expected_reply_hash=vector.expected_reply_hash,
        expected_transcript_hash=vector.transcript_hash,
    )


class CanonicalReplayDifferentialOracle:
    """Implementação padrão do protocolo `ReplayDifferentialOracle` em Python."""

    def compute_transcript_hash(
        self,
        *,
        prompt: bytes,
        seed: bytes,
        answer: Answer,
    ) -> bytes:
        return compute_replay_transcript_hash(prompt=prompt, seed=seed, answer=answer)

    def verify_answer(
        self,
        *,
        prompt: bytes,
        expected_seed: bytes | str,
        answer: Answer,
        expected_reply_hash: bytes | str | None = None,
        expected_transcript_hash: bytes | str | None = None,
    ) -> ReplayOracleVerdict:
        return verify_replay_answer(
            prompt=prompt,
            expected_seed=expected_seed,
            answer=answer,
            expected_reply_hash=expected_reply_hash,
            expected_transcript_hash=expected_transcript_hash,
        )

    def verify_vector(
        self,
        vector: ReplayOracleVector,
        *,
        actual_answer: Answer | None = None,
    ) -> ReplayOracleVerdict:
        return verify_canonical_replay_vector(vector, actual_answer=actual_answer)
