"""Interface pública e contratos estruturais do Ledger AACA M1/M4 v0.6.16.

Este módulo define a hierarquia de exceções fail-closed, as constantes normativas
de política/escopo e os protocolos estruturais consumidos antes da camada de
implementação em `agi_core.aaca_ledger`.

INVARIANTE CONSTITUCIONAL:
Este módulo nunca importa `agi_core.copilot` nem clientes de rede.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any, Protocol, runtime_checkable

POLICY_VERSION: str = "ocrh-policy-v0.6.16"
EVENT_SIGN_DOMAIN: str = "AACA-LEDGER-EVENT-v0.6.16"
AUTHORITY_SCOPE: str = "ED25519_PER_PRINCIPAL_LOCAL_TRUST_STORE_NOT_EXTERNAL_PKI_OR_HSM"
ANCHOR_DEPLOYMENT_SCOPE: str = "LOCAL_SIGNED_ANCHOR_FILE_NOT_REMOTE_IMMUTABLE_SERVICE"

VALID_ROLES: frozenset[str] = frozenset(
    {
        "observer",
        "adjudicator",
        "m4_gate",
        "orchestrator",
        "operator",
        "recovery_approver",
        "anchor_authority",
    }
)

OPERATION_ROLES: dict[str, frozenset[str]] = {
    "REGISTER_EVIDENCE": frozenset({"observer"}),
    "ADJUDICATE_EVIDENCE": frozenset({"adjudicator"}),
    "ISSUE_RECEIPT": frozenset({"m4_gate"}),
    "TRANSITION_HYPOTHESIS": frozenset({"orchestrator", "m4_gate"}),
    "MANAGE_DEPENDENCY": frozenset({"operator", "orchestrator"}),
    "MANAGE_INVESTIGATION": frozenset({"operator", "adjudicator"}),
    "APPROVE_RECOVERY": frozenset({"recovery_approver"}),
    "SIGN_ANCHOR_REGISTRY": frozenset({"anchor_authority"}),
}


class IntegrityError(Exception):
    """Erro determinístico fail-closed para violações de integridade do ledger."""


class AdjudicationError(IntegrityError):
    """Erro determinístico fail-closed para transições inválidas de adjudicação."""


class FaultInjectedError(RuntimeError):
    """Exceção controlada para simulação de falhas em fronteiras de persistência."""


@runtime_checkable
class StrictJsonLoaderProtocol(Protocol):
    """Contrato F0.1 de desserialização JSON estritamente fail-closed.

    Rejeita chaves duplicadas, colisões Unicode NFC, constantes não-finitas
    (`NaN`/`Infinity`/`-Infinity`), overflow numérico (`1e309`) e surrogates
    UTF-16, levantando `IntegrityError` em qualquer violação.
    """

    def __call__(self, raw: str | bytes | bytearray, *, context: str = "INVALID_JSON") -> Any: ...


@runtime_checkable
class PrincipalSignerProtocol(Protocol):
    """Contrato de assinador Ed25519 por principal com isolamento de chave privada.

    Construção via `from_private_hex` exige exatamente 64 caracteres hexadecimais
    ASCII minúsculos (`HEX64_RE.fullmatch`, sem espaços/tabs/newlines), levantando
    `IntegrityError("INVALID_ED25519_PRIVKEY_HEX")` em modo fail-closed.
    """

    principal_id: str
    role: str

    @classmethod
    def from_private_hex(
        cls, principal_id: str, role: str, priv_hex: str
    ) -> PrincipalSignerProtocol: ...

    def public_key_hex(self) -> str: ...

    def sign_obj(self, domain_tag: str, obj: dict[str, Any]) -> str: ...


@runtime_checkable
class AuthorityTrustStoreProtocol(Protocol):
    """Contrato do repositório local de chaves públicas e papéis autorizados."""

    def register_principal(
        self,
        principal_id: str,
        public_key_hex: str,
        roles: Iterable[str],
        active: bool = True,
    ) -> None: ...

    def revoke_principal(self, principal_id: str) -> None: ...

    def to_dict(self) -> dict[str, Any]: ...

    def trust_store_digest(self) -> str: ...

    def verify_action_signature(
        self,
        operation: str,
        principal_id: str,
        claimed_role: str,
        domain_tag: str,
        signed_payload: dict[str, Any],
        signature_hex: str,
    ) -> None: ...


@runtime_checkable
class AnchorAuthorityServiceProtocol(Protocol):
    """Contrato do serviço de registro de âncoras assinado por `anchor_authority`."""

    registry_path: str
    allowed_root: str | None
    lock_timeout_sec: float

    def initialize_empty_registry(self) -> dict[str, Any]: ...

    def load_verified_unlocked(self) -> dict[str, Any]: ...

    def get_entry(self, ledger_path: str) -> dict[str, Any] | None: ...

    def reserve_ledger(self, ledger_path: str, ledger_id: str | None = None) -> dict[str, Any]: ...

    def activate_reserved_ledger(
        self, ledger_path: str, empty_file_sha256: str
    ) -> dict[str, Any]: ...

    def commit_recovery_outcome(
        self,
        corrupt_path: str,
        recovered_path: str,
        manifest: dict[str, Any],
        manifest_sha256: str,
    ) -> dict[str, Any]: ...

    def commit_recovery_approval(
        self,
        recovered_path: str,
        manifest_sha256: str,
        recovered_sha256: str,
        recovery_op_id: str,
        approval_digest: str,
    ) -> dict[str, Any]: ...

    def commit_head_advance(
        self,
        ledger_path: str,
        expected_prev_head: str,
        expected_prev_count: int,
        expected_prev_file_sha: str,
        new_event: dict[str, Any],
        new_file_sha256: str,
    ) -> dict[str, Any]: ...


@runtime_checkable
class LedgerV0616Protocol(Protocol):
    """Contrato operacional público do Ledger AACA M1/M4 v0.6.16."""

    persist_path: str

    def verify_ledger_integrity(self) -> dict[str, Any]: ...

    def resume_from_recovery(
        self,
        approver_signer: Any,
        approved: bool,
        fault_at: str | None = None,
    ) -> dict[str, Any]: ...

    def reconcile_in_flight_tx(self) -> dict[str, Any]: ...

    def register_evidence(
        self,
        eid: str,
        h_id: str,
        polarity: str,
        raw_content: str,
        signer: Any,
        evidence_namespace: str = "EMPIRICAL_UNVERIFIED",
        event_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict[str, Any]: ...

    def adjudicate_evidence(
        self,
        event_id: str,
        eid: str,
        qualification_status: str,
        adjudication_status: str,
        signer: Any,
        superseded_by_evidence_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict[str, Any]: ...

    def issue_m4_receipt(
        self,
        receipt_id: str,
        h_id: str,
        signer: Any,
        event_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict[str, Any]: ...

    def register_dependency(
        self,
        event_id: str,
        depends_on_h: str,
        dependent_h: str,
        signer: Any,
    ) -> dict[str, Any]: ...

    def close_dependency(
        self,
        event_id: str,
        depends_on_h: str,
        dependent_h: str,
        signer: Any,
        reason_code: str = "RESOLVED",
    ) -> dict[str, Any]: ...

    def open_mandatory_inv(
        self,
        event_id: str,
        investigation_id: str,
        h_id: str,
        signer: Any,
    ) -> dict[str, Any]: ...

    def close_mandatory_inv(
        self,
        event_id: str,
        investigation_id: str,
        h_id: str,
        signer: Any,
        reason_code: str = "CONCLUDED",
    ) -> dict[str, Any]: ...

    def transition(
        self,
        event_id: str,
        h_id: str,
        ttype: str,
        reason_code: str,
        signer: Any,
        receipt_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict[str, Any]: ...


__all__ = [
    "ANCHOR_DEPLOYMENT_SCOPE",
    "AUTHORITY_SCOPE",
    "AdjudicationError",
    "AnchorAuthorityServiceProtocol",
    "AuthorityTrustStoreProtocol",
    "EVENT_SIGN_DOMAIN",
    "FaultInjectedError",
    "IntegrityError",
    "LedgerV0616Protocol",
    "OPERATION_ROLES",
    "POLICY_VERSION",
    "PrincipalSignerProtocol",
    "StrictJsonLoaderProtocol",
    "VALID_ROLES",
]
