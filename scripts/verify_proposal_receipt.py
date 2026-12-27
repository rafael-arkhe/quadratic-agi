#!/usr/bin/env python3
"""Verificador externo autônomo de recibos AGI-N1 (`AgiN1GateFacade`).

Ferramenta independente que delega Keccak-256, re-derivação dos 19 campos de
`receiptHash`, decodificação do evento `AgiN1ReceiptSealed`, recomputação MMR
e verificação criptográfica de `HumanDecision` ao núcleo puro
`agi_core.receipt_kernel`, garantindo isolamento estrito contra
`agi_core.copilot`, `arkhe_runtime` e `agi_n1_copilot`.
"""

from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import json
import socket
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from types import ModuleType
from typing import Any

# Garante resolução standalone de `agievm_verifier` para contrato TCB e normalização fail-closed.
_AGIEVM_VERIFIER_SRC = Path(__file__).resolve().parents[1] / "tools" / "agievm_verifier" / "src"
if _AGIEVM_VERIFIER_SRC.is_dir() and str(_AGIEVM_VERIFIER_SRC) not in sys.path:
    sys.path.insert(0, str(_AGIEVM_VERIFIER_SRC))

from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    REASON_REJECTED_INDETERMINATE,
    REASON_REJECTED_INVALID_SIGNATURE,
    assert_tcb_isolated,
    derive_stage0_decision_fail_closed,
    find_cleartext_pii,
    loads_strict_json_object,
    normalize_stage0_decision_label,
    validate_evidence_not_observational_telemetry,
)
from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    keccak256_hex as keccak256_hex,
)
from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    normalize_for_pii_scan as normalize_for_pii_scan,
)


def _assert_isolation() -> None:
    """Garante em tempo de execução que módulos do runtime produtor não foram importados."""
    assert_tcb_isolated(allow_receipt_kernel=True)
    assert "agi_core.copilot" not in sys.modules


assert_no_copilot_modules_loaded = _assert_isolation

# Salvaguarda obrigatória no carregamento do módulo: falha fechada (exit 2) se o copiloto estiver carregado.
try:
    _assert_isolation()
except AssertionError as _isolation_exc:
    print(f"AssertionError: {_isolation_exc}", file=sys.stderr)
    raise SystemExit(2) from _isolation_exc


def _load_receipt_kernel() -> ModuleType:
    """Carrega explicitamente apenas o núcleo puro `agi_core.receipt_kernel` sem o copiloto."""
    existing = sys.modules.get("agi_core.receipt_kernel")
    if existing is not None:
        return existing

    kernel_path = (
        Path(__file__).resolve().parents[1]
        / "packages"
        / "agi-core"
        / "src"
        / "agi_core"
        / "receipt_kernel.py"
    )
    if kernel_path.is_file():
        spec = importlib.util.spec_from_file_location("agi_core.receipt_kernel", kernel_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Não foi possível carregar especificação de {kernel_path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules["agi_core.receipt_kernel"] = module
        spec.loader.exec_module(module)
        return module

    import agi_core.receipt_kernel as kernel_mod

    return kernel_mod


_kernel = _load_receipt_kernel()
AGI_N1_RECEIPT_SEALED_TOPIC0: str = _kernel.AGI_N1_RECEIPT_SEALED_TOPIC0
APPROVED_CODE: str = _kernel.APPROVED_CODE
FORBIDDEN_MODEL_ALIASES: frozenset[str] = _kernel.FORBIDDEN_MODEL_ALIASES
SCHEME_ECDSA_SECP256K1: str = _kernel.SCHEME_ECDSA_SECP256K1
AgiN1ReceiptSealed = _kernel.AgiN1ReceiptSealed
compute_mmr_root = _kernel.compute_mmr_root
decode_agi_n1_receipt_sealed_log = _kernel.decode_agi_n1_receipt_sealed_log
normalize_address = _kernel.normalize_address
normalize_bytes32 = _kernel.normalize_bytes32
verify_human_decision_signature = _kernel.verify_human_decision_signature

MAX_RPC_RESPONSE_BYTES = 2 * 1024 * 1024
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
    }
)
_BLOCKED_METADATA_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_ULA_NETWORK = ipaddress.IPv6Network("fc00::/7")


def _validate_ip_address(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_ips: bool,
    allow_loopback: bool = True,
) -> bool:
    """Valida um endereço IP em O(1) contra IMDS, link-local, RFC1918, CGNAT, ULA e reservados."""
    effective_ip: ipaddress.IPv4Address | ipaddress.IPv6Address = (
        ip_obj.ipv4_mapped
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
        else ip_obj
    )
    if effective_ip.is_loopback:
        if not allow_loopback:
            raise ValueError(
                f"FAIL_CLOSED: endereço loopback bloqueado por política SSRF/DNS rebinding ({effective_ip})."
            )
        return True
    if (
        effective_ip in _BLOCKED_METADATA_IPS
        or effective_ip.is_link_local
        or effective_ip.is_unspecified
        or effective_ip.is_multicast
        or effective_ip.is_reserved
    ):
        raise ValueError(
            f"FAIL_CLOSED: endereço IP bloqueado por política SSRF/metadata/reservado ({effective_ip})."
        )
    if not allow_private_ips:
        is_cgnat = (
            isinstance(effective_ip, ipaddress.IPv4Address) and effective_ip in _CGNAT_NETWORK
        )
        is_ula = isinstance(effective_ip, ipaddress.IPv6Address) and effective_ip in _ULA_NETWORK
        if effective_ip.is_private or is_cgnat or is_ula or not effective_ip.is_global:
            raise ValueError(
                f"FAIL_CLOSED: endereço IP privado/CGNAT/ULA bloqueado por política SSRF ({effective_ip})."
            )
    return False


def _validate_rpc_url(
    url: str,
    *,
    allow_loopback_http: bool = True,
    allow_private_ips: bool = False,
    resolve_dns: bool = False,
) -> str:
    """Valida a URL JSON-RPC em modo fail-closed contra SSRF, metadata/link-local, IPs privados, DNS rebinding e HTTP inseguro."""
    if not isinstance(url, str):
        raise ValueError("FAIL_CLOSED: URL JSON-RPC deve ser string válida.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError("FAIL_CLOSED: URL JSON-RPC contém caracteres de controle inválidos.")
    cleaned = url.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("FAIL_CLOSED: URL JSON-RPC vazia ou com espaços inválidos.")
    if "\\" in cleaned:
        raise ValueError("FAIL_CLOSED: URL JSON-RPC não pode conter barra invertida.")

    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("FAIL_CLOSED: URL JSON-RPC deve usar esquema http:// ou https://.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("FAIL_CLOSED: URL JSON-RPC não pode conter credenciais embutidas.")
    if not parsed.hostname:
        raise ValueError("FAIL_CLOSED: URL JSON-RPC sem hostname válido.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("FAIL_CLOSED: porta inválida na URL JSON-RPC.") from exc

    host = parsed.hostname.strip().lower().rstrip(".")
    if not host or host in _BLOCKED_METADATA_HOSTS:
        raise ValueError(
            f"FAIL_CLOSED: host de destino bloqueado por política SSRF/metadata ({host or 'vazio'})."
        )

    is_loopback = False
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        is_loopback = host == "localhost"
        if resolve_dns:
            effective_port = port if port is not None else (443 if parsed.scheme == "https" else 80)
            try:
                addrinfos = socket.getaddrinfo(host, effective_port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise ValueError(
                    f"FAIL_CLOSED: falha na resolução DNS do host '{host}': {exc}"
                ) from exc
            if not addrinfos:
                raise ValueError(
                    f"FAIL_CLOSED: resolução DNS não retornou endereços para o host '{host}'."
                )
            for addrinfo in addrinfos:
                sockaddr = addrinfo[4]
                if not sockaddr:
                    raise ValueError(
                        f"FAIL_CLOSED: registro DNS inválido retornado para o host '{host}'."
                    )
                raw_ip = str(sockaddr[0]).split("%", 1)[0]
                try:
                    resolved_ip = ipaddress.ip_address(raw_ip)
                except ValueError as exc:
                    raise ValueError(
                        f"FAIL_CLOSED: endereço IP inválido na resolução DNS de '{host}': {raw_ip!r}"
                    ) from exc
                _validate_ip_address(
                    resolved_ip,
                    allow_private_ips=allow_private_ips,
                    allow_loopback=is_loopback,
                )
    else:
        is_loopback = _validate_ip_address(
            ip_obj,
            allow_private_ips=allow_private_ips,
            allow_loopback=True,
        )

    if parsed.scheme == "http" and (not is_loopback or not allow_loopback_http):
        raise ValueError(
            "FAIL_CLOSED: URL JSON-RPC não-loopback exige esquema https://."
            if not is_loopback
            else "FAIL_CLOSED: HTTP em loopback desabilitado (exige https://)."
        )
    return cleaned


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Bloqueia qualquer redirecionamento HTTP (3xx) em modo fail-closed."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        del req, fp, msg, headers, newurl
        raise RuntimeError(f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {code}).")

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> Any:
        del req, fp, msg, headers
        raise RuntimeError(f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {code}).")

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


# Contrato fail-closed: o opener JSON-RPC desabilita redirecionamentos (3xx) e proxies de
# ambiente (`urllib.request.ProxyHandler({})`) para impedir desvio de tráfego via
# HTTP_PROXY/HTTPS_PROXY/ALL_PROXY.
_NO_REDIRECT_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


def _read_bounded(stream: Any, max_bytes: int = MAX_RPC_RESPONSE_BYTES) -> bytes:
    """Lê no máximo `max_bytes` bytes de `stream`, falhando fechado se o limite for excedido."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("FAIL_CLOSED: max_bytes deve ser um inteiro positivo.")
    buf = bytearray()
    remaining = max_bytes + 1
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise RuntimeError(
                f"FAIL_CLOSED: resposta JSON-RPC excedeu o limite máximo permitido ({max_bytes} bytes)."
            )
        remaining = (max_bytes + 1) - len(buf)
    return bytes(buf)


def _json_rpc(rpc_url: str, method: str, params: list[Any], timeout_secs: float = 10.0) -> Any:
    validated_url = _validate_rpc_url(rpc_url)
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        separators=(",", ":"),
    ).encode("utf-8")
    req = urllib.request.Request(
        validated_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with _NO_REDIRECT_OPENER.open(req, timeout=timeout_secs) as resp:
        status = getattr(resp, "status", None)
        if status is not None and 300 <= int(status) < 400:
            raise RuntimeError(
                f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {int(status)})."
            )
        raw = _read_bounded(resp, MAX_RPC_RESPONSE_BYTES)
    body = loads_strict_json_object(
        raw.decode("utf-8"),
        context=f"resposta JSON-RPC ({method})",
    )
    if "error" in body and body["error"] is not None:
        raise RuntimeError(f"Erro JSON-RPC em {method}: {body['error']}")
    return body.get("result")


def rederive_receipt_hash(
    receipt: Any = None,
    **kwargs: Any,
) -> str:
    """Re-deriva de forma autônoma o `receiptHash` de 19 campos via `agi_core.receipt_kernel`."""
    if receipt is not None and not kwargs:
        return _kernel.rederive_receipt_hash(receipt)
    if receipt is not None:
        raise TypeError("Passe apenas o recibo posicional ou os 19 campos nomeados")
    return _kernel.rederive_receipt_hash(kwargs)


def _check_cleartext_pii(raw_text: str) -> str | None:
    matches = find_cleartext_pii(raw_text)
    return matches[0] if matches else None


def _compare_sealed_log_fields(
    *,
    sealed: Any,
    expected_receipt_hash: str,
    sealed_log_decoded: dict[str, Any],
    errors: list[str],
) -> None:
    checks = (
        ("receipt_hash", expected_receipt_hash, sealed_log_decoded["receipt_hash"]),
        ("proposal_hash", sealed.proposal_hash, sealed_log_decoded["proposal_hash"]),
        ("decision_code", sealed.decision_code, sealed_log_decoded["decision_code"]),
        ("model_id", sealed.model_id, sealed_log_decoded["model_id"]),
        ("model_name", sealed.model_name, sealed_log_decoded["model_name"]),
        ("model_version", sealed.model_version, sealed_log_decoded["model_version"]),
        ("policy_id", sealed.policy_id, sealed_log_decoded["policy_id"]),
        ("policy_version", sealed.policy_version, sealed_log_decoded["policy_version"]),
        ("evidence_coverage", sealed.evidence_coverage, sealed_log_decoded["evidence_coverage"]),
        ("risk_score", sealed.risk_score, sealed_log_decoded["risk_score"]),
        ("safety_reason_code", sealed.safety_reason_code, sealed_log_decoded["safety_reason_code"]),
        ("safety_veto_hash", sealed.safety_veto_hash, sealed_log_decoded["safety_veto_hash"]),
        ("consent_scope", sealed.consent_scope, sealed_log_decoded["consent_scope"]),
        ("pii_commitment", sealed.pii_commitment, sealed_log_decoded["pii_commitment"]),
        (
            "regulatory_trail_hash",
            sealed.regulatory_trail_hash,
            sealed_log_decoded["regulatory_trail_hash"],
        ),
        ("pinned_model_id", sealed.pinned_model_id, sealed_log_decoded["pinned_model_id"]),
    )
    for field_name, local_val, onchain_val in checks:
        if local_val != onchain_val:
            errors.append(
                f"Divergência no evento AgiN1ReceiptSealed em {field_name}: "
                f"recibo={local_val!r}, evento={onchain_val!r}"
            )


def _isolation_status() -> str:
    return f"agi_core.copilot_loaded={'agi_core.copilot' in sys.modules}"


def verify_receipt(
    receipt: dict[str, Any],
    *,
    rpc_url: str | None = None,
    timeout_secs: float = 10.0,
) -> dict[str, Any]:
    """Valida integridade criptográfica (19 campos), LGPD, MMR, HumanDecision e ancoragem on-chain."""
    _assert_isolation()
    errors: list[str] = []

    try:
        serialized = json.dumps(receipt, sort_keys=True, ensure_ascii=False, allow_nan=False)
    except ValueError:
        errors.append("Valor numérico não-finito (NaN/Infinity) proibido no recibo (F0.1/F0.2)")
        _assert_isolation()
        return {"ok": False, "errors": errors, "isolation_status": _isolation_status()}
    pii_label = _check_cleartext_pii(serialized)
    if pii_label is not None:
        errors.append(
            f"Dados pessoais em texto claro detectados no recibo ({pii_label}; violação LGPD)"
        )

    evidence_ok, evidence_reason = validate_evidence_not_observational_telemetry(receipt)
    if not evidence_ok:
        errors.append(f"Barreira evidencial telemetria-vs-prova violada: {evidence_reason}")

    if receipt.get("receipt_hash") is None:
        errors.append("campo obrigatório ausente no recibo: receipt_hash")
        _assert_isolation()
        return {"ok": False, "errors": errors, "isolation_status": _isolation_status()}

    if rpc_url is not None and receipt.get("tx_hash") is None:
        errors.append("campo obrigatório ausente no recibo para verificação on-chain: tx_hash")
        _assert_isolation()
        return {"ok": False, "errors": errors, "isolation_status": _isolation_status()}

    try:
        declared_hash = normalize_bytes32(str(receipt["receipt_hash"]), "receipt_hash")
        sealed = AgiN1ReceiptSealed.from_mapping(receipt)
        tx_hash = (
            normalize_bytes32(str(receipt["tx_hash"]), "tx_hash")
            if receipt.get("tx_hash") is not None
            else None
        )
    except Exception as exc:
        errors.append(f"Campos obrigatórios ou hexadecimais inválidos no recibo: {exc}")
        _assert_isolation()
        return {"ok": False, "errors": errors, "isolation_status": _isolation_status()}

    rederived_hash = rederive_receipt_hash(sealed)
    if declared_hash != rederived_hash:
        errors.append(
            f"Divergência de receipt_hash: declarado={declared_hash}, rederivado={rederived_hash}"
        )

    is_approved = sealed.decision_code == APPROVED_CODE
    if "approved" in receipt and bool(receipt["approved"]) != is_approved:
        errors.append(
            f"Inconsistência entre approved={bool(receipt['approved'])} "
            f"e decision_code={sealed.decision_code}"
        )
    if is_approved and not sealed.safety_approved:
        errors.append("Recibo marcado como aprovado apesar de veto no SafetyPlane")

    # Regra fail-closed: recibo aprovado exige signature_valid=True explícito.
    if is_approved and receipt.get("signature_valid") is not True:
        errors.append("Violação fail-closed: recibo aprovado sem signature_valid=True explícito")
    elif (
        not is_approved
        and sealed.decision_code
        not in {REASON_REJECTED_INVALID_SIGNATURE, REASON_REJECTED_INDETERMINATE}
        and "signature_valid" in receipt
        and not isinstance(receipt.get("signature_valid"), bool)
    ):
        errors.append("signature_valid deve ser booleano explícito")

    # Se metadados de política/estágio 0 estiverem presentes, re-deriva decisão fail-closed.
    if "signature_valid" in receipt or "dependency_unavailable" in receipt:
        declared_label = normalize_stage0_decision_label(sealed.decision_code)
        derived_label = derive_stage0_decision_fail_closed(
            {
                **receipt,
                "model_version": sealed.model_version,
                "risk_score": sealed.risk_score,
                "evidence_coverage": sealed.evidence_coverage,
                "safety_plane_decision": {
                    "approved": sealed.safety_approved,
                    "reason_code": sealed.safety_reason_code,
                    "veto_hash": sealed.safety_veto_hash,
                },
            }
        )
        if declared_label and declared_label != derived_label:
            errors.append(
                f"Divergência na re-derivação fail-closed de Estágio 0: "
                f"declarado={declared_label}, re-derivado={derived_label}"
            )

    normalized_model_version = sealed.model_version.strip().lower()
    if normalized_model_version in FORBIDDEN_MODEL_ALIASES:
        errors.append(f"Alias mutável proibido em model_version: {sealed.model_version!r}")
    if is_approved and not normalized_model_version:
        errors.append("Recibo aprovado exige model_version exata não vazia")

    # Validação opcional de MMR quando `mmr_root` ou `mmr_leaves` estiverem presentes no recibo.
    if "mmr_root" in receipt or "mmr_leaves" in receipt:
        leaves = receipt.get("mmr_leaves")
        if not isinstance(leaves, list) or not leaves:
            errors.append("mmr_root declarado sem lista mmr_leaves para recomputação")
        else:
            try:
                declared_mmr = normalize_bytes32(str(receipt["mmr_root"]), "mmr_root")
                expected_mmr = compute_mmr_root([str(leaf) for leaf in leaves])
            except Exception as exc:
                errors.append(f"Falha ao recomputar mmr_root: {exc}")
            else:
                if declared_mmr != expected_mmr:
                    errors.append(
                        f"Divergência de mmr_root: declarado={declared_mmr}, esperado={expected_mmr}"
                    )

    # Validação criptográfica obrigatória de `human_decision` quando presente no recibo.
    if "human_decision" in receipt and receipt["human_decision"] is not None:
        hd = receipt["human_decision"]
        if not isinstance(hd, dict):
            errors.append("Campo human_decision inválido")
        else:
            required_hd = (
                "anchor_address",
                "decision_type",
                "operator_id_hash",
                "rationale_hash",
                "decided_at",
                "operator_pubkey",
                "signature",
            )
            missing_hd = [field for field in required_hd if field not in hd]
            if missing_hd:
                errors.append(f"HumanDecision sem campos criptográficos obrigatórios: {missing_hd}")
            else:
                hd_ok = verify_human_decision_signature(
                    chain_id=int(hd.get("chain_id", sealed.chain_id)),
                    anchor_address=str(hd["anchor_address"]),
                    receipt_hash=declared_hash,
                    proposal_hash=str(hd.get("proposal_hash", sealed.proposal_hash)),
                    decision_type=hd["decision_type"],
                    operator_id_hash=str(hd["operator_id_hash"]),
                    rationale_hash=str(hd["rationale_hash"]),
                    consent_scope=str(hd.get("consent_scope", sealed.consent_scope)),
                    decided_at=int(hd["decided_at"]),
                    operator_pubkey=str(hd["operator_pubkey"]),
                    signature=str(hd["signature"]),
                    signature_scheme=str(hd.get("signature_scheme", SCHEME_ECDSA_SECP256K1)),
                )
                if not hd_ok:
                    errors.append("Assinatura criptográfica de HumanDecision inválida")

    # Validação offline de log `event` embutido (ex.: golden vectors) quando sem RPC.
    if rpc_url is None and isinstance(receipt.get("event"), dict):
        try:
            decoded_offline = decode_agi_n1_receipt_sealed_log(receipt["event"])
        except ValueError as exc:
            errors.append(f"Log AgiN1ReceiptSealed offline inválido: {exc}")
        else:
            _compare_sealed_log_fields(
                sealed=sealed,
                expected_receipt_hash=declared_hash,
                sealed_log_decoded=decoded_offline,
                errors=errors,
            )

    rpc_chain_id = sealed.chain_id
    if rpc_url is not None:
        try:
            assert tx_hash is not None
            rpc_chain_id_raw = _json_rpc(rpc_url, "eth_chainId", [], timeout_secs=timeout_secs)
            if rpc_chain_id_raw is not None:
                rpc_chain_id = (
                    int(rpc_chain_id_raw, 16)
                    if isinstance(rpc_chain_id_raw, str)
                    else int(rpc_chain_id_raw)
                )
                if rpc_chain_id != sealed.chain_id:
                    errors.append(
                        f"chain_id divergente: recibo={sealed.chain_id}, nó={rpc_chain_id}"
                    )

            tx_receipt = _json_rpc(
                rpc_url, "eth_getTransactionReceipt", [tx_hash], timeout_secs=timeout_secs
            )
            if not isinstance(tx_receipt, dict):
                errors.append(f"Transação não encontrada no RPC Anvil: {tx_hash}")
            elif str(tx_receipt.get("status", "0x0")).lower() != "0x1":
                errors.append(f"Transação falhou on-chain (status={tx_receipt.get('status')!r})")
            else:
                matched_log = None
                for entry in tx_receipt.get("logs") or []:
                    topics = entry.get("topics") or []
                    if not topics:
                        continue
                    try:
                        log_addr = normalize_address(str(entry.get("address", "")), "address")
                    except ValueError:
                        continue
                    if (
                        log_addr == sealed.gate_address
                        and str(topics[0]).lower() == AGI_N1_RECEIPT_SEALED_TOPIC0
                    ):
                        matched_log = entry
                        break

                if matched_log is None and "block_number" in receipt:
                    block_hex = hex(int(receipt["block_number"]))
                    logs = _json_rpc(
                        rpc_url,
                        "eth_getLogs",
                        [
                            {
                                "address": sealed.gate_address,
                                "fromBlock": block_hex,
                                "toBlock": block_hex,
                                "topics": [
                                    AGI_N1_RECEIPT_SEALED_TOPIC0,
                                    declared_hash,
                                    sealed.proposal_hash,
                                    sealed.decision_code,
                                ],
                            }
                        ],
                        timeout_secs=timeout_secs,
                    )
                    if isinstance(logs, list):
                        for entry in logs:
                            if str(entry.get("transactionHash", "")).lower() == tx_hash:
                                matched_log = entry
                                break

                if matched_log is None:
                    errors.append("Evento on-chain AgiN1ReceiptSealed não encontrado para o recibo")
                else:
                    decoded = decode_agi_n1_receipt_sealed_log(matched_log)
                    _compare_sealed_log_fields(
                        sealed=sealed,
                        expected_receipt_hash=declared_hash,
                        sealed_log_decoded=decoded,
                        errors=errors,
                    )
        except Exception as exc:
            errors.append(f"Falha ao consultar RPC Anvil: {exc}")

    _assert_isolation()
    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "chain_id": rpc_chain_id,
        "gate_address": sealed.gate_address,
        "tx_hash": tx_hash,
        "receipt_hash": declared_hash,
        "rederived_receipt_hash": rederived_hash,
        "proposal_hash": sealed.proposal_hash,
        "model_id": sealed.model_id,
        "decision_code": sealed.decision_code,
        "approved": is_approved,
        "model_name": sealed.model_name,
        "model_version": sealed.model_version,
        "isolation_status": _isolation_status(),
    }


def main(argv: list[str] | None = None) -> int:
    try:
        _assert_isolation()
    except AssertionError as exc:
        print(f"AssertionError: {exc}", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(
        description=(
            "Verifica de forma independente um recibo JSON de 19 campos do "
            "AGI-N1 AgiN1GateFacade (offline ou contra um nó Anvil/EVM) "
            "sem importar agi_core.copilot."
        )
    )
    parser.add_argument(
        "--receipt",
        required=True,
        help="Caminho para o arquivo JSON do recibo on-chain.",
    )
    parser.add_argument(
        "--rpc-url",
        default=None,
        help="URL JSON-RPC do nó Anvil local para validar o evento AgiN1ReceiptSealed on-chain.",
    )
    parser.add_argument(
        "--timeout-secs",
        type=float,
        default=10.0,
        help="Tempo limite de chamada JSON-RPC em segundos.",
    )
    args = parser.parse_args(argv)

    receipt_path = Path(args.receipt)
    if not receipt_path.is_file():
        verdict = {
            "ok": False,
            "errors": [f"Arquivo de recibo não encontrado: {receipt_path}"],
            "isolation_status": _isolation_status(),
        }
        print(json.dumps(verdict, ensure_ascii=False, indent=2, sort_keys=True))
        return 1

    try:
        receipt_data = loads_strict_json_object(
            receipt_path.read_text(encoding="utf-8"),
            context=str(receipt_path),
        )
    except Exception as exc:
        verdict = {
            "ok": False,
            "errors": [f"JSON inválido em {receipt_path}: {exc}"],
            "isolation_status": _isolation_status(),
        }
        print(json.dumps(verdict, ensure_ascii=False, indent=2, sort_keys=True))
        return 1

    try:
        verdict = verify_receipt(receipt_data, rpc_url=args.rpc_url, timeout_secs=args.timeout_secs)
        _assert_isolation()
    except AssertionError as exc:
        print(f"AssertionError: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(verdict, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if verdict["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
