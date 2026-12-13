"""Construtor canônico de evidências RSI v2 compatível com `arkhe-ann-spec` e `arkhe_ann_py`."""

from __future__ import annotations

import hashlib
import json
import math
import os
from collections.abc import Sequence
from typing import Any

import blake3

from ..policy import (
    NON_PRODUCTION_TAG,
    KeyProvider,
    KeyProviderError,
    VerificationPolicy,
    generate_ephemeral_bip340_secret_key,
    parse_bip340_secret_key_hex,
    validate_bip340_secret_key_bytes,
)

RSI_STEP_DELTA_SCHEMA_VERSION = "arkhe.rsi.step_delta.v2"
METRIC_SCALE = 1_000_000.0
FIXED_POINT_SCALE = 1_000_000

DEFAULT_CONVERGENCE_BOUNDS: dict[str, int] = {
    "max_entropy_fp": 100 * FIXED_POINT_SCALE,
    "max_loss_delta_fp": 100_000,
    "max_weight_norm_fp": 100 * FIXED_POINT_SCALE,
    "min_entropy_fp": 0,
}

# Parâmetros da curva secp256k1 para assinatura BIP-340 Schnorr (stdlib pura)
_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


_PUBKEY_CACHE: dict[int, tuple[int, bytes]] = {}


def _jac_double(p: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    P = _SECP256K1_P
    y1_sq = (y1 * y1) % P
    s = (4 * x1 * y1_sq) % P
    m = (3 * x1 * x1) % P
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % P
    z3 = (2 * y1 * z1) % P
    return (x3, y3, z3)


def _jac_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    P = _SECP256K1_P
    z1_sq = (z1 * z1) % P
    z2_sq = (z2 * z2) % P
    u1 = (x1 * z2_sq) % P
    u2 = (x2 * z1_sq) % P
    s1 = (y1 * z2_sq * z2) % P
    s2 = (y2 * z1_sq * z1) % P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jac_double(p1)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    h_sq = (h * h) % P
    h_cu = (h_sq * h) % P
    u1_h_sq = (u1 * h_sq) % P
    x3 = (r * r - h_cu - 2 * u1_h_sq) % P
    y3 = (r * (u1_h_sq - x3) - s1 * h_cu) % P
    z3 = (h * z1 * z2) % P
    return (x3, y3, z3)


def _point_mul(k: int, point: tuple[int, int] | None) -> tuple[int, int] | None:
    if point is None or k == 0:
        return None
    res = (0, 1, 0)
    addend = (point[0], point[1], 1)
    while k > 0:
        if k & 1:
            res = _jac_add(res, addend)
        addend = _jac_double(addend)
        k >>= 1
    x, y, z = res
    if z == 0:
        return None
    P = _SECP256K1_P
    z_inv = pow(z, P - 2, P)
    z_inv2 = (z_inv * z_inv) % P
    return ((x * z_inv2) % P, (y * z_inv2 * z_inv) % P)


def _tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def _parse_signing_key_hex(signing_key_hex: str | None) -> bytes:
    """Valida e decodifica `signing_key_hex` (32 bytes secp256k1) sem expor o segredo."""
    if not isinstance(signing_key_hex, str) or len(signing_key_hex) != 64:
        raise ValueError(
            "signing_key_hex obrigatório: informe exatamente 64 caracteres hexadecimais (32 bytes)."
        )
    try:
        sk_bytes = bytes.fromhex(signing_key_hex)
    except ValueError:
        raise ValueError("signing_key_hex inválido: contém caracteres não hexadecimais.") from None
    if len(sk_bytes) != 32:
        raise ValueError("signing_key_hex inválido: são exigidos exatamente 32 bytes sem espaços.")
    d0 = int.from_bytes(sk_bytes, "big")
    if d0 == 0 or d0 >= _SECP256K1_N:
        raise ValueError(
            "signing_key_hex inválido: chave secreta fora do intervalo válido da curva secp256k1."
        )
    return sk_bytes


def _bip340_sign(msg32: bytes, secret_key_bytes: bytes, aux_rand: bytes) -> tuple[str, str]:
    """Assina um digest de 32 bytes segundo BIP-340 Schnorr e retorna (pubkey_hex, sig_hex)."""
    if len(secret_key_bytes) != 32:
        raise ValueError("Chave secreta BIP-340 deve ter exatamente 32 bytes.")
    d0 = int.from_bytes(secret_key_bytes, "big")
    if d0 == 0 or d0 >= _SECP256K1_N:
        raise ValueError("Chave secreta BIP-340 fora do intervalo válido da curva secp256k1.")
    cached = _PUBKEY_CACHE.get(d0)
    if cached is not None:
        d, pk_bytes = cached
    else:
        P = _point_mul(d0, _SECP256K1_G)
        assert P is not None
        d = d0 if (P[1] % 2 == 0) else (_SECP256K1_N - d0)
        pk_bytes = P[0].to_bytes(32, "big")
        _PUBKEY_CACHE[d0] = (d, pk_bytes)

    t = bytes(a ^ b for a, b in zip(d.to_bytes(32, "big"), _tagged_hash("BIP0340/aux", aux_rand)))
    rand = _tagged_hash("BIP0340/nonce", t + pk_bytes + msg32)
    k0 = int.from_bytes(rand, "big") % _SECP256K1_N
    if k0 == 0:
        k0 = 1
    R = _point_mul(k0, _SECP256K1_G)
    assert R is not None
    k = k0 if (R[1] % 2 == 0) else (_SECP256K1_N - k0)
    r_bytes = R[0].to_bytes(32, "big")
    e = (
        int.from_bytes(_tagged_hash("BIP0340/challenge", r_bytes + pk_bytes + msg32), "big")
        % _SECP256K1_N
    )
    s = (k + e * d) % _SECP256K1_N
    sig_bytes = r_bytes + s.to_bytes(32, "big")
    return pk_bytes.hex(), sig_bytes.hex()


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _scale_metric(value: float, name: str) -> int:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValueError(f"Métrica '{name}' deve ser um número finito, obtido {value!r}.")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"Métrica '{name}' não é finita: {value!r}.")
    # Arredondamento half-to-even compatível com Rust `scale_metric`
    return int(round(fval * METRIC_SCALE))


def _blake3_hex(data: bytes) -> str:
    return blake3.blake3(data).hexdigest()


def _blake3_bytes(data: bytes) -> bytes:
    return blake3.blake3(data).digest()


def _compute_transition_hash(
    previous_hash: bytes, winding_index: int, canonical_delta: bytes
) -> bytes:
    data = previous_hash + int(winding_index).to_bytes(8, "big", signed=False) + canonical_delta
    return _blake3_bytes(data)


def _resolve_bip340_signing_key(
    *,
    signing_key_hex: str | None,
    key_provider: KeyProvider | None,
    policy: VerificationPolicy,
) -> bytes:
    """Resolve e valida a chave secreta BIP-340 segundo `VerificationPolicy` e `KeyProvider`.

    Nunca deriva chaves secretas de `seed`, `mode` ou qualquer dado público.
    """
    if signing_key_hex is not None:
        return parse_bip340_secret_key_hex(signing_key_hex)

    if key_provider is not None:
        if policy.is_production and getattr(key_provider, "is_ephemeral", False):
            raise KeyProviderError(
                "Provedor de chaves efêmero não é permitido sob política de produção."
            )
        candidate = key_provider.get_bip340_signing_key()
        if candidate is not None:
            return validate_bip340_secret_key_bytes(candidate)
        if policy.allow_ephemeral_signing_key and not policy.is_production:
            return generate_ephemeral_bip340_secret_key()
        raise KeyProviderError(
            "Chave de assinatura BIP-340 ausente no KeyProvider sob política estrita."
        )

    if policy.allow_ephemeral_signing_key and not policy.is_production:
        return generate_ephemeral_bip340_secret_key()

    raise KeyProviderError(
        "Chave de assinatura BIP-340 obrigatória sob política estrita; "
        "forneça signing_key_hex ou key_provider."
    )


def build_rsi_evidence_bundle(
    trajectories: Sequence[dict[str, Any]],
    *,
    mode: str = "rlvr",
    optimizer: str = "quadratic_rlvr",
    dim: int = 4,
    seed: int = 0,
    quasi_periodic_modulus: int = 1024,
    script_version: str = "0.7.3",
    timestamp: str = "2026-01-01T00:00:00Z",
    created_at: int = 1_767_225_600,
    convergence_bounds: dict[str, int] | None = None,
    signing_key_hex: str | None = None,
    key_provider: KeyProvider | None = None,
    policy: VerificationPolicy | None = None,
) -> dict[str, Any]:
    """Converte trajetórias de treino em um `RsiEvidenceBundle` v2 verificável por `arkhe_ann_py`."""
    active_policy = policy if policy is not None else VerificationPolicy.strict()
    if not trajectories:
        raise ValueError(
            "Não é possível construir pacote de evidências RSI a partir de trajetórias vazias."
        )
    if quasi_periodic_modulus <= 0:
        raise ValueError("quasi_periodic_modulus deve ser > 0.")
    sk_bytes = _parse_signing_key_hex(signing_key_hex)

    sk_bytes = _resolve_bip340_signing_key(
        signing_key_hex=signing_key_hex,
        key_provider=key_provider,
        policy=active_policy,
    )

    bounds = dict(DEFAULT_CONVERGENCE_BOUNDS)
    if convergence_bounds is not None:
        bounds.update({k: int(v) for k, v in convergence_bounds.items()})

    acc_hash = b"\x00" * 32
    winding_index = 0
    steps: list[dict[str, Any]] = []
    concatenated_delta_digests = bytearray()

    last_purity = 1.0
    last_visibility = 1.0
    last_effective_rank = float(dim)
    prev_loss_e6: int | None = None
    ema_loss: float | None = None

    for idx, item in enumerate(trajectories, start=1):
        if "loss" in item:
            raw_loss = item["loss"]
            if (
                not isinstance(raw_loss, (int, float))
                or isinstance(raw_loss, bool)
                or not math.isfinite(float(raw_loss))
            ):
                raise ValueError(f"Perda não finita no passo {idx}: {raw_loss!r}")
            loss = max(0.0, float(raw_loss))
            reward = float(item.get("reward", max(0.0, 1.0 - loss)))
            ema_loss = loss
        else:
            raw_reward = item.get("reward", 0.0)
            if (
                not isinstance(raw_reward, (int, float))
                or isinstance(raw_reward, bool)
                or not math.isfinite(float(raw_reward))
            ):
                raise ValueError(f"Recompensa não finita no passo {idx}: {raw_reward!r}")
            reward = float(raw_reward)
            inst_loss = max(0.0, 1.0 - reward)
            if ema_loss is None:
                ema_loss = inst_loss
            else:
                ema_loss = 0.92 * ema_loss + 0.08 * inst_loss
            loss = ema_loss

        grad_norm = float(item.get("grad_norm", loss))
        entropy = float(item.get("entropy", 0.5 if reward == 0.0 else 0.1))
        purity = float(item.get("purity", 1.0 if reward > 0.0 else 0.5))
        visibility = float(item.get("visibility", 1.0))
        effective_rank = float(item.get("effective_rank", float(dim)))
        weight_norm = float(item.get("weight_norm", 1.0))

        last_purity = purity
        last_visibility = visibility
        last_effective_rank = effective_rank

        loss_e6 = _scale_metric(loss, "loss")
        loss_delta_e6 = 0 if prev_loss_e6 is None else (loss_e6 - prev_loss_e6)
        prev_loss_e6 = loss_e6

        canonical_metrics = {
            "effective_rank_e6": _scale_metric(effective_rank, "effective_rank"),
            "entropy_e6": _scale_metric(entropy, "entropy"),
            "grad_norm_e6": _scale_metric(grad_norm, "grad_norm"),
            "loss_delta_e6": loss_delta_e6,
            "loss_e6": loss_e6,
            "purity_e6": _scale_metric(purity, "purity"),
            "visibility_e6": _scale_metric(visibility, "visibility"),
            "weight_norm_e6": _scale_metric(weight_norm, "weight_norm"),
        }
        metric_delta_hash = _blake3_hex(_canonical_json_bytes(canonical_metrics))

        if isinstance(item.get("param_delta_hash"), str) and len(item["param_delta_hash"]) == 64:
            param_delta_hash = item["param_delta_hash"]
        else:
            param_summary = {
                "episode": int(item.get("episode", idx - 1)),
                "kind": str(item.get("kind", "unknown")),
                "reward_e6": _scale_metric(reward, "reward"),
            }
            param_delta_hash = _blake3_hex(_canonical_json_bytes(param_summary))

        payload = {
            "effective_rank_e6": canonical_metrics["effective_rank_e6"],
            "entropy_e6": canonical_metrics["entropy_e6"],
            "grad_norm_e6": canonical_metrics["grad_norm_e6"],
            "loss_delta_e6": canonical_metrics["loss_delta_e6"],
            "loss_e6": canonical_metrics["loss_e6"],
            "metric_delta_hash": metric_delta_hash,
            "mode": mode,
            "optimizer": optimizer,
            "param_delta_hash": param_delta_hash,
            "purity_e6": canonical_metrics["purity_e6"],
            "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
            "script_version": script_version,
            "step_index": idx,
            "visibility_e6": canonical_metrics["visibility_e6"],
            "weight_norm_e6": canonical_metrics["weight_norm_e6"],
        }

        canonical_delta = _canonical_json_bytes(payload)
        delta_digest_bytes = _blake3_bytes(canonical_delta)
        delta_digest_hex = delta_digest_bytes.hex()
        concatenated_delta_digests.extend(delta_digest_bytes)

        previous_acc_hex = acc_hash.hex()
        next_index = (winding_index + 1) % quasi_periodic_modulus
        next_acc_hash = _compute_transition_hash(acc_hash, next_index, canonical_delta)

        steps.append(
            {
                "accumulator_hash": next_acc_hash.hex(),
                "delta_digest": delta_digest_hex,
                "payload": payload,
                "previous_accumulator_hash": previous_acc_hex,
                "winding_index": next_index,
            }
        )

        acc_hash = next_acc_hash
        winding_index = next_index

    final_accumulator_hash = acc_hash.hex()
    delta_bundle_digest = _blake3_hex(bytes(concatenated_delta_digests))
    policy_digest = _blake3_hex(
        _canonical_json_bytes(
            {
                "max_entropy_fp": bounds["max_entropy_fp"],
                "max_loss_delta_fp": bounds["max_loss_delta_fp"],
                "max_weight_norm_fp": bounds["max_weight_norm_fp"],
                "min_entropy_fp": bounds["min_entropy_fp"],
            }
        )
    )
    bundle_header_digest = _blake3_hex(
        _canonical_json_bytes(
            {
                "dim": int(dim),
                "mode": mode,
                "n_samples": len(trajectories),
                "optimizer": optimizer,
                "quasi_periodic_modulus": int(quasi_periodic_modulus),
                "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
                "script_version": script_version,
                "seed": int(seed),
                "step_count": len(steps),
            }
        )
    )

    s_measure = max(0.0, min(1.0, last_purity))
    nostr_state = {
        "bundle_header_digest": bundle_header_digest,
        "dim": int(dim),
        "effective_rank_e6": _scale_metric(last_effective_rank, "effective_rank"),
        "mode": mode,
        "purity_e6": _scale_metric(last_purity, "purity"),
        "s_measure_e6": _scale_metric(s_measure, "s_measure"),
        "timestamp": timestamp,
        "version": script_version,
        "visibility_e6": _scale_metric(last_visibility, "visibility"),
    }
    state_digest = _blake3_hex(_canonical_json_bytes(nostr_state))

    nostr_content = {
        "accumulator_hash": final_accumulator_hash,
        "bundle_header_digest": bundle_header_digest,
        "delta_bundle_digest": delta_bundle_digest,
        "dim": int(dim),
        "effective_rank": last_effective_rank,
        "mode": mode,
        "policy_digest": policy_digest,
        "purity": last_purity,
        "s_measure": s_measure,
        "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
        "state_digest": state_digest,
        "timestamp": timestamp,
        "version": script_version,
        "visibility": last_visibility,
    }
    nostr_content_str = json.dumps(nostr_content, sort_keys=True, separators=(",", ":"))
    tags = [
        ["d", f"arkhe-rsi:{script_version}:{mode}"],
        ["schema", RSI_STEP_DELTA_SCHEMA_VERSION],
    ]
    if not active_policy.is_production:
        tags.append(["policy_profile", active_policy.profile_name])
        tags.append([NON_PRODUCTION_TAG[0], NON_PRODUCTION_TAG[1]])

    # Deriva chave pública BIP-340 antes de calcular o event_id NIP-01
    d0 = int.from_bytes(sk_bytes, "big")
    P = _point_mul(d0, _SECP256K1_G)
    assert P is not None
    pubkey_hex = P[0].to_bytes(32, "big").hex()

    nip01_serialized = json.dumps(
        [0, pubkey_hex, int(created_at), 39000, tags, nostr_content_str],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    event_id_bytes = hashlib.sha256(nip01_serialized).digest()
    event_id_hex = event_id_bytes.hex()
    aux_rand = os.urandom(32)
    signed_pubkey_hex, sig_hex = _bip340_sign(event_id_bytes, sk_bytes, aux_rand)
    assert signed_pubkey_hex == pubkey_hex

    return {
        "convergence_bounds": bounds,
        "dim": int(dim),
        "final_accumulator_hash": final_accumulator_hash,
        "mode": mode,
        "n_samples": len(trajectories),
        "nostr_event": {
            "content": nostr_content_str,
            "created_at": int(created_at),
            "id": event_id_hex,
            "kind": 39000,
            "pubkey": pubkey_hex,
            "sig": sig_hex,
            "tags": tags,
        },
        "optimizer": optimizer,
        "quasi_periodic_modulus": int(quasi_periodic_modulus),
        "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
        "script_version": script_version,
        "seed": int(seed),
        "steps": steps,
    }


def compute_eval_verdict_digest(bundle: dict[str, Any]) -> str:
    """Retorna o digest BLAKE3 canônico de 32 bytes (64 hex) do acumulador final."""
    final_hash = bundle.get("final_accumulator_hash")
    if not isinstance(final_hash, str) or len(final_hash) != 64:
        raise ValueError("Pacote RSI inválido: final_accumulator_hash ausente ou malformado.")
    bytes.fromhex(final_hash)
    return final_hash
