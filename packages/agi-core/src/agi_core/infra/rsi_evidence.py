"""Canonical RSI step-delta evidence schema matching `arkhe-ann-spec/src/rsi_evidence.rs`.

Produces byte-for-byte identical compact UTF-8 JSON and BLAKE3 digests to the Rust
`RsiStepDeltaPayload`, `WindingAccumulatorState`, and `verify_rsi_evidence_bundle`.
"""

from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Union

import blake3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

RSI_STEP_DELTA_SCHEMA_VERSION = "arkhe.rsi.step_delta.v1"
NOSTR_EVENT_SIGNING_DOMAIN = "arkhe.rsi.nostr_event.ed25519.v1"
METRIC_SCALE = 1_000_000.0
ZERO_DIGEST_HEX = "00" * 32


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to canonical compact UTF-8 JSON with sorted keys."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def blake3_hex(data: bytes) -> str:
    return blake3.blake3(data).hexdigest()


def scale_metric(value: float) -> int:
    """Scale a finite float by 1e6 matching Rust's `(value * 1_000_000.0).round() as i64`."""
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
        raise ValueError(f"Métrica de ponto flutuante não finita: {value!r}")
    scaled = float(value) * METRIC_SCALE
    if scaled >= 0.0:
        return int(math.floor(scaled + 0.5))
    return int(math.ceil(scaled - 0.5))


@dataclass(frozen=True)
class RsiStepDeltaPayload:
    effective_rank_e6: int
    entropy_e6: int
    grad_norm_e6: int
    loss_e6: int
    metric_delta_hash: str
    mode: str
    optimizer: str
    param_delta_hash: str
    purity_e6: int
    schema_version: str
    script_version: str
    step_index: int
    visibility_e6: int

    def compute_metric_delta_hash(self) -> str:
        metrics = {
            "effective_rank_e6": self.effective_rank_e6,
            "entropy_e6": self.entropy_e6,
            "grad_norm_e6": self.grad_norm_e6,
            "loss_e6": self.loss_e6,
            "purity_e6": self.purity_e6,
            "visibility_e6": self.visibility_e6,
        }
        return blake3_hex(canonical_json_bytes(metrics))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "effective_rank_e6": self.effective_rank_e6,
            "entropy_e6": self.entropy_e6,
            "grad_norm_e6": self.grad_norm_e6,
            "loss_e6": self.loss_e6,
            "metric_delta_hash": self.metric_delta_hash,
            "mode": self.mode,
            "optimizer": self.optimizer,
            "param_delta_hash": self.param_delta_hash,
            "purity_e6": self.purity_e6,
            "schema_version": self.schema_version,
            "script_version": self.script_version,
            "step_index": self.step_index,
            "visibility_e6": self.visibility_e6,
        }

    def to_canonical_json_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    def delta_digest_hex(self) -> str:
        return blake3_hex(self.to_canonical_json_bytes())


@dataclass(frozen=True)
class RsiStepDeltaRecord:
    accumulator_hash: str
    delta_digest: str
    payload: RsiStepDeltaPayload
    previous_accumulator_hash: str
    winding_index: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "accumulator_hash": self.accumulator_hash,
            "delta_digest": self.delta_digest,
            "payload": self.payload.to_dict(),
            "previous_accumulator_hash": self.previous_accumulator_hash,
            "winding_index": self.winding_index,
        }


def compute_nostr_state_digest(
    *,
    dim: int,
    effective_rank: float,
    mode: str,
    purity: float,
    s_measure: float,
    version: str,
    visibility: float,
) -> str:
    canonical = {
        "dim": dim,
        "effective_rank_e6": scale_metric(effective_rank),
        "mode": mode,
        "purity_e6": scale_metric(purity),
        "s_measure_e6": scale_metric(s_measure),
        "version": version,
        "visibility_e6": scale_metric(visibility),
    }
    return blake3_hex(canonical_json_bytes(canonical))


def compute_transition_hash(previous_hash_hex: str, step: int, delta_bytes: bytes) -> str:
    """Matches `WindingAccumulatorState::compute_transition_hash` in `arkhe-ann-spec`."""
    prev_bytes = bytes.fromhex(previous_hash_hex)
    if len(prev_bytes) != 32:
        raise ValueError("previous_hash_hex deve possuir exatamente 32 bytes")
    data = prev_bytes + int(step).to_bytes(8, byteorder="big", signed=False) + delta_bytes
    return blake3_hex(data)


def _coerce_ed25519_signing_key(
    signing_key: Union[Ed25519PrivateKey, str, bytes],
) -> Ed25519PrivateKey:
    if isinstance(signing_key, Ed25519PrivateKey):
        return signing_key
    if isinstance(signing_key, str):
        raw = bytes.fromhex(signing_key)
    elif isinstance(signing_key, (bytes, bytearray)):
        raw = bytes(signing_key)
    else:
        raise TypeError("signing_key deve ser Ed25519PrivateKey, str hexadecimal ou bytes")
    if len(raw) != 32:
        raise ValueError("signing_key Ed25519 deve possuir exatamente 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(raw)


def sign_nostr_event(
    nostr_event: Dict[str, Any],
    signing_key: Union[Ed25519PrivateKey, str, bytes],
    *,
    created_at: Optional[int] = None,
) -> Dict[str, Any]:
    """Sign `RsiNostrEvent` with Ed25519 matching `arkhe_ann_spec::RsiNostrEvent::sign`."""
    sk = _coerce_ed25519_signing_key(signing_key)
    pubkey_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    ts_unix = int(time.time()) if created_at is None else int(created_at)
    content = nostr_event["content"]

    canonical_payload = {
        "accumulator_hash": content["accumulator_hash"],
        "created_at": ts_unix,
        "delta_bundle_digest": content["delta_bundle_digest"],
        "domain": NOSTR_EVENT_SIGNING_DOMAIN,
        "kind": int(nostr_event["kind"]),
        "pubkey": pubkey_hex,
        "schema_version": content["schema_version"],
        "state_digest": content["state_digest"],
        "timestamp": content["timestamp"],
    }
    signing_bytes = canonical_json_bytes(canonical_payload)
    signature_hex = sk.sign(signing_bytes).hex()

    nostr_event["created_at"] = ts_unix
    nostr_event["pubkey"] = pubkey_hex
    nostr_event["signature"] = signature_hex
    return nostr_event


def build_rsi_evidence_bundle(
    step_telemetry: Sequence[Dict[str, Any]],
    *,
    dim: int = 4,
    mode: str = "quadratic_rlvr",
    optimizer: str = "policy_gradient",
    script_version: str = "0.7.3",
    seed: int = 0,
    quasi_periodic_modulus: int = 64,
    timestamp: Optional[str] = None,
    signing_key: Optional[Union[Ed25519PrivateKey, str, bytes]] = None,
    created_at: Optional[int] = None,
) -> Dict[str, Any]:
    """Build a canonical `RsiEvidenceBundle` dictionary accepted by Rust `verify_rsi_evidence_bundle_with_policy`."""
    if not step_telemetry:
        raise ValueError("step_telemetry não pode ser vazio")
    if quasi_periodic_modulus <= 0:
        raise ValueError("quasi_periodic_modulus deve ser > 0")

    acc_hash = ZERO_DIGEST_HEX
    winding_index = 0
    records: List[Dict[str, Any]] = []
    concatenated_delta_digests = bytearray()

    last_effective_rank = 1.0
    last_purity = 1.0
    last_visibility = 1.0
    last_s_measure = 1.0

    for idx, item in enumerate(step_telemetry, start=1):
        effective_rank = float(item.get("effective_rank", 1.0))
        entropy = float(item.get("entropy", 0.5))
        grad_norm = float(item.get("grad_norm", 0.1))
        loss = float(item.get("loss", 0.0))
        purity = float(item.get("purity", 1.0))
        visibility = float(item.get("visibility", 1.0))
        s_measure = float(item.get("s_measure", 1.0))

        last_effective_rank = effective_rank
        last_purity = purity
        last_visibility = visibility
        last_s_measure = s_measure

        param_delta_hash = item.get("param_delta_hash")
        if not param_delta_hash:
            param_delta_hash = blake3_hex(
                canonical_json_bytes({"step_index": idx, "telemetry": item})
            )

        er_e6 = scale_metric(effective_rank)
        ent_e6 = scale_metric(entropy)
        gn_e6 = scale_metric(grad_norm)
        loss_e6 = scale_metric(loss)
        pur_e6 = scale_metric(purity)
        vis_e6 = scale_metric(visibility)

        metric_hash = blake3_hex(
            canonical_json_bytes(
                {
                    "effective_rank_e6": er_e6,
                    "entropy_e6": ent_e6,
                    "grad_norm_e6": gn_e6,
                    "loss_e6": loss_e6,
                    "purity_e6": pur_e6,
                    "visibility_e6": vis_e6,
                }
            )
        )

        payload = RsiStepDeltaPayload(
            effective_rank_e6=er_e6,
            entropy_e6=ent_e6,
            grad_norm_e6=gn_e6,
            loss_e6=loss_e6,
            metric_delta_hash=metric_hash,
            mode=mode,
            optimizer=optimizer,
            param_delta_hash=param_delta_hash,
            purity_e6=pur_e6,
            schema_version=RSI_STEP_DELTA_SCHEMA_VERSION,
            script_version=script_version,
            step_index=idx,
            visibility_e6=vis_e6,
        )

        canonical_delta = payload.to_canonical_json_bytes()
        delta_digest = blake3_hex(canonical_delta)
        concatenated_delta_digests.extend(bytes.fromhex(delta_digest))

        next_winding = (winding_index + 1) % quasi_periodic_modulus
        next_acc_hash = compute_transition_hash(acc_hash, next_winding, canonical_delta)

        record = RsiStepDeltaRecord(
            accumulator_hash=next_acc_hash,
            delta_digest=delta_digest,
            payload=payload,
            previous_accumulator_hash=acc_hash,
            winding_index=next_winding,
        )
        records.append(record.to_dict())

        winding_index = next_winding
        acc_hash = next_acc_hash

    delta_bundle_digest = blake3_hex(bytes(concatenated_delta_digests))
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    state_digest = compute_nostr_state_digest(
        dim=dim,
        effective_rank=last_effective_rank,
        mode=mode,
        purity=last_purity,
        s_measure=last_s_measure,
        version=script_version,
        visibility=last_visibility,
    )

    nostr_event: Dict[str, Any] = {
        "content": {
            "accumulator_hash": acc_hash,
            "delta_bundle_digest": delta_bundle_digest,
            "dim": dim,
            "effective_rank": last_effective_rank,
            "lambda_ratio": None,
            "mode": mode,
            "purity": last_purity,
            "s_measure": last_s_measure,
            "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
            "state_digest": state_digest,
            "timestamp": ts,
            "version": script_version,
            "visibility": last_visibility,
        },
        "created_at": None,
        "kind": 39000,
        "pubkey": None,
        "signature": None,
    }
    if signing_key is not None:
        sign_nostr_event(nostr_event, signing_key, created_at=created_at)

    return {
        "dim": dim,
        "final_accumulator_hash": acc_hash,
        "mode": mode,
        "n_samples": len(records),
        "nostr_event": nostr_event,
        "optimizer": optimizer,
        "quasi_periodic_modulus": quasi_periodic_modulus,
        "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
        "script_version": script_version,
        "seed": seed,
        "steps": records,
    }
