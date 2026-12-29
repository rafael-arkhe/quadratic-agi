#!/usr/bin/env python3
"""
v0.6.16 Domain Semantics & Replay Engine (Contracts B & C).

Implements deterministic, closed-schema, Ed25519-authenticated semantic
validation across all 8 ledger event kinds:
  1. EVIDENCE_REGISTERED
  2. EVIDENCE_ADJUDICATED (requires superseded_by_evidence_id when SUPERSEDED)
  3. M4_RECEIPT_RECORDED (fail-closed content_integrity + direct raw content_digest check)
  4. HYPOTHESIS_TRANSITION (CREATE, UPDATE_EVIDENCE, ARCHIVE, RESOLVE, REACTIVATE, REOPEN)
  5. DEPENDENCY_REGISTERED (cycle-free)
  6. DEPENDENCY_CLOSED (must exist & be open)
  7. MANDATORY_INVESTIGATION_OPENED (unique investigation_id)
  8. MANDATORY_INVESTIGATION_CLOSED (must exist, be open, and match hypothesis_id)
"""

import copy

from agi_core.aaca_ledger.contracts import (
    EVENT_SIGN_DOMAIN,
    POLICY_VERSION,
    strict_json_loads,
)
from agi_core.aaca_ledger.crypto_and_locks_v0616 import (
    AdjudicationError,
    AuthorityTrustStore,
    IntegrityError,
    PrincipalSigner,
    is_hex64,
    is_nonneg_int,
    sha256_bytes,
    sha256_json,
    validate_identifier,
)

POLARITY_ENUM = frozenset({"SUPPORT", "CONTRADICT", "NEUTRAL"})
QUAL_ENUM = frozenset({"UNQUALIFIED", "PENDING", "QUALIFIED"})
ADJ_ENUM = frozenset({"PENDING", "ACCEPTED", "REJECTED", "SUPERSEDED"})
NAMESPACE_ENUM = frozenset({"EMPIRICAL_UNVERIFIED", "SYNTHETIC_PIPELINE_CHECK"})
REASON_CODES = frozenset(
    {
        "INIT",
        "SNAP",
        "DONE",
        "PRUNE",
        "REACTIVATE_NEW_EVIDENCE",
        "REOPEN_CHALLENGE",
        "POST_RECOVERY",
        "CONCLUDED",
        "RESOLVED",
        "RACE",
    }
)

KNOWN_EVENT_KINDS = frozenset(
    {
        "EVIDENCE_REGISTERED",
        "EVIDENCE_ADJUDICATED",
        "M4_RECEIPT_RECORDED",
        "HYPOTHESIS_TRANSITION",
        "DEPENDENCY_REGISTERED",
        "DEPENDENCY_CLOSED",
        "MANDATORY_INVESTIGATION_OPENED",
        "MANDATORY_INVESTIGATION_CLOSED",
    }
)

ALLOWED_HYP_TRANSITIONS = {
    (None, "CREATE"): "ACTIVE",
    ("ACTIVE", "UPDATE_EVIDENCE"): "ACTIVE",
    ("ACTIVE", "ARCHIVE"): "ARCHIVED",
    ("ACTIVE", "RESOLVE"): "RESOLVED",
    ("ARCHIVED", "REACTIVATE"): "ACTIVE",
    ("RESOLVED", "REOPEN"): "ACTIVE",
}

ALLOWED_ADJ_TRANSITIONS = frozenset(
    {
        ("PENDING", "ACCEPTED"),
        ("PENDING", "REJECTED"),
        ("PENDING", "SUPERSEDED"),
        ("ACCEPTED", "SUPERSEDED"),
        ("ACCEPTED", "REJECTED"),
    }
)

ALLOWED_QUAL_ADJ_PAIRS = frozenset(
    {
        ("UNQUALIFIED", "PENDING"),
        ("PENDING", "PENDING"),
        ("QUALIFIED", "ACCEPTED"),
        ("QUALIFIED", "REJECTED"),
        ("QUALIFIED", "SUPERSEDED"),
    }
)

EVENT_KIND_TO_OP = {
    "EVIDENCE_REGISTERED": "REGISTER_EVIDENCE",
    "EVIDENCE_ADJUDICATED": "ADJUDICATE_EVIDENCE",
    "M4_RECEIPT_RECORDED": "ISSUE_RECEIPT",
    "HYPOTHESIS_TRANSITION": "TRANSITION_HYPOTHESIS",
    "DEPENDENCY_REGISTERED": "MANAGE_DEPENDENCY",
    "DEPENDENCY_CLOSED": "MANAGE_DEPENDENCY",
    "MANDATORY_INVESTIGATION_OPENED": "MANAGE_INVESTIGATION",
    "MANDATORY_INVESTIGATION_CLOSED": "MANAGE_INVESTIGATION",
}


def validate_adj_transition(
    cur_adj: str,
    next_adj: object,
    next_qual: object,
    superseded_by_eid: str | None,
    evidence_map: dict,
    target_h_id: str,
    self_eid: str,
) -> None:
    if cur_adj not in ADJ_ENUM or next_adj not in ADJ_ENUM or next_qual not in QUAL_ENUM:
        raise AdjudicationError("INVALID_EVIDENCE_ENUM")
    if (cur_adj, next_adj) not in ALLOWED_ADJ_TRANSITIONS:
        raise AdjudicationError(f"FORBIDDEN_ADJ_TRANSITION ({cur_adj}->{next_adj})")
    if (next_qual, next_adj) not in ALLOWED_QUAL_ADJ_PAIRS:
        raise AdjudicationError(f"INCONSISTENT_QUAL_ADJ_PAIR ({next_qual}, {next_adj})")
    if next_adj == "SUPERSEDED":
        if (
            not isinstance(superseded_by_eid, str)
            or superseded_by_eid == self_eid
            or superseded_by_eid not in evidence_map
        ):
            raise AdjudicationError("SUPERSEDED_REQUIRES_VALID_REPLACEMENT_EVIDENCE")
        if evidence_map[superseded_by_eid].get("target_hypothesis_id") != target_h_id:
            raise AdjudicationError("SUPERSEDED_REPLACEMENT_HYPOTHESIS_MISMATCH")
    else:
        if superseded_by_eid is not None:
            raise AdjudicationError("SUPERSEDED_BY_FORBIDDEN_UNLESS_SUPERSEDED")


def compute_m4_pass(evidence_map: dict, ev_ids: list) -> bool:
    """
    Fail-closed M4 evaluator with zero implicit preconditions:
      - Validates ev_ids is a duplicate-free list of strings.
      - Recomputes raw_content SHA-256 directly and enforces DIGEST_MATCH.
      - Requires QUALIFIED for both SUPPORT acceptance and CONTRADICT dismissal.
    """
    if not isinstance(ev_ids, list) or any(not isinstance(x, str) for x in ev_ids):
        raise AdjudicationError("EV_IDS_MUST_BE_STRING_LIST")
    if len(set(ev_ids)) != len(ev_ids):
        raise AdjudicationError("DUPLICATE_EVIDENCE_IDS_IN_M4_LIST")
    q_sup = 0
    for e in ev_ids:
        if e not in evidence_map:
            raise AdjudicationError(f"MISSING_EVIDENCE_REFERENCE ({e})")
        rec = evidence_map[e]
        if not isinstance(rec, dict):
            raise AdjudicationError(f"MALFORMED_EVIDENCE_RECORD ({e})")
        pol = rec.get("polarity")
        q_st = rec.get("qualification_status")
        a_st = rec.get("adjudication_status")
        ns = rec.get("evidence_namespace")
        if pol not in POLARITY_ENUM or q_st not in QUAL_ENUM or a_st not in ADJ_ENUM:
            raise AdjudicationError("UNKNOWN_EVIDENCE_ENUM")
        if rec.get("content_integrity") != "DIGEST_MATCH":
            raise AdjudicationError(f"INVALID_CONTENT_INTEGRITY ({e})")
        raw = rec.get("raw_content")
        if not isinstance(raw, str) or sha256_bytes(raw.encode("utf-8")) != rec.get(
            "content_digest"
        ):
            raise AdjudicationError(f"RAW_CONTENT_DIGEST_VERIFICATION_FAILED ({e})")
        if (q_st, a_st) not in ALLOWED_QUAL_ADJ_PAIRS:
            raise AdjudicationError(f"INCONSISTENT_QUAL_ADJ_PAIR ({q_st}, {a_st})")
        if ns not in NAMESPACE_ENUM:
            raise AdjudicationError("UNAUTHORIZED_NAMESPACE")
        if ns == "SYNTHETIC_PIPELINE_CHECK":
            continue
        if pol == "CONTRADICT" and not (q_st == "QUALIFIED" and a_st in {"REJECTED", "SUPERSEDED"}):
            return False
        if pol == "SUPPORT" and q_st == "QUALIFIED" and a_st == "ACCEPTED":
            q_sup += 1
    return q_sup > 0


def _has_dep_path(deps: dict[str, set[str]], start: str, target: str) -> bool:
    stack = [start]
    visited: set[str] = set()
    while stack:
        cur = stack.pop()
        if cur == target:
            return True
        if cur in visited:
            continue
        visited.add(cur)
        stack.extend(deps.get(cur, set()))
    return False


class ProjectionV0616:
    def __init__(self):
        self.events: list[dict] = []
        self.event_by_id: dict[str, dict] = {}
        self.evidence: dict[str, dict] = {}
        self.ev_by_h: dict[str, list[str]] = {}
        self.ev_set_ver: dict[str, int] = {}
        self.receipts: dict[str, dict] = {}
        self.versions: dict[tuple[str, int], dict] = {}
        self.latest_version: dict[str, int] = {}
        self.ep_counter: dict[str, int] = {}
        self.dependencies: dict[str, set[str]] = {}  # depends_on_h -> set(dependent_h)
        self.open_investigations: dict[str, str] = {}  # inv_id -> h_id

    def head_digest(self) -> str:
        return self.events[-1]["event_digest"] if self.events else "GENESIS"

    def ev_snapshot(self, h_id: str) -> dict:
        ev_ids = sorted(self.ev_by_h.get(h_id, []))
        digs = {e: self.evidence[e]["state_digest"] for e in ev_ids}
        return {
            "evidence_set_version": self.ev_set_ver.get(h_id, 0),
            "evidence_set_digest": sha256_json(digs),
            "evidence_ids": ev_ids,
        }


def sign_and_finalize_event(ev_core: dict, prev_digest: str, signer: PrincipalSigner) -> dict:
    ev = copy.deepcopy(ev_core)
    ev["actor_principal_id"] = signer.principal_id
    ev["actor_role"] = signer.role
    ev["previous_event_digest"] = prev_digest
    ev["actor_signature_ed25519"] = signer.sign_obj(EVENT_SIGN_DOMAIN, ev)
    ev["event_digest"] = sha256_json(ev)
    return ev


def apply_event_semantic(
    proj: ProjectionV0616,
    ev: dict,
    expected_prev: str,
    trust_store: AuthorityTrustStore,
) -> str:
    """Single source of truth for cryptographic + Ed25519 + domain semantic replay."""
    if not isinstance(ev, dict):
        raise IntegrityError("EVENT_MUST_BE_DICT")
    eid = ev.get("event_id")
    validate_identifier(eid, "event_id")
    if eid in proj.event_by_id:
        raise IntegrityError(f"DUPLICATE_EVENT_ID ({eid})")
    if ev.get("previous_event_digest") != expected_prev:
        raise IntegrityError("PREVIOUS_EVENT_DIGEST_MISMATCH")
    if ev.get("policy_version") != POLICY_VERSION:
        raise IntegrityError(f"POLICY_VERSION_MISMATCH ({ev.get('policy_version')})")

    d = copy.deepcopy(ev)
    st_dig = d.pop("event_digest", None)
    if not is_hex64(st_dig) or sha256_json(d) != st_dig:
        raise IntegrityError("BAD_EVENT_DIGEST")

    ek = ev.get("event_kind")
    if ek not in KNOWN_EVENT_KINDS:
        raise IntegrityError(f"UNHANDLED_EVENT_KIND ({ek})")

    # Verify per-principal Ed25519 signature & role authorization!
    sig_hex = d.pop("actor_signature_ed25519", None)
    trust_store.verify_action_signature(
        operation=EVENT_KIND_TO_OP[ek],
        principal_id=ev.get("actor_principal_id"),
        claimed_role=ev.get("actor_role"),
        domain_tag=EVENT_SIGN_DOMAIN,
        signed_payload=d,
        signature_hex=sig_hex,
    )

    if ek == "EVIDENCE_REGISTERED":
        ev_id = validate_identifier(ev.get("evidence_id"), "evidence_id")
        h_id = validate_identifier(ev.get("hypothesis_id"), "hypothesis_id")
        if ev_id in proj.evidence:
            raise IntegrityError(f"DUPLICATE_EVIDENCE_ID ({ev_id})")
        rec = copy.deepcopy(ev.get("evidence_record"))
        if not isinstance(rec, dict):
            raise IntegrityError("EVIDENCE_RECORD_MUST_BE_DICT")
        if rec.get("evidence_namespace") not in NAMESPACE_ENUM:
            raise AdjudicationError("UNAUTHORIZED_NAMESPACE")
        if (
            rec.get("evidence_id") != ev_id
            or rec.get("target_hypothesis_id") != h_id
            or rec.get("polarity") not in POLARITY_ENUM
        ):
            raise IntegrityError("EVIDENCE_ENVELOPE_MISMATCH")
        if (
            rec.get("qualification_status") != "UNQUALIFIED"
            or rec.get("adjudication_status") != "PENDING"
        ):
            raise IntegrityError("INITIAL_STATUS_MUST_BE_UNQUALIFIED_PENDING")
        if rec.get("superseded_by_evidence_id") is not None:
            raise IntegrityError("INITIAL_SUPERSEDED_BY_MUST_BE_NULL")
        raw = rec.get("raw_content")
        if not isinstance(raw, str) or sha256_bytes(raw.encode("utf-8")) != rec.get(
            "content_digest"
        ):
            raise IntegrityError("RAW_CONTENT_DIGEST_MISMATCH")
        if rec.get("content_integrity") != "DIGEST_MATCH":
            raise IntegrityError("INITIAL_CONTENT_INTEGRITY_INVALID")
        r_nodig = {k: v for k, v in rec.items() if k != "state_digest"}
        if sha256_json(r_nodig) != rec.get("state_digest") or rec.get("state_digest") != ev.get(
            "state_digest"
        ):
            raise IntegrityError("EVIDENCE_DIGEST_MISMATCH")
        proj.evidence[ev_id] = rec
        proj.ev_by_h.setdefault(h_id, []).append(ev_id)
        proj.ev_set_ver[h_id] = proj.ev_set_ver.get(h_id, 0) + 1

    elif ek == "EVIDENCE_ADJUDICATED":
        ev_id = validate_identifier(ev.get("evidence_id"), "evidence_id")
        h_id = validate_identifier(ev.get("hypothesis_id"), "hypothesis_id")
        if ev_id not in proj.evidence:
            raise IntegrityError("MISSING_EVIDENCE_REFERENCE")
        rec = proj.evidence[ev_id]
        if h_id != rec["target_hypothesis_id"]:
            raise IntegrityError("ADJ_HYPOTHESIS_MISMATCH")
        if ev.get("previous_state_digest") != rec["state_digest"]:
            raise IntegrityError("ADJ_PREV_STATE_DIGEST_MISMATCH")
        sup_by = ev.get("superseded_by_evidence_id")
        validate_adj_transition(
            cur_adj=rec["adjudication_status"],
            next_adj=ev.get("adjudication_status"),
            next_qual=ev.get("qualification_status"),
            superseded_by_eid=sup_by,
            evidence_map=proj.evidence,
            target_h_id=h_id,
            self_eid=ev_id,
        )
        updated = copy.deepcopy(rec)
        updated.pop("state_digest", None)
        updated["qualification_status"] = ev["qualification_status"]
        updated["adjudication_status"] = ev["adjudication_status"]
        updated["superseded_by_evidence_id"] = sup_by
        new_dig = sha256_json(updated)
        if new_dig != ev.get("new_state_digest"):
            raise IntegrityError("ADJ_NEW_STATE_DIGEST_MISMATCH")
        updated["state_digest"] = new_dig
        proj.evidence[ev_id] = updated
        proj.ev_set_ver[h_id] = proj.ev_set_ver.get(h_id, 0) + 1

    elif ek == "M4_RECEIPT_RECORDED":
        rid = validate_identifier(ev.get("receipt_id"), "receipt_id")
        h_id = validate_identifier(ev.get("hypothesis_id"), "hypothesis_id")
        if rid in proj.receipts:
            raise IntegrityError(f"DUPLICATE_RECEIPT_ID ({rid})")
        rc = copy.deepcopy(ev.get("receipt"))
        if not isinstance(rc, dict) or not isinstance(rc.get("all_pass"), bool):
            raise IntegrityError("MALFORMED_RECEIPT_OR_NON_BOOL_ALL_PASS")
        if (
            rc.get("receipt_id") != rid
            or rc.get("hypothesis_id") != h_id
            or rc.get("policy_version") != ev.get("policy_version")
            or rc.get("actor_principal_id") != ev.get("actor_principal_id")
            or rc.get("actor_role") != ev.get("actor_role")
        ):
            raise IntegrityError("RECEIPT_ENVELOPE_MISMATCH")
        cur_hv = proj.latest_version.get(h_id, 0)
        if rc.get("state_version_evaluated") != cur_hv:
            raise IntegrityError("RECEIPT_STATE_VERSION_AT_ISSUANCE_MISMATCH")
        r_nodig = {k: v for k, v in rc.items() if k != "receipt_digest"}
        if sha256_json(r_nodig) != rc.get("receipt_digest") or rc.get("receipt_digest") != ev.get(
            "receipt_digest"
        ):
            raise IntegrityError("RECEIPT_DIGEST_MISMATCH")
        snap = proj.ev_snapshot(h_id)
        if (
            rc.get("evidence_set_version") != snap["evidence_set_version"]
            or rc.get("evidence_set_digest") != snap["evidence_set_digest"]
            or rc.get("evidence_ids") != snap["evidence_ids"]
        ):
            raise IntegrityError("RECEIPT_SNAPSHOT_MISMATCH")
        if rc["all_pass"] != compute_m4_pass(proj.evidence, snap["evidence_ids"]):
            raise IntegrityError("RECEIPT_ALL_PASS_SEMANTIC_MISMATCH")
        proj.receipts[rid] = rc

    elif ek == "DEPENDENCY_REGISTERED":
        dep_on = validate_identifier(ev.get("depends_on"), "depends_on")
        dep_by = validate_identifier(ev.get("dependent"), "dependent")
        if dep_on == dep_by or _has_dep_path(proj.dependencies, dep_by, dep_on):
            raise IntegrityError("DEPENDENCY_CYCLE_REJECTED")
        if dep_by in proj.dependencies.get(dep_on, set()):
            raise IntegrityError("DUPLICATE_OPEN_DEPENDENCY")
        proj.dependencies.setdefault(dep_on, set()).add(dep_by)

    elif ek == "DEPENDENCY_CLOSED":
        dep_on = validate_identifier(ev.get("depends_on"), "depends_on")
        dep_by = validate_identifier(ev.get("dependent"), "dependent")
        if ev.get("reason_code") not in REASON_CODES:
            raise IntegrityError("INVALID_REASON_CODE")
        if dep_by not in proj.dependencies.get(dep_on, set()):
            raise IntegrityError("CLOSING_NONEXISTENT_DEPENDENCY")
        proj.dependencies[dep_on].discard(dep_by)
        if not proj.dependencies[dep_on]:
            del proj.dependencies[dep_on]

    elif ek == "MANDATORY_INVESTIGATION_OPENED":
        inv_id = validate_identifier(ev.get("investigation_id"), "investigation_id")
        h_id = validate_identifier(ev.get("hypothesis_id"), "hypothesis_id")
        if inv_id in proj.open_investigations:
            raise IntegrityError(f"INVESTIGATION_ALREADY_OPEN ({inv_id})")
        proj.open_investigations[inv_id] = h_id

    elif ek == "MANDATORY_INVESTIGATION_CLOSED":
        inv_id = validate_identifier(ev.get("investigation_id"), "investigation_id")
        h_id = validate_identifier(ev.get("hypothesis_id"), "hypothesis_id")
        if ev.get("reason_code") not in REASON_CODES:
            raise IntegrityError("INVALID_REASON_CODE")
        if proj.open_investigations.get(inv_id) != h_id:
            raise IntegrityError("CLOSING_NONEXISTENT_OR_MISMATCHED_INVESTIGATION")
        del proj.open_investigations[inv_id]

    elif ek == "HYPOTHESIS_TRANSITION":
        hid = validate_identifier(ev.get("hypothesis_id"), "hypothesis_id")
        fv = ev.get("from_state_version")
        tv = ev.get("to_state_version")
        tt = ev.get("transition_type")
        if ev.get("reason_code") not in REASON_CODES:
            raise IntegrityError(f"INVALID_REASON_CODE ({ev.get('reason_code')!r})")
        if not is_nonneg_int(fv) or not is_nonneg_int(tv):
            raise IntegrityError("INVALID_STATE_VERSION_INT")
        sv = ev.get("state_version_record")
        if not isinstance(sv, dict):
            raise IntegrityError("STATE_VERSION_RECORD_MUST_BE_DICT")
        ev_ids = ev.get("evidence_ids")
        if not isinstance(ev_ids, list) or any(not isinstance(x, str) for x in ev_ids):
            raise IntegrityError("INVALID_TRANSITION_EVIDENCE_IDS")
        for ref_eid in ev_ids:
            if (
                ref_eid not in proj.evidence
                or proj.evidence[ref_eid]["target_hypothesis_id"] != hid
            ):
                raise IntegrityError(f"EVIDENCE_HYPOTHESIS_BINDING_VIOLATION ({ref_eid} -> {hid})")

        cur_ver = proj.latest_version.get(hid, 0)
        if fv != cur_ver or tv != fv + 1:
            raise IntegrityError("VERSION_CONTINUITY_VIOLATION")
        cur_state = proj.versions[(hid, cur_ver)]["epistemic_status"] if cur_ver > 0 else None
        if not isinstance(tt, str) or (cur_state, tt) not in ALLOWED_HYP_TRANSITIONS:
            raise IntegrityError(f"INVALID_TRANSITION ({cur_state}->{tt})")
        expected_next = ALLOWED_HYP_TRANSITIONS[(cur_state, tt)]
        if sv.get("epistemic_status") != expected_next:
            raise IntegrityError("EPISTEMIC_STATUS_MISMATCH")

        if tt == "ARCHIVE":
            if hid in proj.open_investigations.values():
                raise IntegrityError("MANDATORY_INVESTIGATION_OPEN")
            if proj.dependencies.get(hid):
                raise IntegrityError("PENDING_DEPENDENTS_BLOCK_ARCHIVE")
            if any(hid in deps for deps in proj.dependencies.values()):
                raise IntegrityError("OPEN_UPSTREAM_DEPENDENCY_BLOCKS_ARCHIVE")

        if tt == "UPDATE_EVIDENCE":
            snap_ids = proj.ev_snapshot(hid)["evidence_ids"]
            if ev_ids != snap_ids:
                raise IntegrityError("UPDATE_EVIDENCE_SNAPSHOT_MISMATCH")

        if (
            sv.get("hypothesis_id") != hid
            or sv.get("state_version") != tv
            or sv.get("episode_id") != ev.get("episode_id")
            or sv.get("policy_version") != ev.get("policy_version")
            or sv.get("evidence_ids") != ev_ids
        ):
            raise IntegrityError("EVENT_STATE_RECORD_MISMATCH")

        exp_psd = proj.versions[(hid, cur_ver)]["state_digest"] if cur_ver > 0 else None
        if sv.get("previous_state_digest") != exp_psd:
            raise IntegrityError("PREVIOUS_STATE_DIGEST_MISMATCH")

        if tt in {"CREATE", "REACTIVATE", "REOPEN"}:
            proj.ep_counter[hid] = proj.ep_counter.get(hid, 0) + 1
        if hid not in proj.ep_counter:
            raise IntegrityError("MISSING_EPISODE_COUNTER")
        exp_ep = f"{hid}-ep{proj.ep_counter[hid]}"
        if ev.get("episode_id") != exp_ep:
            raise IntegrityError("EPISODE_ID_SEQUENCE_MISMATCH")

        sv_nodig = {k: v for k, v in sv.items() if k != "state_digest"}
        if sha256_json(sv_nodig) != sv.get("state_digest") or sv.get("state_digest") != ev.get(
            "to_state_digest"
        ):
            raise IntegrityError("STATE_DIGEST_MISMATCH")

        if tt == "RESOLVE":
            receipt_id_val = ev.get("receipt_id")
            rc = proj.receipts.get(receipt_id_val) if isinstance(receipt_id_val, str) else None
            snap = proj.ev_snapshot(hid)
            if (
                not rc
                or rc.get("all_pass") is not True
                or rc.get("hypothesis_id") != hid
                or rc.get("state_version_evaluated") != cur_ver
                or rc.get("receipt_digest") != ev.get("receipt_digest")
                or rc.get("evidence_ids") != ev_ids
                or rc.get("evidence_set_version") != snap["evidence_set_version"]
                or rc.get("evidence_set_digest") != snap["evidence_set_digest"]
            ):
                raise IntegrityError("INVALID_OR_STALE_RECEIPT")
        else:
            if ev.get("receipt_id") is not None or ev.get("receipt_digest") is not None:
                raise IntegrityError("UNEXPECTED_RECEIPT_ON_NON_RESOLVE")

        proj.versions[(hid, tv)] = copy.deepcopy(sv)
        proj.latest_version[hid] = tv

    proj.events.append(copy.deepcopy(ev))
    proj.event_by_id[str(eid)] = copy.deepcopy(ev)
    return st_dig


def replay_v0616(path: str, trust_store: AuthorityTrustStore) -> tuple[ProjectionV0616, bytes]:
    """
    Replays the entire JSONL ledger file strictly:
      - Rejects blank/whitespace-only lines and lines missing trailing '\\n'.
      - Validates full hash chain, Ed25519 actor signatures, and domain semantics.
    Returns (projection, exact_file_bytes).
    """
    import os

    proj = ProjectionV0616()
    if not os.path.exists(path):
        return proj, b""
    with open(path, "rb") as f:
        raw_bytes = f.read()
    if not raw_bytes:
        return proj, b""
    expected_prev = "GENESIS"
    lines = raw_bytes.splitlines(keepends=True)
    for lineno, raw_line in enumerate(lines, start=1):
        if not raw_line.endswith(b"\n"):
            raise IntegrityError(f"MISSING_TRAILING_NEWLINE line={lineno}")
        try:
            s = raw_line.decode("utf-8", errors="strict").strip()
        except UnicodeDecodeError as exc:
            raise IntegrityError(f"INVALID_JSON_ON_REPLAY line={lineno}: {exc}") from exc
        if not s:
            raise IntegrityError(f"EMPTY_LINE_FORBIDDEN line={lineno}")
        try:
            ev = strict_json_loads(s)
        except IntegrityError as exc:
            raise IntegrityError(f"INVALID_JSON_ON_REPLAY line={lineno}: {exc}") from exc
        expected_prev = apply_event_semantic(proj, ev, expected_prev, trust_store)
    return proj, raw_bytes
