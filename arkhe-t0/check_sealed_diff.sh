#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: check_sealed_diff.sh --base-ref <git-ref> [--head-ref <git-ref>] [--repo-root <dir>]

Fail-closed PR diff guard for Arkhe sealed manifests (arkhe-t*/T*.json).
Reads all sealed manifests present in <base-ref>, collects every frozen path
(manifests, signature bundles/keys/signers, and all listed artifact paths),
and exits non-zero if any frozen path is modified in <base-ref>...<head-ref>.

A single narrow restoration exception is permitted: if an artifact listed in a
base manifest was already corrupted in <base-ref> (SHA-256 != manifest digest)
and <head-ref> restores its exact sealed SHA-256 digest, the restoration is
allowed and logged.

A formal supersession exception is also permitted: if a modified sealed artifact
is explicitly listed in `supersedes_artifacts` of a new, sealed T(n+1) amendment
manifest introduced in <head-ref> (with matching predecessor_manifest, valid
signatures metadata/blobs, verified git commit signature when git_allowed_signers
is configured, verified Cosign bundle when cosign is available, and exact
SHA-256 sealing of the new file content in the successor's artifacts[]), the
supersession is allowed and logged.
EOF
}

BASE_REF=""
HEAD_REF="HEAD"
REPO_ROOT=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --base-ref)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "❌ --base-ref requires a non-empty git reference." >&2
                exit 1
            fi
            BASE_REF="$2"
            shift 2
            ;;
        --head-ref)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "❌ --head-ref requires a non-empty git reference." >&2
                exit 1
            fi
            HEAD_REF="$2"
            shift 2
            ;;
        --repo-root)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "❌ --repo-root requires a non-empty directory path." >&2
                exit 1
            fi
            REPO_ROOT="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "❌ Unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [ -z "$BASE_REF" ]; then
    if [ -n "${GITHUB_BASE_REF:-}" ]; then
        BASE_REF="origin/${GITHUB_BASE_REF}"
    else
        echo "❌ Missing --base-ref (and GITHUB_BASE_REF is not set)." >&2
        exit 1
    fi
fi

if ! command -v git >/dev/null 2>&1; then
    echo "❌ git could not be found." >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "❌ python3 could not be found." >&2
    exit 1
fi

if [ -z "$REPO_ROOT" ]; then
    REPO_ROOT="$(git rev-parse --show-toplevel)"
fi

python3 - "$REPO_ROOT" "$BASE_REF" "$HEAD_REF" <<'PY'
import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata

repo_root, base_ref, head_ref = sys.argv[1], sys.argv[2], sys.argv[3]
MANIFEST_RE = re.compile(r"^arkhe-t[0-9]+/T[0-9]+\.json$")
CROSS_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+:")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40,64}$")


def _reject_non_finite_json_constant(token: str) -> object:
    raise ValueError(
        f"FAIL_CLOSED: constante JSON não finita proibida pela disciplina AACA/F0.1: {token!r}"
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise ValueError(
                f"FAIL_CLOSED: chave JSON duplicada proibida pela disciplina AACA/F0.1: {key!r}"
            )
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def loads_strict_json(raw_text: str) -> object:
    return json.loads(
        raw_text,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )


def is_manifest_sealed(doc: dict) -> bool:
    if not isinstance(doc, dict):
        return False
    sigs = doc.get("signatures")
    if not isinstance(sigs, dict):
        return False
    git_commit = sigs.get("git_commit")
    sigstore_bundle = sigs.get("sigstore_bundle")
    if not isinstance(git_commit, str) or not COMMIT_SHA_RE.match(git_commit.strip()):
        return False
    if not isinstance(sigstore_bundle, str) or not sigstore_bundle.strip():
        return False
    return True


def git_run(*args: str, text: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", repo_root, *args],
        capture_output=True,
        text=text,
    )


def resolve_ref(ref: str) -> str:
    proc = git_run("rev-parse", "--verify", f"{ref}^{{commit}}")
    if proc.returncode != 0:
        print(f"❌ Unable to resolve git reference '{ref}': {proc.stderr.strip()}", file=sys.stderr)
        sys.exit(1)
    return proc.stdout.strip()


def git_blob_bytes(ref: str, rel_path: str) -> bytes | None:
    proc = git_run("cat-file", "-p", f"{ref}:{rel_path}", text=False)
    if proc.returncode != 0:
        return None
    return proc.stdout


def normalize_rel(manifest_path: str, target: str) -> str:
    base_dir = posixpath.dirname(manifest_path)
    joined = posixpath.normpath(posixpath.join(base_dir, target))
    if joined == ".." or joined.startswith("../"):
        print(f"❌ Manifest '{manifest_path}' references path escaping repo root: '{target}'", file=sys.stderr)
        sys.exit(1)
    return joined


base_commit = resolve_ref(base_ref)
head_commit = resolve_ref(head_ref)

# List all tracked files in base_commit to discover existing sealed manifests
tree_proc = git_run("ls-tree", "-r", "--name-only", base_commit)
if tree_proc.returncode != 0:
    print(f"❌ Failed to list git tree for {base_commit}: {tree_proc.stderr.strip()}", file=sys.stderr)
    sys.exit(1)

manifests = sorted(
    line.strip()
    for line in tree_proc.stdout.splitlines()
    if MANIFEST_RE.match(line.strip())
)

if not manifests:
    print(f"ℹ️  No sealed manifests found in base {base_ref}; skipping sealed-diff check.")
    sys.exit(0)

# Map frozen paths -> metadata
# immutable_meta_paths: manifest JSON and signature files (never editable in place once sealed)
# unsealed_base_manifests: manifests present in base_commit without valid signatures yet
# sealed_artifacts: repo_rel_path -> list of (manifest_path, expected_sha256)
immutable_meta_paths: dict[str, list[str]] = {}
unsealed_base_manifests: set[str] = set()
sealed_artifacts: dict[str, list[tuple[str, str]]] = {}

for manifest_path in manifests:
    raw = git_blob_bytes(base_commit, manifest_path)
    if raw is None:
        print(f"❌ Failed to read manifest '{manifest_path}' from {base_commit}.", file=sys.stderr)
        sys.exit(1)
    try:
        data = loads_strict_json(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        print(
            f"❌ Failed to parse manifest '{manifest_path}' in {base_commit}: JSON inválido: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)

    sigs = data.get("signatures")
    if (
        not isinstance(sigs, dict)
        or not isinstance(sigs.get("git_commit"), str)
        or not sigs.get("git_commit").strip()
        or not isinstance(sigs.get("sigstore_bundle"), str)
        or not sigs.get("sigstore_bundle").strip()
    ):
        print(
            f"ℹ️  Skipping unsealed manifest '{manifest_path}' in base {base_ref} "
            "(missing signatures block)."
        )
        continue

    immutable_meta_paths.setdefault(manifest_path, []).append(manifest_path)
    if not is_manifest_sealed(data):
        unsealed_base_manifests.add(manifest_path)

    for key in ("sigstore_bundle", "cosign_public_key", "git_allowed_signers"):
        val = sigs.get(key)
        if isinstance(val, str) and val.strip():
            norm = normalize_rel(manifest_path, val.strip())
            immutable_meta_paths.setdefault(norm, []).append(manifest_path)

    for artifact in data.get("artifacts") or []:
        art_path = artifact.get("path")
        art_sha = artifact.get("sha256")
        if isinstance(art_path, str) and art_path.strip() and isinstance(art_sha, str):
            raw_path = art_path.strip()
            if CROSS_REPO_RE.match(raw_path):
                # Cross-repo references (e.g. arkhe-chain:...) live outside this repo;
                # skip local normalization while preserving protection on local paths.
                continue
            norm = normalize_rel(manifest_path, raw_path)
            sealed_artifacts.setdefault(norm, []).append((manifest_path, art_sha.lower()))

# Discover new or newly-sealed manifests in head_commit that may formally supersede artifacts
head_tree_proc = git_run("ls-tree", "-r", "--name-only", head_commit)
if head_tree_proc.returncode != 0:
    print(f"❌ Failed to list git tree for {head_commit}: {head_tree_proc.stderr.strip()}", file=sys.stderr)
    sys.exit(1)

head_manifests = sorted(
    line.strip()
    for line in head_tree_proc.stdout.splitlines()
    if MANIFEST_RE.match(line.strip())
)


def verify_successor_manifest_in_head(manifest_path: str, raw_bytes: bytes, data: dict) -> tuple[bool, str]:
    """Fail-closed validation of a newly sealed T(n+1) manifest in head_commit."""
    if not is_manifest_sealed(data):
        return False, "manifest is not sealed (missing or invalid signatures.git_commit/sigstore_bundle)"

    sigs = data["signatures"]
    git_commit = sigs["git_commit"].strip()
    bundle_rel = normalize_rel(manifest_path, sigs["sigstore_bundle"].strip())
    bundle_bytes = git_blob_bytes(head_commit, bundle_rel)
    if not bundle_bytes:
        return False, f"missing or empty sigstore_bundle '{bundle_rel}' in {head_ref}"

    cosign_pub_rel = sigs.get("cosign_public_key")
    cosign_pub_bytes = None
    if isinstance(cosign_pub_rel, str) and cosign_pub_rel.strip():
        cosign_pub_norm = normalize_rel(manifest_path, cosign_pub_rel.strip())
        cosign_pub_bytes = git_blob_bytes(head_commit, cosign_pub_norm)
        if not cosign_pub_bytes:
            return False, f"missing or empty cosign_public_key '{cosign_pub_norm}' in {head_ref}"

    allowed_signers_rel = sigs.get("git_allowed_signers")
    allowed_signers_bytes = None
    if isinstance(allowed_signers_rel, str) and allowed_signers_rel.strip():
        allowed_signers_norm = normalize_rel(manifest_path, allowed_signers_rel.strip())
        allowed_signers_bytes = git_blob_bytes(head_commit, allowed_signers_norm)
        if not allowed_signers_bytes:
            return False, f"missing or empty git_allowed_signers '{allowed_signers_norm}' in {head_ref}"

    # Verify git commit signature when git_allowed_signers is configured
    if allowed_signers_bytes is not None:
        cat_proc = git_run("cat-file", "-e", f"{git_commit}^{{commit}}")
        if cat_proc.returncode != 0:
            return False, f"signatures.git_commit '{git_commit}' not found in local git history"
        with tempfile.NamedTemporaryFile(mode="wb", delete=False) as tf:
            tf.write(allowed_signers_bytes)
            signers_tmp = tf.name
        try:
            ver_proc = git_run(
                "-c",
                "gpg.format=ssh",
                "-c",
                f"gpg.ssh.allowedSignersFile={signers_tmp}",
                "verify-commit",
                git_commit,
            )
            if ver_proc.returncode != 0:
                return False, f"git verify-commit failed for '{git_commit}': {ver_proc.stderr.strip()}"
        finally:
            os.unlink(signers_tmp)

    # Verify Cosign blob signature when cosign is available and cosign_public_key is present
    if cosign_pub_bytes is not None and shutil.which("cosign"):
        with tempfile.TemporaryDirectory() as tmpdir:
            m_tmp = os.path.join(tmpdir, "manifest.json")
            b_tmp = os.path.join(tmpdir, "manifest.json.bundle")
            p_tmp = os.path.join(tmpdir, "cosign.pub")
            with open(m_tmp, "wb") as f:
                f.write(raw_bytes)
            with open(b_tmp, "wb") as f:
                f.write(bundle_bytes)
            with open(p_tmp, "wb") as f:
                f.write(cosign_pub_bytes)
            try:
                bundle_json = loads_strict_json(bundle_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                return False, f"sigstore_bundle '{bundle_rel}' is not valid JSON (JSON inválido: {exc})"
            cmd = ["cosign", "verify-blob", "--key", p_tmp, "--bundle", b_tmp]
            if not (isinstance(bundle_json, dict) and bundle_json.get("rekorBundle") is not None):
                cmd.extend(["--offline", "--insecure-ignore-tlog"])
            cmd.append(m_tmp)
            cosign_proc = subprocess.run(cmd, capture_output=True, text=True)
            if cosign_proc.returncode != 0:
                return False, f"cosign verify-blob failed for '{manifest_path}': {cosign_proc.stderr.strip()}"

    return True, "ok"


# Map (artifact_path, predecessor_manifest) -> list of (successor_manifest, pred_sha_opt, new_sha_in_successor)
valid_supersessions: dict[tuple[str, str], list[tuple[str, str | None, str]]] = {}

for head_manifest in head_manifests:
    raw_head = git_blob_bytes(head_commit, head_manifest)
    if raw_head is None:
        continue
    try:
        head_doc = loads_strict_json(raw_head.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        print(
            f"❌ Failed to parse manifest '{head_manifest}' in {head_commit}: JSON inválido: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)
    if not isinstance(head_doc, dict):
        continue
    sup_list = head_doc.get("supersedes_artifacts")
    if not isinstance(sup_list, list) or not sup_list:
        continue

    ok, _reason = verify_successor_manifest_in_head(head_manifest, raw_head, head_doc)
    if not ok:
        continue

    head_art_shas: dict[str, str] = {}
    for art in head_doc.get("artifacts") or []:
        if not isinstance(art, dict):
            continue
        ap = art.get("path")
        ash = art.get("sha256")
        if isinstance(ap, str) and ap.strip() and isinstance(ash, str):
            raw_ap = ap.strip()
            if CROSS_REPO_RE.match(raw_ap):
                continue
            head_art_shas[normalize_rel(head_manifest, raw_ap)] = ash.lower()

    for entry in sup_list:
        if not isinstance(entry, dict):
            continue
        sp = entry.get("path")
        pm = entry.get("predecessor_manifest")
        if not isinstance(sp, str) or not sp.strip() or not isinstance(pm, str) or not pm.strip():
            continue
        if CROSS_REPO_RE.match(sp.strip()):
            continue
        norm_art = normalize_rel(head_manifest, sp.strip())
        norm_pred = normalize_rel(head_manifest, pm.strip())
        if norm_art not in head_art_shas:
            continue
        sealed_new_sha = head_art_shas[norm_art]
        decl_new_sha = entry.get("new_sha256")
        if isinstance(decl_new_sha, str) and decl_new_sha.strip().lower() != sealed_new_sha:
            continue
        decl_pred_sha = entry.get("predecessor_sha256")
        pred_sha_opt = decl_pred_sha.strip().lower() if isinstance(decl_pred_sha, str) and decl_pred_sha.strip() else None
        valid_supersessions.setdefault((norm_art, norm_pred), []).append(
            (head_manifest, pred_sha_opt, sealed_new_sha)
        )

# Compute changed files between base and head
diff_proc = git_run("diff", "--name-only", f"{base_commit}...{head_commit}")
if diff_proc.returncode != 0:
    diff_proc = git_run("diff", "--name-only", f"{base_commit}..{head_commit}")
if diff_proc.returncode != 0:
    print(f"❌ Failed to compute git diff between {base_commit} and {head_commit}: {diff_proc.stderr.strip()}", file=sys.stderr)
    sys.exit(1)

changed_files = sorted({line.strip() for line in diff_proc.stdout.splitlines() if line.strip()})

violations: list[str] = []
restorations: list[str] = []

for changed in changed_files:
    if changed in immutable_meta_paths:
        if changed in unsealed_base_manifests:
            head_bytes = git_blob_bytes(head_commit, changed)
            try:
                head_data = (
                    loads_strict_json(head_bytes.decode("utf-8"))
                    if head_bytes is not None
                    else None
                )
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                violations.append(
                    f"❌ Manifesto em HEAD '{changed}' rejeitado na selagem inicial (JSON inválido: {exc})."
                )
                continue
            if head_data is not None and is_manifest_sealed(head_data):
                restorations.append(
                    f"🔐 Initial sealing applied to previously unsigned manifest '{changed}'."
                )
                continue
        owners = ", ".join(sorted(set(immutable_meta_paths[changed])))
        violations.append(
            f"❌ Frozen manifest/signature file modified: '{changed}' (sealed by {owners}). "
            "Manifestos selados são imutáveis; crie uma nova emenda T(n+1) em vez de editar no local."
        )
        continue

    if changed in sealed_artifacts:
        entries = sealed_artifacts[changed]
        base_bytes = git_blob_bytes(base_commit, changed)
        head_bytes = git_blob_bytes(head_commit, changed)
        base_sha = hashlib.sha256(base_bytes).hexdigest() if base_bytes is not None else None
        head_sha = hashlib.sha256(head_bytes).hexdigest() if head_bytes is not None else None

        all_restored = True
        superseded_by_msgs: list[str] = []
        for manifest_path, expected_sha in entries:
            if base_sha != expected_sha and head_sha == expected_sha:
                continue
            sup_candidates = valid_supersessions.get((changed, manifest_path), [])
            matched_successor = None
            for succ_manifest, pred_sha_opt, sealed_new_sha in sup_candidates:
                if pred_sha_opt is not None and pred_sha_opt != expected_sha:
                    continue
                if head_sha is not None and head_sha == sealed_new_sha:
                    matched_successor = succ_manifest
                    break
            if matched_successor is not None:
                all_restored = False
                superseded_by_msgs.append(f"{manifest_path} -> {matched_successor}")
                continue
            all_restored = False
            violations.append(
                f"❌ Sealed artifact modified: '{changed}' (sealed by {manifest_path}, expected sha256={expected_sha[:12]}...). "
                "Arquivos congelados não podem ser editados no local; emita uma nova emenda T(n+1)."
            )
        if all_restored:
            owners = ", ".join(sorted({m for m, _ in entries}))
            restorations.append(
                f"♻️  Restored corrupted sealed artifact '{changed}' to exact sealed SHA-256 ({owners})."
            )
        elif superseded_by_msgs and not any(changed in v for v in violations):
            restorations.append(
                f"📜 Superseded sealed artifact '{changed}' backed by signed amendment ({', '.join(superseded_by_msgs)})."
            )

for msg in restorations:
    print(msg)

if violations:
    print("🚫 Sealed-path diff check FAILED:", file=sys.stderr)
    for msg in violations:
        print(f"  {msg}", file=sys.stderr)
    sys.exit(1)

print(
    f"✅ Sealed-path diff check PASSED ({len(manifests)} base manifest(s) checked, "
    f"{len(changed_files)} changed file(s), 0 frozen-path violations)."
)
PY
