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
import posixpath
import re
import subprocess
import sys

repo_root, base_ref, head_ref = sys.argv[1], sys.argv[2], sys.argv[3]
MANIFEST_RE = re.compile(r"^arkhe-t[0-9]+/T[0-9]+\.json$")
CROSS_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+:")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40,64}$")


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
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        print(f"❌ Failed to parse manifest '{manifest_path}' in {base_commit}: {exc}", file=sys.stderr)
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
                head_data = json.loads(head_bytes.decode("utf-8")) if head_bytes is not None else None
            except Exception:
                head_data = None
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
        for manifest_path, expected_sha in entries:
            if base_sha != expected_sha and head_sha == expected_sha:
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
