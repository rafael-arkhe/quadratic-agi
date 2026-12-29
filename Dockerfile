# Dockerfile Prod-Hardened multi-stage para o runtime `agi-core` (`usf-p7-studio`)
# Padrão canônico Arkhe:
#   - Multi-stage (`builder` -> `runtime`) com `python:3.12-slim`
#   - Build determinístico de wheels `agi_n1_stages` e `agi_core` e instalação `--require-hashes`
#   - Execução não-root (`appuser`, UID/GID 10001), sem privilégios elevados, caches removidos e `HEALTHCHECK`

FROM docker.io/library/python:3.12-slim AS builder

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    SOURCE_DATE_EPOCH=1700000000

WORKDIR /build

COPY tools/agievm_verifier /build/tools/agievm_verifier
COPY packages/agi-n1-stages /build/packages/agi-n1-stages
COPY packages/agi-core /build/packages/agi-core

RUN python3 -m venv /build/build-venv \
    && /build/build-venv/bin/python -m pip install --no-cache-dir \
        pip==25.0.1 \
        setuptools==75.8.2 \
        wheel==0.45.1 \
    && mkdir -p /build/wheelhouse \
    && /build/build-venv/bin/python -m pip wheel --no-deps --no-build-isolation \
        --wheel-dir /build/wheelhouse \
        /build/tools/agievm_verifier \
        /build/packages/agi-n1-stages \
        /build/packages/agi-core \
    && /build/build-venv/bin/python - <<'PY'
import hashlib, pathlib, tomllib

wheelhouse = pathlib.Path("/build/wheelhouse")
verifier_ver = tomllib.loads(
    pathlib.Path("/build/tools/agievm_verifier/pyproject.toml").read_text(encoding="utf-8")
)["project"]["version"].strip()
stages_ver = tomllib.loads(
    pathlib.Path("/build/packages/agi-n1-stages/pyproject.toml").read_text(encoding="utf-8")
)["project"]["version"].strip()
core_ver = tomllib.loads(
    pathlib.Path("/build/packages/agi-core/pyproject.toml").read_text(encoding="utf-8")
)["project"]["version"].strip()

def _single_wheel(pattern: str) -> pathlib.Path:
    matches = sorted(wheelhouse.glob(pattern))
    if len(matches) != 1:
        raise SystemExit(f"FAIL_CLOSED: esperado 1 wheel para {pattern!r}, obtido {matches}")
    return matches[0]

verifier_whl = _single_wheel("agievm_verifier-*.whl")
stages_whl = _single_wheel("agi_n1_stages-*.whl")
core_whl = _single_wheel("agi_core-*.whl")
verifier_sha = hashlib.sha256(verifier_whl.read_bytes()).hexdigest()
stages_sha = hashlib.sha256(stages_whl.read_bytes()).hexdigest()
core_sha = hashlib.sha256(core_whl.read_bytes()).hexdigest()

pathlib.Path("/build/wheels.lock").write_text(
    f"agievm-verifier=={verifier_ver} --hash=sha256:{verifier_sha}\n"
    f"agi-n1-stages=={stages_ver} --hash=sha256:{stages_sha}\n"
    f"agi-core=={core_ver} --hash=sha256:{core_sha}\n",
    encoding="utf-8",
)
PY
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/python -m pip install --no-cache-dir --no-deps --require-hashes \
        --no-index --find-links /build/wheelhouse -r /build/wheels.lock \
    && find /opt/venv -type d -name "__pycache__" -exec rm -rf {} + \
    && rm -rf /build /root/.cache

FROM docker.io/library/python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="quadratic-agi-core" \
      org.opencontainers.image.description="Runtime Prod-Hardened agi-core (usf-p7-studio) de rafael-arkhe/quadratic-agi" \
      org.opencontainers.image.source="https://github.com/rafael-arkhe/quadratic-agi"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VIRTUAL_ENV=/opt/venv \
    PATH="/opt/venv/bin:${PATH}" \
    HOME=/home/appuser

RUN groupadd --gid 10001 appuser \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin appuser \
    && rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* /root/.cache

COPY --from=builder --chown=10001:10001 /opt/venv /opt/venv

WORKDIR /home/appuser

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/opt/venv/bin/python", "-c", "import subprocess, agi_core.usf_p7_studio, agi_n1_stages; subprocess.run(['/opt/venv/bin/usf-p7-studio', '--help'], check=True, stdout=subprocess.DEVNULL)"]

USER 10001:10001

ENTRYPOINT ["usf-p7-studio"]
CMD ["--help"]
