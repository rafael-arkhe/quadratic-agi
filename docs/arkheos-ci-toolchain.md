# Imagem Hermética de Toolchain da CI do ArkheOS

Este documento descreve a imagem OCI hermética definida em `Containerfile.ci-toolchain` e o procedimento operacional para reproduzir localmente as verificações da CI e atualizar o `DEBIAN_SNAPSHOT` de forma determinística.

## Visão Geral

Os jobs de verificação de `.github/workflows/arkheos-ci.yml` (`ci-tools-tests`, `reproducible-check`, `boot-test` e `reprotest`) executam dentro de uma única imagem OCI pinada por digest `@sha256:` (`TOOLCHAIN_IMAGE`), construída a partir de `Containerfile.ci-toolchain`.

- **Base compartilhada**: utiliza exatamente o mesmo `debian:trixie@sha256:...` e o mesmo `DEBIAN_SNAPSHOT` declarados em `Containerfile`.
- **Ferramentas incluídas**: `diffoscope`, `reprotest`, `devscripts`, `qemu-system-x86`, `qemu-utils`, `ovmf`, `python3-pytest` (`pytest`) e `bootc` compilado a partir do release oficial versionado com `Cargo.lock` e tarballs verificados por SHA-256 (`--locked --offline`).
- **Política de segurança**: nenhuma credencial, token ou chave de assinatura pode ser inserida na imagem de toolchain publicada.

## Reprodução Local das Verificações da CI

Para obter a mesma saída determinística da CI sem deriva de versão local, execute o container pinado em `TOOLCHAIN_IMAGE` (consulte `.github/workflows/arkheos-ci.yml`):

```bash
TOOLCHAIN_IMAGE="ghcr.io/arkhe-os/arkhe-ci-toolchain@sha256:<digest-atual>"

# 1. Suíte de contrato da CI do ArkheOS
podman run --rm -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$PWD:/work:ro" -w /work \
  "$TOOLCHAIN_IMAGE" \
  pytest -o cache_dir=/tmp/pytest_cache tests/test_arkheos_ci_tools.py -v

# 2. Comparação de reprodutibilidade com diffoscope
podman run --rm \
  -v /tmp/a:/tmp/a:ro -v /tmp/b:/tmp/b:ro -v "$PWD:/work" -w /work \
  "$TOOLCHAIN_IMAGE" \
  diffoscope --html diffoscope-report.html /tmp/a/arkhe-os.oci /tmp/b/arkhe-os-b.oci
```

## Procedimento para Atualizar `DEBIAN_SNAPSHOT` ou `BOOTC_VERSION`

Sempre que `DEBIAN_SNAPSHOT` (em `Containerfile`) ou `BOOTC_VERSION` (em `Containerfile.ci-toolchain`) for atualizado, siga os passos abaixo para reconstruir a imagem de toolchain e atualizar o digest pinado:

1. **Sincronizar o snapshot**: atualize `DEBIAN_SNAPSHOT` de forma idêntica em:
   - `Containerfile`
   - `Containerfile.ci-toolchain`
   - `.github/workflows/arkheos-ci.yml`
   - `.github/workflows/arkheos-ci-toolchain.yml` (publicação via push/dispatch)
   - `.github/workflows/arkheos-ci-toolchain-pr.yml` (validação somente leitura em pull requests)
2. **Atualizar `bootc` (se aplicável)**: ajuste `BOOTC_VERSION`, `BOOTC_SRC_SHA256` e `BOOTC_VENDOR_SHA256` em `Containerfile.ci-toolchain` com os hashes SHA-256 oficiais do release.
3. **Construir e publicar no GHCR**:
   - Pull requests que alteram `Containerfile.ci-toolchain` são validados automaticamente em modo somente leitura (`contents: read`) por `.github/workflows/arkheos-ci-toolchain-pr.yml`.
   - Após o merge, acione o workflow de publicação `.github/workflows/arkheos-ci-toolchain.yml` (via push no branch padrão ou `workflow_dispatch`), ou construa e publique localmente com `podman build --timestamp ... --file Containerfile.ci-toolchain` seguido de `podman push --digestfile /tmp/toolchain.digest`.
4. **Atualizar o digest imutável**: copie a referência `ghcr.io/arkhe-os/arkhe-ci-toolchain@sha256:<novo-digest>` emitida no resumo do workflow e atualize `TOOLCHAIN_IMAGE` em `.github/workflows/arkheos-ci.yml`.
5. **Validar contratos localmente**:

```bash
pytest tests/test_arkheos_ci_tools.py -v
python3 tools/scripts/check_ptbr_hygiene.py
```
