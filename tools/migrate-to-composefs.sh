#!/usr/bin/env bash
# migrate-to-composefs.sh — Migração in-place de ostree para composefs no ArkheOS.
#
# Uso:
#   sudo ./migrate-to-composefs.sh --target-image ghcr.io/arkhe-os/arkhe@sha256:<digest>
#
# O script NUNCA executa `bootc-migrate commit`. O commit é decisão do operador
# após confirmar que o sistema arranca correctamente em composefs.

set -euo pipefail

TARGET_IMAGE=""
DRY_RUN=false
FORCE=false
ALLOW_UNPINNED_IMAGE=false

usage() {
    cat <<EOF
Uso: $0 --target-image <imagem@sha256:digest> [--dry-run] [--force] [--allow-unpinned-image]

  --target-image          Imagem OCI de destino pinada por @sha256:<digest> (obrigatório)
  --dry-run               Apenas verifica pré-condições, não migra
  --force                 Ignora verificação de espaço em disco (perigoso)
  --allow-unpinned-image  Permite tags mutáveis sem @sha256: (inseguro)
EOF
    exit 1
}

# --- Parse de argumentos ---
while [[ $# -gt 0 ]]; do
    case "$1" in
        --target-image)
            if [[ $# -lt 2 ]] || [[ -z "$2" ]] || [[ "$2" == -* ]]; then
                echo "ERRO: --target-image requer um valor de imagem OCI" >&2
                usage
            fi
            TARGET_IMAGE="$2"
            shift 2
            ;;
        --target-image=*)
            TARGET_IMAGE="${1#*=}"
            if [[ -z "$TARGET_IMAGE" ]]; then
                echo "ERRO: --target-image requer um valor de imagem OCI" >&2
                usage
            fi
            shift
            ;;
        --dry-run) DRY_RUN=true; shift ;;
        --force) FORCE=true; shift ;;
        --allow-unpinned-image) ALLOW_UNPINNED_IMAGE=true; shift ;;
        -h|--help) usage ;;
        *) echo "Argumento desconhecido: $1" >&2; usage ;;
    esac
done

if [[ -z "$TARGET_IMAGE" ]]; then
    echo "ERRO: --target-image é obrigatório" >&2
    usage
fi

if ! [[ "$TARGET_IMAGE" =~ ^[^[:space:]]+@sha256:[0-9a-f]{64}$ ]]; then
    if [[ "$ALLOW_UNPINNED_IMAGE" != "true" ]]; then
        echo "ERRO: --target-image deve incluir um digest imutável (@sha256:<64 hex>): '$TARGET_IMAGE'" >&2
        echo "Use --allow-unpinned-image apenas se aceitar explicitamente uma tag mutável (inseguro)." >&2
        exit 1
    fi
    echo "AVISO: --allow-unpinned-image activo; a usar referência mutável: $TARGET_IMAGE" >&2
fi

# --- Verificações de pré-condições ---

echo "==> Verificando bootc-migrate..."
if ! command -v bootc-migrate &>/dev/null; then
    echo "ERRO: bootc-migrate não encontrado. Instale a partir de https://github.com/tuna-os/bootc-migrate" >&2
    exit 1
fi

echo "==> Verificando backend actual..."
CURRENT_BACKEND=$(bootc status --json 2>/dev/null | jq -r '.status.backend // "unknown"')
if [[ "$CURRENT_BACKEND" != "ostree" ]]; then
    echo "ERRO: backend actual é '$CURRENT_BACKEND', esperado 'ostree'" >&2
    echo "Este script apenas migra ostree → composefs." >&2
    exit 1
fi

echo "==> Verificando espaço em disco..."
# /var será copiado; precisamos de espaço livre >= tamanho de /var
VAR_SIZE_KB=$(du -sk /var 2>/dev/null | awk '{print $1}')
FREE_KB=$(df -k /var | awk 'NR==2 {print $4}')
if [[ "$FREE_KB" -lt "$VAR_SIZE_KB" ]] && [[ "$FORCE" != "true" ]]; then
    echo "ERRO: espaço insuficiente em /var." >&2
    echo "  Necessário: $((VAR_SIZE_KB / 1024)) MiB" >&2
    echo "  Disponível: $((FREE_KB / 1024)) MiB" >&2
    echo "Use --force para ignorar (não recomendado)." >&2
    exit 1
fi

echo "==> Confirmando backup..."
read -r -p "Fez backup de /home, /var e /etc? [s/N] " CONFIRM
if [[ "$CONFIRM" != "s" ]]; then
    echo "Migração abortada. Faça backup primeiro." >&2
    exit 1
fi

# --- Dry-run ---

echo "==> Executando dry-run (nenhuma alteração será feita)..."
sudo bootc-migrate \
    --target-image "$TARGET_IMAGE" \
    --dry-run

if [[ "$DRY_RUN" == "true" ]]; then
    echo "Dry-run concluído. Nenhuma alteração feita."
    exit 0
fi

# --- Migração ---

echo "==> Iniciando migração (~5–25 min)..."
sudo bootc-migrate \
    --target-image "$TARGET_IMAGE"

echo ""
echo "==> Migração concluída. O sistema NÃO foi reiniciado."
echo ""
echo "PRÓXIMOS PASSOS:"
echo "  1. Reinicie: sudo systemctl reboot"
echo "  2. No menu de boot, a entrada composefs é a default."
echo "     A entrada OSTree antiga permanece como fallback."
echo "  3. Após confirmar que o sistema arranca correctamente,"
echo "     torne a migração permanente (one-way):"
echo "       sudo bootc-migrate commit"
echo ""
echo "AVISO: Após \`commit\`, o fallback OSTree é removido."
echo "Não execute \`commit\` sem confirmar o boot."
