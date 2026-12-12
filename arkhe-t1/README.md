# Arkhe T1 — Emenda Normativa (`AKG-MMR-v2`)

Este diretório publica a emenda criptográfica **T1** do protocolo Arkhe, cumprindo integralmente a política de imutabilidade definida em [`../arkhe-t0/T0.json`](../arkhe-t0/T0.json) (`amendment_policy.t0_immutable: true`).

## Relação com o predecessor imutável T0

- O pacote **T0** (`arkhe-t0/T0.json` e seus 5 artefatos originais, incluindo `spec/mmr-profile-v1.md`) permanece público, intacto e verificável offline contra o commit assinado `9a951b9c732fc9b5054b894a1c2c121efbd6ec42`.
- Esta emenda **T1** referencia explicitamente `../arkhe-t0/T0.json` por caminho, digest SHA-256 e commit Git assinado como predecessor imutável.
- Esta emenda declara formalmente que `spec/mmr-profile-v2.md` (**`AKG-MMR-v2`**) substitui `spec/mmr-profile-v1.md` (**`AKG-MMR-v1`**) como especificação normativa ativa de Merkle Mountain Range (MMR) em todas as pilhas nativa, móvel e WASM.

## O que este T1 sela

1. `../arkhe-t0/T0.json` — manifesto predecessor imutável T0 (ancoragem em cadeia).
2. `../spec/mmr-profile-v2.md` — perfil normativo ativo `AKG-MMR-v2` (maturidade `THEOREM`).
3. `README.md` — enquadramento público desta emenda em português do Brasil (`pt-BR`).

## Como verificar T0 e T1

Na raiz do repositório:

```bash
# Verificar o marco original imutável T0
(cd arkhe-t0 && ./verify_t0.sh)

# Verificar a emenda normativa T1
(cd arkhe-t1 && ./verify_t0.sh)

# Ou de forma parametrizada diretamente pelo verificador base
T0_DIR=arkhe-t1 ./arkhe-t0/verify_t0.sh --manifest T1.json
```

Para auditoria apenas de hashes SHA-256 (sem `cosign` instalado):

```bash
(cd arkhe-t0 && ./verify_t0.sh --hashes-only)
(cd arkhe-t1 && ./verify_t0.sh --hashes-only)
```

## Governança de novas emendas

- Arquivos listados em `arkhe-t0/T0.json` ou `arkhe-t1/T1.json` são **congelados** e protegidos pelo gate de diff em `.github/workflows/ci-t0.yml` e por `.github/CODEOWNERS`.
- Qualquer atualização normativa futura exige a criação de uma nova emenda `arkhe-t2/` (`T2.json`, `T2.json.bundle`, `cosign.pub`, `allowed_signers` e novo commit Git assinado), sem editar arquivos congelados no local.
- Configure o check `verify_t0` (`Verify Arkhe T0/T1 Manifests and Signatures`) como obrigatório nas regras de proteção do ramo principal no GitHub.
