# Arkhe T4 — Emenda Normativa de Selo da Especificação em Inglês de `spec/mmr-profile-v1.md`

Esta emenda (`T4`) preserva os marcos imutáveis `T0`, `T1`, `T2` e `T3`, encadeia-se criptograficamente ao manifesto `arkhe-t3/T3.json` e formaliza o selo do estado atual em inglês de `spec/mmr-profile-v1.md` no `HEAD`, substituindo formalmente o digest pt-BR de `T3` sem alterar os manifestos históricos.

- **Predecessor imediato**: `../arkhe-t3/T3.json` (commit assinado `3dfc5a7f16f08e2244e1e0ec6848dbe191f23ca7`).
- **Artefatos substituídos**:
  - `../spec/mmr-profile-v1.md` selado em `../arkhe-t3/T3.json` (digest pt-BR `21511df9b3f1959b21dae0e5673dd2b99a1de3354626b4b226f9ff64480e30a3`, verificável no commit histórico `3dfc5a7f16f08e2244e1e0ec6848dbe191f23ca7` via `arkhe-t3/verify_t0.sh --superseded-by ../arkhe-t4/T4.json`).
  - `../spec/mmr-profile-v1.md` selado em `../arkhe-t0/T0.json` (digest inglês `726cbbc3fcc83f119e4da52510622ffa2d5511d232100c8db200eb37388f6f8a`, verificável no commit histórico `9a951b9c732fc9b5054b894a1c2c121efbd6ec42` via `arkhe-t0/verify_t0.sh --superseded-by ../arkhe-t4/T4.json`).
- **Selo atual**: `spec/mmr-profile-v1.md` com SHA-256 `726cbbc3fcc83f119e4da52510622ffa2d5511d232100c8db200eb37388f6f8a`.
