# Camada 3: Evidência Local (ArkheOS Mobile)

## MobileWER
Estrutura canônica de evidência de trabalho no dispositivo:
- `device_attestation_hash`: `H(attestation_blob || first_wer_nonce || app_measurement)`
- `app_id`, `action`, `input_digest`, `output_digest`, `policy_digest`.

## MMR Selado no StrongBox
- Merkle Mountain Range append-only por perfil.
- Checkpoint assinado com assinatura híbrida distribuída:
  - StrongBox (Titan M2) assina com **ML-DSA-65** (Android 17 KeyMint).
  - TEE / software assina com **Ed25519**.

## Verificação Offline
`OfflineVerificationBundle` reúne o WER, prova de inclusão MMR, checkpoint assinado, recibo AFiR e medição de atestação. Um auditor terceiro verifica tudo offline via binário Rust ou WASM (`arkhe-mobile-verify`).
