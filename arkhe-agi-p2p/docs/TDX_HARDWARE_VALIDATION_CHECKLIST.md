# Checklist de Validação de Hardware Intel TDX (`arkhe-tee` / `arkhe-spice`)

> **Gate de Produção**: **Não** habilite `ProvenanceRoute::TeeAccelerated` em produção até que todos os itens abaixo tenham sido executados e aprovados em hardware Intel TDX real. Conforme documentado em `safe-core-monorepo/crates/arkhe-tee/README.md`, os testes unitários em `arkhe-tee` e `arkhe-spice` exercitam apenas lógica pura, parsing sintético de quote, comportamento de cache offline e rejeição fail-closed — nenhuma quote TDX real nem colateral PCCS ao vivo foi validado no CI.

## 1. Geração e Parsing de Quote Real
- [ ] Gerar uma quote Intel TDX v4 (`TDReport10`) ao vivo em um host Intel TDX alvo (ex.: Xeon Scalable de 4ª/5ª geração) com `report_data = arkhe_tee::derive_report_data(inference_root.as_bytes())`.
- [ ] Gerar uma quote Intel TDX v5 (`TDReport15`) ao vivo caso existam hosts TDX 1.5 na frota.
- [ ] Confirmar que `arkhe_tee::parse_tdx_quote` decodifica `quote_version`, `MRTD`, `RTMR0..3` e `report_data` sem erros e corresponde byte a byte à saída da ferramenta Intel DCAP `quote-tool`.

## 2. Colateral PCCS ao Vivo e Verificação Criptográfica
- [ ] Compilar `arkhe-spice` com `--features pccs` e executar `TeeQuoteVerifier::verify_quote` contra uma quote Intel TDX real e um endpoint PCCS ao vivo (`https://pccs.phala.network` ou Intel PCCS auto-hospedado).
- [ ] Confirmar que `dcap_qvl::verify::verify` valida toda a cadeia de certificados PCK, a identidade QE, as informações de TCB e as CRLs contra a CA raiz da Intel.
- [ ] Verificar que a mutação de 1 bit na assinatura da quote, em `MRTD`, em `RTMR0..3` ou em `report_data` faz `TeeQuoteVerifier::verify_quote` falhar fechado (fail-closed).

## 3. Atualidade do Colateral e Comportamento de Cache Air-Gapped
- [ ] Confirmar que consultas PCCS ao vivo produzem `degraded == false` e `CollateralValidity::Fresh`, passando em `CollateralPolicy::strict()`.
- [ ] Desconectar o PCCS e confirmar que `CollateralPolicy::strict()` rejeita o fallback em cache (`DegradedCollateralRejected`).
- [ ] Confirmar que `CollateralPolicy::offline_cached(ttl)` aceita uma entrada `LocalCache` válida dentro do TTL e rejeita entradas `StaleCache` expiradas (`StaleCollateralRejected`).

## 4. Extensão de RTMR e Verificação de ABI do Kernel
- [ ] Confirmar que os cabeçalhos do kernel Linux alvo correspondem ao layout da struct `TDX_EXTEND_RTMR_IOCTL` de `arkhe-tee` (`data[64]` + índice `u64`, 72 bytes) ou à semântica de extensão via sysfs TSM `/sys/kernel/tsm/mr/rtmrN`.
- [ ] Estender `RTMR2`/`RTMR3` em um TD ao vivo, ler o registrador de volta e confirmar que `observed == SHA-384(previous || new)` (`TEE-02`).

## 5. Lista de Medições Permitidas e Aprovação da Política de TCB
- [ ] Registrar os digests canônicos de `MRTD` e `RTMR0..3` para cada imagem de contêiner de inferência em produção em `TdxMeasurementAllowlist`.
- [ ] Confirmar que `TcbPolicy::strict()` (`allowed_statuses = ["UpToDate"]`, `reject_advisories = true`) corresponde ao status real de TCB da frota de produção e documentar quaisquer exceções de avisos aprovadas pela governança.
- [ ] Confirmar que `InferenceAttestation.sol` possui endereços de atestadores autorizados concedidos pelo administrador de governança e testar a ancoragem ponta a ponta com `ProvenanceRoute.TeeAccelerated`.
