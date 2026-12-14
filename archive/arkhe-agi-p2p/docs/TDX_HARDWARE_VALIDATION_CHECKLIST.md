# Lista de Verificação de Validação em Hardware Intel TDX (`arkhe-tee` / `arkhe-spice`)

> **Portão de Produção**: **Não** habilite `ProvenanceRoute::TeeAccelerated` em produção até que todos os itens abaixo sejam executados e aprovados em hardware Intel TDX real. Conforme documentado em `safe-core-monorepo/crates/arkhe-tee/README.md`, os testes unitários em `arkhe-tee` e `arkhe-spice` exercitam apenas lógica pura, parsing sintético de quotes, comportamento de cache offline e rejeição *fail-closed* — nenhum quote TDX real nem colateral PCCS ao vivo foi validado no CI.

## 1. Geração e Parsing de Quote Real
- [ ] Gerar um quote Intel TDX v4 (`TDReport10`) ao vivo em um host Intel TDX alvo (por exemplo, Xeon Scalable de 4ª/5ª geração) com `report_data = arkhe_tee::derive_report_data(inference_root.as_bytes())`.
- [ ] Gerar um quote Intel TDX v5 (`TDReport15`) ao vivo caso existam hosts TDX 1.5 na frota.
- [ ] Confirmar que `arkhe_tee::parse_tdx_quote` decodifica `quote_version`, `MRTD`, `RTMR0..3` e `report_data` sem erro e coincide byte a byte com a saída do `quote-tool` do Intel DCAP.

## 2. Colateral PCCS ao Vivo e Verificação Criptográfica
- [ ] Compilar `arkhe-spice` com `--features pccs` e executar `TeeQuoteVerifier::verify_quote` contra um quote Intel TDX real e um endpoint PCCS ao vivo (`https://pccs.phala.network` ou PCCS Intel auto-hospedado).
- [ ] Confirmar que `dcap_qvl::verify::verify` valida toda a cadeia de certificados PCK, identidade QE, informações de TCB e CRLs contra a CA raiz da Intel.
- [ ] Verificar que alterar 1 bit na assinatura do quote, `MRTD`, `RTMR0..3` ou `report_data` faz `TeeQuoteVerifier::verify_quote` falhar de forma fechada (*fail closed*).

## 3. Atualidade do Colateral e Comportamento de Cache Air-Gapped
- [ ] Confirmar que consultas PCCS ao vivo produzem `degraded == false` e `CollateralValidity::Fresh`, passando em `CollateralPolicy::strict()`.
- [ ] Desconectar o PCCS e confirmar que `CollateralPolicy::strict()` rejeita fallback em cache (`DegradedCollateralRejected`).
- [ ] Confirmar que `CollateralPolicy::offline_cached(ttl)` aceita uma entrada `LocalCache` válida dentro do TTL e rejeita entradas expiradas `StaleCache` (`StaleCollateralRejected`).

## 4. Extensão de RTMR e Verificação de ABI do Kernel
- [ ] Confirmar que os cabeçalhos do kernel Linux alvo correspondem ao layout de struct `TDX_EXTEND_RTMR_IOCTL` do `arkhe-tee` (`data[64]` + índice `u64`, 72 bytes) ou à semântica de extensão via sysfs TSM `/sys/kernel/tsm/mr/rtmrN`.
- [ ] Estender `RTMR2`/`RTMR3` em um TD ao vivo, ler o registrador de volta e confirmar `observed == SHA-384(previous || new)` (`TEE-02`).

## 5. Lista de Medições Permitidas e Aprovação de Política TCB
- [ ] Registrar os digests canônicos de `MRTD` e `RTMR0..3` para cada imagem de contêiner de inferência em produção em `TdxMeasurementAllowlist`.
- [ ] Confirmar que `TcbPolicy::strict()` (`allowed_statuses = ["UpToDate"]`, `reject_advisories = true`) corresponde ao estado TCB real da frota em produção e documentar quaisquer exceções de avisos aprovadas pela governança.
- [ ] Confirmar que `InferenceAttestation.sol` possui endereços de atestadores autorizados concedidos pelo administrador de governança e testar ancoragem ponta a ponta com `ProvenanceRoute.TeeAccelerated`.
