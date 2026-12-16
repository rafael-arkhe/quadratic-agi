# Threat Model & Residual Risks

| Risco Residual | Mitigação no Framework | Limite Declarado |
|---|---|---|
| Nó malicioso devolve output adulterado (Petals/OmniNode) | Recibo AFiR verificado contra `inference_root` ancorado no MMR local | O nó não forja recibos sem a chave privada |
| ZKML proibitivo (~1000x); TEE depende do fabricante | AFiR como padrão; ZKML seletivo; TEE apenas aceleração | Raiz de confiança no Titan M2 + AFiR, não no fabricante do TEE |
| BFT não escala; Sybil e colusão em rede aberta | DAG Mysticeti para throughput alto; BFT restrito a decisões críticas | Resistência Sybil global exige proof-of-personhood (decisão de governança) |
| Comprometimento do Titan M2 | Binding canônico de medições e boot | Se o hardware Titan M2 for quebrado fisicamente, o binding falha |
