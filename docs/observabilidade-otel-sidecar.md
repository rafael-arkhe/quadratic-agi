# Observabilidade com OpenTelemetry Collector Sidecar e Logs JSON

O `arkhe-jules-daemon` segue o padrão de logs estruturados em JSON delimitado por nova linha (`NDJSON`) em `stdout`, utilizando apenas `tracing` e `tracing-subscriber` (features `env-filter` e `json`), sem adicionar `opentelemetry-otlp` nem clientes HTTP bloqueantes ao binário.

## Operação

- O daemon emite eventos estruturados em JSON diretamente em `stdout`, operando normalmente em modo autônomo (*standalone*) sem necessidade de proxy sidecar ou OpenTelemetry Collector.
- Quando executado em contêiner com o OpenTelemetry Collector (`otelcol-contrib`) configurado com o receptor `filelog`, os logs JSON são coletados, interpretados e encaminhados como registros OTLP.
- Tokens secretos (como `ARKHE_KMS_BEARER_TOKEN` e `JULES_API_KEY`), JWTs e corpos de requisição nunca são gravados nos campos de log.

## Limitações conhecidas de observabilidade

Para preservar binários leves e compilação rápida sem `opentelemetry-otlp`, esta arquitetura **não** emite spans filhos internos (*in-process child spans*) para:

- Comunicação IPC por socket Unix (`SO_PEERCRED`) no `arkhe-jules-daemon`;
- Consultas de banco de dados ou journal local;
- Operações criptográficas e assinaturas;
- Saltos internos de malha P2P.
