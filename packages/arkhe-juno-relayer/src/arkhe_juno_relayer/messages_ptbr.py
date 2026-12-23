"""Catálogo canônico pt-BR de mensagens voltadas ao operador e códigos estáveis do relayer Juno."""

from __future__ import annotations

import re
from collections.abc import Mapping
from types import MappingProxyType

# Códigos técnicos estáveis da CLI e da camada MCP (nunca traduzir).
CLI_USAGE_ERROR = "CLI_USAGE_ERROR"
REJECTED_UNKNOWN_ERROR = "REJECTED_UNKNOWN_ERROR"

MCP_REASON_APPROVED = "APPROVED"
MCP_REASON_UNPINNED_SKILL = "REJECTED_UNPINNED_SKILL"
MCP_REASON_REVOKED_SKILL = "REJECTED_REVOKED_SKILL"
MCP_REASON_SKILL_HASH_MISMATCH = "REJECTED_SKILL_HASH_MISMATCH"
MCP_REASON_UNKNOWN = "REJECTED_UNKNOWN_REASON"

MCP_REASON_CODE_NAMES: tuple[str, ...] = (
    MCP_REASON_APPROVED,
    MCP_REASON_UNPINNED_SKILL,
    MCP_REASON_REVOKED_SKILL,
    MCP_REASON_SKILL_HASH_MISMATCH,
)

# Mapa canônico pt-BR de mensagens voltadas ao operador (CLI + MCP).
OPERATOR_MESSAGES_PTBR: Mapping[str, str] = MappingProxyType(
    {
        # Saída geral e uso da CLI
        "cli.ok.default": "OK ({command})",
        "cli.error.line": "ERRO [{error_code}]: {error_message}",
        "cli.usage.missing_subcommand": (
            "Subcomando obrigatório: utilize relay, commit-prereg, status, verify, heartbeat ou purge-ledger."
        ),
        "cli.usage.unrecognized_args": "Argumentos não reconhecidos: {args}.",
        "cli.usage.invalid_int": "Argumento {arg}: valor inteiro inválido ({value}).",
        "cli.usage.invalid_float": "Argumento {arg}: valor numérico inválido ({value}).",
        "cli.usage.invalid_choice": "Argumento {arg}: opção inválida ({value}); escolha entre {choices}.",
        "cli.usage.expected_one_arg": "Argumento {arg}: esperado exatamente um valor.",
        "cli.usage.required_args": "Argumentos obrigatórios ausentes: {args}.",
        "cli.usage.generic": "Uso inválido da CLI: {detail}",
        # Descrição e ajuda dos argumentos da CLI
        "cli.help.description": (
            "Relayer off-chain canônico de recibos EVM ActionGate para Juno ReceiptAnchor "
            "(x/feepay wallet_limit=100, --fees 0ujuno, padrão uni-7)."
        ),
        "cli.help.json": "Emite exclusivamente envelope JSON válido em stdout (logs vão para stderr).",
        "cli.help.relay": "Submete um recibo assinado ao contrato ReceiptAnchor na Juno via x/feepay.",
        "cli.help.contract": "Endereço do contrato ReceiptAnchor na Juno (env: ARKHE_JUNO_CONTRACT).",
        "cli.help.from_key": "Nome ou endereço da chave signatária no keyring (env: ARKHE_JUNO_FROM_KEY).",
        "cli.help.source_chain": "Identificador da cadeia de origem do recibo (env: ARKHE_SOURCE_CHAIN).",
        "cli.help.receipt_hash": "Hash criptográfico do recibo a ancorar.",
        "cli.help.timestamp": "Timestamp Unix (inteiro) do recibo.",
        "cli.help.emitter_address": "Chave pública secp256k1 em hexadecimal do ActionGate emissor.",
        "cli.help.signature": (
            "Assinatura compacta ECDSA_SECP256K1 de 64 bytes (r || s, low-s) em "
            "base64 sobre sha256(f'{{source_chain}}:{{receipt_hash}}:{{timestamp}}')."
        ),
        "cli.help.chain_id": "Chain ID da Juno (padrão: {default}).",
        "cli.help.node": "Endpoint RPC da Juno (padrão: {default}).",
        "cli.help.junod_bin": "Binário CLI junod (padrão: {default}).",
        "cli.help.gas": "Configuração de gas (padrão: {default}).",
        "cli.help.broadcast_mode": "Modo de broadcast da transação (padrão: {default}).",
        "cli.help.keyring_backend": "Backend de keyring opcional do junod.",
        "cli.help.max_retries": "Número máximo de tentativas para erros transitórios (padrão: {default}).",
        "cli.help.retry_backoff_seconds": "Atraso base em segundos entre tentativas (padrão: {default}).",
        "cli.help.timeout_seconds": "Tempo limite por tentativa em segundos (padrão: {default}).",
        "cli.help.strict_low_s": (
            "Rejeita assinaturas high-S antes do broadcast em vez de normalizá-las "
            "automaticamente para low-S."
        ),
        "cli.help.functional_evidence": (
            "Caminho para arquivo JSON ou string JSON contendo evidência funcional ACAL "
            "({evidence_digest, provenance, tau_label, prereg_id})."
        ),
        "cli.help.commit_prereg": (
            "Submete um compromisso imutável de pré-registro ACAL (ExecuteMsg::CommitPrereg) "
            "ao contrato ReceiptAnchor na Juno via x/feepay."
        ),
        "cli.help.prereg_id": "Identificador único do pré-registro ACAL a comprometer.",
        "cli.help.protocol_hash": "Hash hexadecimal de 32 bytes (não nulo) do protocolo pré-registrado.",
        "cli.help.seed_count": "Quantidade de sementes (inteiro >= 1) definida no protocolo pré-registrado.",
        "cli.help.status": "Consulta o estado atual do contrato ReceiptAnchor (e opcionalmente um recibo).",
        "cli.help.lcd_url": "Endpoint LCD REST da Juno (padrão: {default}).",
        "cli.help.status_receipt_hash": "Hash de recibo opcional para consultar via QueryMsg::GetReceipt.",
        "cli.help.status_timeout_seconds": "Tempo limite da consulta em segundos (padrão: {default}).",
        "cli.help.verify": "Valida o manifesto JSON da declaração de confiança Axelar GMP.",
        "cli.help.manifest": (
            "Caminho do manifesto JSON da declaração de confiança Axelar (50 validadores, QV, 2/3)."
        ),
        "cli.help.heartbeat": (
            "Consulta o supervisor x/clock v2 na Juno e submete batimentos monotônicos para "
            "SafetyPlane.recordHeartbeat em modo fail-closed."
        ),
        "cli.help.heartbeat_xclock_contract": (
            "Endereço do contrato CosmWasm xclock-heartbeat-supervisor na Juno "
            "(env: ARKHE_XCLOCK_CONTRACT)."
        ),
        "cli.help.heartbeat_safety_plane": (
            "Endereço EVM do contrato SafetyPlane destino de recordHeartbeat "
            "(env: ARKHE_SAFETY_PLANE_ADDRESS)."
        ),
        "cli.help.heartbeat_fallback_node": (
            "Endpoint LCD REST secundário da Juno para failover (pode ser repetido)."
        ),
        "cli.help.heartbeat_safety_plane_abi": (
            "Caminho opcional da ABI canônica SafetyPlane.json (env: ARKHE_SAFETY_PLANE_ABI_PATH)."
        ),
        "cli.help.heartbeat_once": (
            "Executa exatamente um ciclo de avaliação e submissão e encerra imediatamente."
        ),
        "cli.help.heartbeat_interval_seconds": (
            "Intervalo em segundos entre ciclos no modo contínuo (padrão: {default})."
        ),
        "cli.help.heartbeat_last_relayed_height": (
            "Última altura Juno já submetida ao SafetyPlane para verificação monotônica (padrão: 0)."
        ),
        "cli.help.heartbeat_last_relayed_timestamp": (
            "Último timestamp Juno já submetido ao SafetyPlane para verificação monotônica (padrão: 0)."
        ),
        "cli.help.heartbeat_evm_rpc_url": (
            "Endpoint RPC HTTP/HTTPS EVM para submeter SafetyPlane.recordHeartbeat "
            "(env: ARKHE_EVM_RPC_URL)."
        ),
        "cli.help.heartbeat_evm_fallback_rpc": (
            "Endpoint RPC HTTP/HTTPS EVM secundário para failover (pode ser repetido)."
        ),
        "cli.help.heartbeat_evm_private_key_env": (
            "Nome da variável de ambiente contendo a chave privada EVM para assinatura "
            "(padrão: {default}; nunca repassada em argv)."
        ),
        "cli.help.heartbeat_evm_account": (
            "Nome da conta no keystore Foundry (--account) alternativa à variável de chave privada "
            "(env: ARKHE_EVM_ACCOUNT)."
        ),
        "cli.help.heartbeat_cast_bin": "Binário CLI Foundry cast (padrão: {default}).",
        "cli.help.heartbeat_evm_timeout_seconds": (
            "Tempo limite em segundos para submissão EVM via cast send (padrão: {default})."
        ),
        "cli.help.purge_ledger": (
            "Expurga efeitos terminais (CONFIRMED) expirados do ledger SQLite do relayer "
            "preservando estados em voo e de reconciliação."
        ),
        "cli.help.ledger_path": (
            "Caminho do arquivo SQLite do ledger de efeitos do relayer "
            "(env: ARKHE_JUNO_LEDGER_PATH)."
        ),
        "cli.help.max_age_seconds": (
            "Tempo máximo de retenção em segundos (> 0) para efeitos terminais CONFIRMED."
        ),
        # Subcomando `purge-ledger`
        "cli.purge_ledger.missing_args": (
            "Argumentos obrigatórios ausentes para purge-ledger: {flags}."
        ),
        "cli.purge_ledger.invalid_ledger_path": (
            "Caminho do ledger inválido ou inexistente: {path}."
        ),
        "cli.purge_ledger.invalid_max_age": (
            "max_age_seconds deve ser um número finito > 0."
        ),
        "cli.purge_ledger.failed_log": "Falha ao expurgar ledger %s: %s",
        "cli.purge_ledger.ok": (
            "OK: expurgo do ledger concluído ({ledger_path}): "
            "purged_count={purged_count}, cutoff_epoch={cutoff_epoch}, "
            "receipt_digest={receipt_digest}."
        ),
        # Subcomando `heartbeat`
        "cli.heartbeat.missing_args": "Argumentos obrigatórios ausentes para heartbeat: {flags}.",
        "cli.heartbeat.missing_evm_rpc": (
            "URL RPC EVM obrigatória ausente para heartbeat: informe --evm-rpc-url ou "
            "configure a variável de ambiente ARKHE_EVM_RPC_URL."
        ),
        "cli.heartbeat.missing_evm_signer": (
            "Credencial de assinatura EVM ausente para heartbeat: defina a variável de ambiente "
            "{private_key_env} ou informe --evm-account."
        ),
        "cli.heartbeat.ambiguous_evm_signer": (
            "Configuração ambígua de assinatura EVM para heartbeat: utilize apenas a variável "
            "{private_key_env} ou --evm-account, nunca ambos simultaneamente."
        ),
        "cli.heartbeat.invalid_config_log": "Configuração inválida para heartbeat: %s",
        "cli.heartbeat.querying_log": (
            "Avaliando vivacidade x/clock v2 (%s) para SafetyPlane (%s) via %s."
        ),
        "cli.heartbeat.rejected_log": "Heartbeat rejeitado em modo fail-closed (%s): %s",
        "cli.heartbeat.ok": (
            "OK: heartbeat x/clock submetido ao SafetyPlane "
            "(height={juno_height}, timestamp={juno_timestamp}, tx={tx_hash})."
        ),
        # Subcomando `verify`
        "cli.verify.missing_manifest": "--manifest é obrigatório para o subcomando verify.",
        "cli.verify.manifest_not_found": "Manifesto não encontrado: {path}.",
        "cli.verify.manifest_invalid_json": "Manifesto JSON inválido (linha {lineno}, coluna {colno}).",
        "cli.verify.ok": (
            "OK: manifesto Axelar validado ({manifest}): "
            "50 validadores, votação quadrática, limiar 2/3, x/feepay wallet_limit=100."
        ),
        # Subcomando `status`
        "cli.status.missing_contract": "--contract é obrigatório para o subcomando status.",
        "cli.status.invalid_timeout": "timeout_seconds deve ser > 0.",
        "cli.status.querying_log": (
            "Consultando estado do contrato ReceiptAnchor (%s) em %s (chain_id=%s)."
        ),
        "cli.status.query_failed_log": "Falha ao consultar ReceiptAnchor (%s): %s",
        "cli.status.invalid_response_log": "Resposta inválida ao consultar ReceiptAnchor: %s",
        "cli.status.transport_error_log": "Erro de transporte ao consultar ReceiptAnchor: %s",
        "cli.status.ok": "OK: status ReceiptAnchor ({contract}): {anchor_state}",
        # Subcomando `relay`
        "cli.relay.missing_args": "Argumentos obrigatórios ausentes para relay: {flags}.",
        "cli.relay.invalid_config_log": "Configuração inválida para relay: %s",
        "cli.relay.exception_log": "Exceção ao ancorar recibo %s: %s",
        "cli.relay.ok": "OK: recibo {receipt_hash} ancorado na Juno ({chain_id}).",
        "cli.relay.anchor_failed": "Falha ao ancorar recibo na Juno.",
        "cli.relay.functional_evidence_empty": "--functional-evidence não pode ser vazio.",
        "cli.relay.functional_evidence_not_found": (
            "Arquivo de evidência funcional não encontrado: {path}."
        ),
        "cli.relay.functional_evidence_invalid_json": (
            "Evidência funcional com JSON inválido (linha {lineno}, coluna {colno})."
        ),
        "cli.relay.functional_evidence_not_object": (
            "Evidência funcional deve ser um objeto JSON contendo "
            "evidence_digest, provenance, tau_label e prereg_id."
        ),
        "cli.relay.functional_evidence_extra_keys": (
            "Evidência funcional contém campos adicionais não permitidos: {keys}."
        ),
        "cli.relay.functional_evidence_missing_keys": (
            "Evidência funcional com campos obrigatórios ausentes: {keys}."
        ),
        "cli.relay.functional_evidence_invalid_log": (
            "Evidência funcional inválida em modo fail-closed: %s"
        ),
        # Subcomando `commit-prereg`
        "cli.commit_prereg.missing_args": (
            "Argumentos obrigatórios ausentes para commit-prereg: {flags}."
        ),
        "cli.commit_prereg.invalid_config_log": "Configuração inválida para commit-prereg: %s",
        "cli.commit_prereg.exception_log": "Exceção ao comprometer pré-registro %s: %s",
        "cli.commit_prereg.ok": "OK: pré-registro {prereg_id} comprometido na Juno ({chain_id}).",
        "cli.commit_prereg.failed": "Falha ao comprometer pré-registro na Juno.",
        # Validações e diagnósticos MCP (`juno_skill_mcp.py`)
        "mcp.bytes32.invalid_byte_length": "Valor bytes32 deve possuir exatamente 32 bytes: obtido {length}.",
        "mcp.bytes32.invalid_type": "Valor bytes32 inválido: esperado str ou bytes, recebido {type_name}.",
        "mcp.bytes32.invalid_hex_length": "Valor bytes32 deve possuir exatamente 64 dígitos hexadecimais: {value!r}",
        "mcp.bytes32.invalid_hex": "Valor bytes32 não é hexadecimal válido: {value!r}",
        "mcp.skill.unsupported_payload_type": "Tipo de payload de skill não suportado: {type_name}",
        "mcp.skill.empty_name": "skill_name deve ser uma string não vazia.",
        "mcp.skill.empty_payload": "Payload do skill não pode ser vazio.",
        "mcp.abi.file_not_found": "Arquivo de ABI não encontrado: {path}",
        "mcp.abi.invalid_json": "Falha ao ler JSON de ABI em {path} (linha {lineno}, coluna {colno}).",
        "mcp.abi.read_failed": "Falha ao ler JSON de ABI em {path}: {detail}",
        "mcp.abi.not_json_object": "Conteúdo de '{path}' não é um objeto JSON.",
        "mcp.abi.invalid_source": "Origem de ABI inválida: {type_name}",
        "mcp.abi.schema_mismatch": "schema_version incompatível: esperado {expected!r}, recebido {actual!r}",
        "mcp.abi.contract_mismatch": "Contrato ABI incompatível: esperado {expected!r}, recebido {actual!r}",
        "mcp.abi.missing_entries": "Campo `abi` ausente ou vazio em {contract}.json.",
        "mcp.abi.invalid_sha256": "Campo `abi_sha256` inválido em {contract}.json.",
        "mcp.abi.integrity_violation": (
            "Integridade de ABI violada em {contract}.json: "
            "abi_sha256 declarado ({declared}) != calculado ({computed})."
        ),
        "mcp.abi.missing_verify_skill": (
            "Função obrigatória `verifySkill(bytes32,bytes32) returns (bool,bytes32)` ausente na ABI."
        ),
        "mcp.transport.invalid_mcp_endpoint": "Endpoint MCP inválido: {endpoint_url!r}",
        "mcp.transport.invalid_timeout": "timeout_secs deve ser positivo.",
        "mcp.transport.mcp_call_failed": "Falha ao consultar servidor MCP em {endpoint_url}: {detail}",
        "mcp.transport.mcp_invalid_json": "Resposta MCP não é JSON válido (linha {lineno}, coluna {colno}).",
        "mcp.transport.mcp_expected_object": "Resposta MCP inválida: objeto JSON esperado.",
        "mcp.transport.mcp_server_error": "Servidor MCP retornou erro: {error}",
        "mcp.transport.mcp_missing_result": "Resposta MCP ausente ou sem objeto `result`.",
        "mcp.transport.invalid_rpc_url": "URL RPC EVM inválida: {rpc_url!r}",
        "mcp.transport.eth_call_failed": "Falha em `eth_call` para {rpc_url}: {detail}",
        "mcp.transport.rpc_invalid_json": "Resposta EVM RPC inválida (linha {lineno}, coluna {colno}).",
        "mcp.transport.rpc_expected_object": "Resposta EVM RPC inválida: objeto JSON esperado.",
        "mcp.transport.eth_call_error": "Erro retornado por `eth_call`: {error}",
        "mcp.transport.eth_call_invalid_result": "Campo `result` inválido na resposta de `eth_call`.",
        "mcp.transport.eth_call_batch_failed": "Falha em lote `eth_call` para {rpc_url}: {detail}",
        "mcp.transport.rpc_batch_invalid_json": (
            "Resposta EVM RPC em lote inválida (linha {lineno}, coluna {colno})."
        ),
        "mcp.transport.rpc_batch_expected_array": (
            "Resposta EVM RPC em lote inválida: lista JSON com tamanho compatível esperada."
        ),
        "mcp.transport.rpc_batch_invalid_item": "Item inválido na resposta EVM RPC em lote.",
        "mcp.transport.rpc_batch_invalid_id": (
            "Identificador inválido ou duplicado na resposta EVM RPC em lote."
        ),
        "mcp.transport.rpc_batch_missing_id": "Resposta ausente para id {req_id} no lote `eth_call`.",
        "mcp.transport.eth_call_batch_error": "Erro retornado por `eth_call` em lote: {error}",
        "mcp.transport.eth_call_batch_invalid_result": (
            "Campo `result` inválido na resposta em lote de `eth_call`."
        ),
        "mcp.registry.invalid_address": "Endereço de AegisPolicyRegistry inválido: {address!r}",
        "mcp.client.unsupported_chain": "Cadeia Juno não suportada: esperado {expected!r}, recebido {actual!r}.",
        "mcp.client.incompatible_code_id": (
            "codeId do skill-registry incompatível: esperado {expected}, recebido {actual!r}."
        ),
        "mcp.client.invalid_max_workers": "max_workers deve ser um inteiro positivo: {value!r}",
        "mcp.client.invalid_limit": "limit deve ser inteiro positivo: {value!r}",
        "mcp.client.invalid_discovery_response": "Resposta de descoberta MCP inválida.",
        "mcp.client.chain_id_mismatch": (
            "chain_id divergente na resposta MCP: esperado {expected!r}, recebido {actual!r}."
        ),
        "mcp.client.code_id_mismatch": (
            "code_id divergente na resposta MCP: esperado {expected}, recebido {actual!r}."
        ),
        "mcp.client.missing_skills": "Campo `skills` ausente ou inválido na resposta MCP.",
        "mcp.client.malformed_skill_record": "Registro de skill malformado na resposta MCP.",
        "mcp.client.missing_skill_name": "Registro de skill sem `name` ou `skill_name`.",
        "mcp.client.missing_skill_payload": "Registro de skill {skill_name!r} sem `payload` ou `content`.",
        "mcp.tool.discover_description": (
            "Descobre skills no skill-registry da Juno mainnet (juno-1, codeId 5145) "
            "e verifica o pin no AegisPolicyRegistry."
        ),
        "mcp.tool.verify_description": (
            "Verifica em modo fail-closed (skillId, skillHash) contra "
            "AegisPolicyRegistry.verifySkill."
        ),
        "mcp.request.params_not_object": "Campo 'params' MCP deve ser um objeto.",
        "mcp.request.arguments_not_object": "Campo 'arguments' MCP deve ser um objeto.",
        "mcp.request.missing_verify_args": "Argumentos obrigatórios 'skill_id' e 'skill_hash' ausentes.",
        "mcp.request.unknown_tool": "Ferramenta MCP desconhecida: {tool_name!r}",
        "mcp.request.unsupported_method": "Método MCP não suportado: {method!r}",
    }
)

_ARGPARSE_UNRECOGNIZED_RE = re.compile(r"^unrecognized arguments:\s*(.+)$")
_ARGPARSE_INVALID_INT_RE = re.compile(r"^argument\s+([^:]+):\s+invalid int value:\s*(.+)$")
_ARGPARSE_INVALID_FLOAT_RE = re.compile(r"^argument\s+([^:]+):\s+invalid float value:\s*(.+)$")
_ARGPARSE_INVALID_CHOICE_RE = re.compile(
    r"^argument\s+([^:]+):\s+invalid choice:\s*(.+?)\s*\(choose from (.+)\)$"
)
_ARGPARSE_EXPECTED_ONE_RE = re.compile(r"^argument\s+([^:]+):\s+expected one argument$")
_ARGPARSE_REQUIRED_RE = re.compile(r"^the following arguments are required:\s*(.+)$")


def format_operator_message(key: str, /, **params: object) -> str:
    """Formata uma mensagem pt-BR do catálogo canônico de operador."""
    template = OPERATOR_MESSAGES_PTBR[key]
    return template.format(**params) if params else template


def localize_cli_usage_error(raw_message: str) -> str:
    """Traduz mensagens de erro geradas pelo `argparse` para o catálogo canônico `pt-BR`."""
    cleaned = raw_message.strip()
    if match := _ARGPARSE_UNRECOGNIZED_RE.match(cleaned):
        return format_operator_message("cli.usage.unrecognized_args", args=match.group(1).strip())
    if match := _ARGPARSE_INVALID_INT_RE.match(cleaned):
        return format_operator_message(
            "cli.usage.invalid_int",
            arg=match.group(1).strip(),
            value=match.group(2).strip(),
        )
    if match := _ARGPARSE_INVALID_FLOAT_RE.match(cleaned):
        return format_operator_message(
            "cli.usage.invalid_float",
            arg=match.group(1).strip(),
            value=match.group(2).strip(),
        )
    if match := _ARGPARSE_INVALID_CHOICE_RE.match(cleaned):
        return format_operator_message(
            "cli.usage.invalid_choice",
            arg=match.group(1).strip(),
            value=match.group(2).strip(),
            choices=match.group(3).strip(),
        )
    if match := _ARGPARSE_EXPECTED_ONE_RE.match(cleaned):
        return format_operator_message("cli.usage.expected_one_arg", arg=match.group(1).strip())
    if match := _ARGPARSE_REQUIRED_RE.match(cleaned):
        return format_operator_message("cli.usage.required_args", args=match.group(1).strip())
    return format_operator_message("cli.usage.generic", detail=cleaned)
