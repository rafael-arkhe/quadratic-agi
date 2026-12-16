use ed25519_dalek::{SigningKey, VerifyingKey};
use governance_sidecar::{
    verifying_key_from_hex, GovernanceConfig, GovernanceEngine, SidecarServer,
};
use rand::rngs::OsRng;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Deserialize)]
struct SidecarFileConfig {
    socket_path: Option<PathBuf>,
    ledger_path: Option<PathBuf>,
    sidecar_signing_key_hex: Option<String>,
    validators: HashMap<String, String>,
    #[serde(default)]
    byzantine_nodes: usize,
    human_operators: HashMap<String, String>,
    human_quorum_threshold: usize,
    #[serde(default = "default_lease_ttl")]
    lease_ttl_secs: u64,
    #[serde(default)]
    trusted_telemetry_pubkeys: Vec<String>,
}

fn default_lease_ttl() -> u64 {
    60
}

fn parse_signing_key(hex_str: &str) -> Result<SigningKey, String> {
    let raw = hex::decode(hex_str).map_err(|e| format!("hex inválido para chave privada: {e}"))?;
    if raw.len() != 32 {
        return Err(format!(
            "comprimento de chave privada inválido: esperado 32 bytes, obtido {}",
            raw.len()
        ));
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&raw);
    Ok(SigningKey::from_bytes(&bytes))
}

fn parse_key_map(map: &HashMap<String, String>) -> Result<HashMap<String, VerifyingKey>, String> {
    let mut out = HashMap::with_capacity(map.len());
    for (id, hex_pk) in map {
        let vk = verifying_key_from_hex(hex_pk)
            .map_err(|e| format!("chave pública inválida para '{id}': {e}"))?;
        out.insert(id.clone(), vk);
    }
    Ok(out)
}

fn build_default_config(ledger_path: Option<PathBuf>) -> GovernanceConfig {
    let mut rng = OsRng;
    let sidecar_signing_key = SigningKey::generate(&mut rng);
    let default_validator = SigningKey::generate(&mut rng);
    let default_operator = SigningKey::generate(&mut rng);

    let mut validators = HashMap::new();
    validators.insert("validator_0".to_string(), default_validator.verifying_key());
    let mut human_operators = HashMap::new();
    human_operators.insert("operator_0".to_string(), default_operator.verifying_key());

    GovernanceConfig {
        sidecar_signing_key,
        validators,
        byzantine_nodes: 0,
        human_operators,
        human_quorum_threshold: 1,
        lease_ttl_secs: 60,
        ledger_path,
        trusted_telemetry_pubkeys: Vec::new(),
    }
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let mut config_path: Option<PathBuf> = None;
    let mut socket_override: Option<PathBuf> = None;
    let mut ledger_override: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                config_path = args.next().map(PathBuf::from);
            }
            "--socket" => {
                socket_override = args.next().map(PathBuf::from);
            }
            "--ledger" => {
                ledger_override = args.next().map(PathBuf::from);
            }
            _ => {
                eprintln!("Argumento desconhecido: {arg}");
                std::process::exit(2);
            }
        }
    }

    let (socket_path, gov_config) = if let Some(cfg_path) = config_path {
        let raw = std::fs::read_to_string(&cfg_path).unwrap_or_else(|e| {
            eprintln!("Falha ao ler configuração '{}': {e}", cfg_path.display());
            std::process::exit(1);
        });
        let file_cfg: SidecarFileConfig = serde_json::from_str(&raw).unwrap_or_else(|e| {
            eprintln!("Configuração JSON inválida: {e}");
            std::process::exit(1);
        });
        let signing_key = match file_cfg.sidecar_signing_key_hex {
            Some(hex_sk) => parse_signing_key(&hex_sk).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(1);
            }),
            None => SigningKey::generate(&mut OsRng),
        };
        let validators = parse_key_map(&file_cfg.validators).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1);
        });
        let human_operators = parse_key_map(&file_cfg.human_operators).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1);
        });
        let trusted_telemetry_pubkeys: Vec<[u8; 32]> = file_cfg
            .trusted_telemetry_pubkeys
            .iter()
            .map(|hex_pk| {
                verifying_key_from_hex(hex_pk)
                    .map(|vk| vk.to_bytes())
                    .map_err(|e| format!("chave pública de telemetria inválida: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()
            .unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(1);
            });
        let socket = socket_override
            .or(file_cfg.socket_path)
            .unwrap_or_else(|| PathBuf::from("/tmp/arkhe-governance-sidecar.sock"));
        let ledger = ledger_override.or(file_cfg.ledger_path);
        (
            socket,
            GovernanceConfig {
                sidecar_signing_key: signing_key,
                validators,
                byzantine_nodes: file_cfg.byzantine_nodes,
                human_operators,
                human_quorum_threshold: file_cfg.human_quorum_threshold,
                lease_ttl_secs: file_cfg.lease_ttl_secs,
                ledger_path: ledger,
                trusted_telemetry_pubkeys,
            },
        )
    } else {
        let socket =
            socket_override.unwrap_or_else(|| PathBuf::from("/tmp/arkhe-governance-sidecar.sock"));
        let cfg = build_default_config(ledger_override);
        (socket, cfg)
    };

    let engine = GovernanceEngine::new(gov_config).unwrap_or_else(|e| {
        eprintln!("Falha ao inicializar GovernanceEngine: {e}");
        std::process::exit(1);
    });
    let pubkey_hex = engine.sidecar_pubkey_hex();
    let server = SidecarServer::bind(&socket_path, engine).unwrap_or_else(|e| {
        eprintln!(
            "Falha ao abrir socket IPC em '{}': {e}",
            socket_path.display()
        );
        std::process::exit(1);
    });

    // Emit machine-readable startup banner for orchestrators and integration tests.
    let ready = serde_json::json!({
        "status": "ready",
        "socket_path": socket_path.to_string_lossy(),
        "sidecar_pubkey_hex": pubkey_hex,
    });
    println!("{ready}");

    if let Err(err) = server.serve().await {
        eprintln!("Erro no loop IPC do sidecar: {err}");
        std::process::exit(1);
    }
}
