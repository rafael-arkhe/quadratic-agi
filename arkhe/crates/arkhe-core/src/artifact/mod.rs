//! Especificação e Validação de Extensões de Arquivos Normativas do Arkhe (AKG-EXT-v1).
//!
//! Implementa validação fail-closed para artefatos, arquivos de protocolo e recursos locais
//! nas 9 camadas do ecossistema Arkhe.

use std::fmt;
use std::path::Path;

/// Camada do protocolo Arkhe a que pertence o artefato.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArtifactLayer {
    /// Camada 1: Identidade e Conteúdo
    IdentityAndContent,
    /// Camada 2: Manifestos e Modelos
    ManifestsAndModels,
    /// Camada 3: Recibos e Evidência Criptográfica
    ReceiptsAndEvidence,
    /// Camada 4: Rede e Descoberta P2P
    NetworkAndDiscovery,
    /// Camada 5: Inferência e Execução
    InferenceAndExecution,
    /// Camada 6: Verificação de Fraude e Disputas
    VerificationAndFraud,
    /// Camada 7: Economia, Governança e Consenso
    EconomyAndGovernance,
    /// Camada 8: Integração Cross-chain (CAL)
    ChainIntegration,
    /// Camada 9: Construção, Testes e Supply Chain
    BuildTestsSupplyChain,
}

/// Nível de obrigatoriedade ou restrição de uma extensão de arquivo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtensionStatus {
    /// Formato obrigatório na respectiva camada/fluxo
    Mandatory,
    /// Formato opcional ou alternativo padronizado
    Optional,
    /// Formato explicitamente recomendado
    Recommended,
    /// Formato restrito: exige proveniência, assinatura destacada ou renomeação atômica
    Restricted,
    /// Formato estritamente proibido: encerra a operação imediatamente (fail-closed)
    Prohibited,
}

/// Extensões de arquivo canônicas do protocolo Arkhe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArkheFileExtension {
    // 1. Identidade e Conteúdo
    Cid,
    Multihash,
    Pub,
    Sig,
    Cert,
    Crl,
    Keystore,
    Seed,

    // 2. Manifestos e Modelos
    Arkmanifest,
    ArkmanifestSig,
    Gguf,
    GgufPart,
    GgufIndex,
    Quant,
    Lineage,
    Eval,
    Dataset,
    Tokenizer,
    Vocab,

    // 3. Recibos e Evidência
    Afir,
    AfirJson,
    Afirtree,
    Wer,
    Mmr,
    Mmrproof,
    Consistency,
    Checkpoint,
    Attest,
    Arkbundle,
    Wasm,

    // 4. Rede e Descoberta
    Peers,
    Peerledger,
    Seeds,
    Dhtcache,
    Announce,
    Gossip,
    Netpolicy,
    Pcap,

    // 5. Inferência e Execução
    Policy,
    PolicySig,
    Request,
    Response,
    Session,
    Router,
    Expertmap,
    Kv,
    Gpu,
    Onnx,
    Safetensors,

    // 6. Verificação e Fraudes
    Fraudproof,
    Reexec,
    Zkproof,
    Teequote,
    Verdict,
    Slash,
    Golden,

    // 7. Economia e Governança
    Constitution,
    ConstitutionSig,
    Proposal,
    Vote,
    Canon,
    Emission,
    Reward,
    Stake,
    Epoch,
    Gini,

    // 8. Integração com Chains
    Anchor,
    Ibc,
    Ccip,
    Layerzero,
    Abi,
    Sol,
    Move,
    Tx,
    Receiptroot,

    // 9. Build, Testes e Supply Chain
    Toml,
    Rs,
    Ts,
    Cs,
    Csproj,
    Wat,
    Json,
    Lock,
    Sbom,
    Provenance,
    Sha256,
    Sigstore,
    Log,
    Trace,
}

impl ArkheFileExtension {
    /// Retorna a representação textual canônica da extensão (com ponto inicial).
    pub fn as_str(&self) -> &'static str {
        match self {
            // 1
            Self::Cid => ".cid",
            Self::Multihash => ".multihash",
            Self::Pub => ".pub",
            Self::Sig => ".sig",
            Self::Cert => ".cert",
            Self::Crl => ".crl",
            Self::Keystore => ".keystore",
            Self::Seed => ".seed",

            // 2
            Self::Arkmanifest => ".arkmanifest",
            Self::ArkmanifestSig => ".arkmanifest.sig",
            Self::Gguf => ".gguf",
            Self::GgufPart => ".gguf.part",
            Self::GgufIndex => ".gguf.index",
            Self::Quant => ".quant",
            Self::Lineage => ".lineage",
            Self::Eval => ".eval",
            Self::Dataset => ".dataset",
            Self::Tokenizer => ".tokenizer",
            Self::Vocab => ".vocab",

            // 3
            Self::Afir => ".afir",
            Self::AfirJson => ".afir.json",
            Self::Afirtree => ".afirtree",
            Self::Wer => ".wer",
            Self::Mmr => ".mmr",
            Self::Mmrproof => ".mmrproof",
            Self::Consistency => ".consistency",
            Self::Checkpoint => ".checkpoint",
            Self::Attest => ".attest",
            Self::Arkbundle => ".arkbundle",
            Self::Wasm => ".wasm",

            // 4
            Self::Peers => ".peers",
            Self::Peerledger => ".peerledger",
            Self::Seeds => ".seeds",
            Self::Dhtcache => ".dhtcache",
            Self::Announce => ".announce",
            Self::Gossip => ".gossip",
            Self::Netpolicy => ".netpolicy",
            Self::Pcap => ".pcap",

            // 5
            Self::Policy => ".policy",
            Self::PolicySig => ".policy.sig",
            Self::Request => ".request",
            Self::Response => ".response",
            Self::Session => ".session",
            Self::Router => ".router",
            Self::Expertmap => ".expertmap",
            Self::Kv => ".kv",
            Self::Gpu => ".gpu",
            Self::Onnx => ".onnx",
            Self::Safetensors => ".safetensors",

            // 6
            Self::Fraudproof => ".fraudproof",
            Self::Reexec => ".reexec",
            Self::Zkproof => ".zkproof",
            Self::Teequote => ".teequote",
            Self::Verdict => ".verdict",
            Self::Slash => ".slash",
            Self::Golden => ".golden",

            // 7
            Self::Constitution => ".constitution",
            Self::ConstitutionSig => ".constitution.sig",
            Self::Proposal => ".proposal",
            Self::Vote => ".vote",
            Self::Canon => ".canon",
            Self::Emission => ".emission",
            Self::Reward => ".reward",
            Self::Stake => ".stake",
            Self::Epoch => ".epoch",
            Self::Gini => ".gini",

            // 8
            Self::Anchor => ".anchor",
            Self::Ibc => ".ibc",
            Self::Ccip => ".ccip",
            Self::Layerzero => ".layerzero",
            Self::Abi => ".abi",
            Self::Sol => ".sol",
            Self::Move => ".move",
            Self::Tx => ".tx",
            Self::Receiptroot => ".receiptroot",

            // 9
            Self::Toml => ".toml",
            Self::Rs => ".rs",
            Self::Ts => ".ts",
            Self::Cs => ".cs",
            Self::Csproj => ".csproj",
            Self::Wat => ".wat",
            Self::Json => ".json",
            Self::Lock => ".lock",
            Self::Sbom => ".sbom",
            Self::Provenance => ".provenance",
            Self::Sha256 => ".sha256",
            Self::Sigstore => ".sigstore",
            Self::Log => ".log",
            Self::Trace => ".trace",
        }
    }

    /// Retorna a camada funcional do artefato.
    pub fn layer(&self) -> ArtifactLayer {
        match self {
            Self::Cid
            | Self::Multihash
            | Self::Pub
            | Self::Sig
            | Self::Cert
            | Self::Crl
            | Self::Keystore
            | Self::Seed => ArtifactLayer::IdentityAndContent,

            Self::Arkmanifest
            | Self::ArkmanifestSig
            | Self::Gguf
            | Self::GgufPart
            | Self::GgufIndex
            | Self::Quant
            | Self::Lineage
            | Self::Eval
            | Self::Dataset
            | Self::Tokenizer
            | Self::Vocab => ArtifactLayer::ManifestsAndModels,

            Self::Afir
            | Self::AfirJson
            | Self::Afirtree
            | Self::Wer
            | Self::Mmr
            | Self::Mmrproof
            | Self::Consistency
            | Self::Checkpoint
            | Self::Attest
            | Self::Arkbundle
            | Self::Wasm => ArtifactLayer::ReceiptsAndEvidence,

            Self::Peers
            | Self::Peerledger
            | Self::Seeds
            | Self::Dhtcache
            | Self::Announce
            | Self::Gossip
            | Self::Netpolicy
            | Self::Pcap => ArtifactLayer::NetworkAndDiscovery,

            Self::Policy
            | Self::PolicySig
            | Self::Request
            | Self::Response
            | Self::Session
            | Self::Router
            | Self::Expertmap
            | Self::Kv
            | Self::Gpu
            | Self::Onnx
            | Self::Safetensors => ArtifactLayer::InferenceAndExecution,

            Self::Fraudproof
            | Self::Reexec
            | Self::Zkproof
            | Self::Teequote
            | Self::Verdict
            | Self::Slash
            | Self::Golden => ArtifactLayer::VerificationAndFraud,

            Self::Constitution
            | Self::ConstitutionSig
            | Self::Proposal
            | Self::Vote
            | Self::Canon
            | Self::Emission
            | Self::Reward
            | Self::Stake
            | Self::Epoch
            | Self::Gini => ArtifactLayer::EconomyAndGovernance,

            Self::Anchor
            | Self::Ibc
            | Self::Ccip
            | Self::Layerzero
            | Self::Abi
            | Self::Sol
            | Self::Move
            | Self::Tx
            | Self::Receiptroot => ArtifactLayer::ChainIntegration,

            Self::Toml
            | Self::Rs
            | Self::Ts
            | Self::Cs
            | Self::Csproj
            | Self::Wat
            | Self::Json
            | Self::Lock
            | Self::Sbom
            | Self::Provenance
            | Self::Sha256
            | Self::Sigstore
            | Self::Log
            | Self::Trace => ArtifactLayer::BuildTestsSupplyChain,
        }
    }

    /// Retorna o nível de obrigatoriedade normativo.
    pub fn default_status(&self) -> ExtensionStatus {
        match self {
            Self::Multihash
            | Self::Cert
            | Self::Seed
            | Self::Vocab
            | Self::AfirJson
            | Self::Dhtcache
            | Self::Announce
            | Self::Pcap
            | Self::Kv
            | Self::Onnx
            | Self::Safetensors
            | Self::Zkproof
            | Self::Teequote
            | Self::Anchor
            | Self::Ibc
            | Self::Ccip
            | Self::Layerzero
            | Self::Sol
            | Self::Move
            | Self::Tx
            | Self::Cs
            | Self::Csproj
            | Self::Wat
            | Self::Log => ExtensionStatus::Optional,

            Self::Crl | Self::GgufIndex | Self::Gini | Self::Sigstore => {
                ExtensionStatus::Recommended
            }

            _ => ExtensionStatus::Mandatory,
        }
    }

    /// Identifica a extensão canônica a partir do caminho do arquivo, suportando extensões compostas.
    pub fn from_path(path: &Path) -> Result<Self, FileClassificationError> {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| FileClassificationError::InvalidPath(path.display().to_string()))?;

        // 1. Tentar casar extensões compostas (prioridade mais alta)
        if file_name.ends_with(".arkmanifest.sig") {
            return Ok(Self::ArkmanifestSig);
        }
        if file_name.ends_with(".afir.json") {
            return Ok(Self::AfirJson);
        }
        if file_name.ends_with(".policy.sig") {
            return Ok(Self::PolicySig);
        }
        if file_name.ends_with(".constitution.sig") {
            return Ok(Self::ConstitutionSig);
        }
        if file_name.ends_with(".gguf.index") {
            return Ok(Self::GgufIndex);
        }
        if file_name.contains(".gguf.part") {
            return Ok(Self::GgufPart);
        }

        // 2. Extrair extensão simples padrão
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .ok_or_else(|| FileClassificationError::MissingExtension(file_name.to_string()))?;

        let ext_lower = ext.to_lowercase();
        match ext_lower.as_str() {
            "cid" => Ok(Self::Cid),
            "multihash" => Ok(Self::Multihash),
            "pub" => Ok(Self::Pub),
            "sig" => Ok(Self::Sig),
            "cert" => Ok(Self::Cert),
            "crl" => Ok(Self::Crl),
            "keystore" => Ok(Self::Keystore),
            "seed" => Ok(Self::Seed),

            "arkmanifest" => Ok(Self::Arkmanifest),
            "gguf" => Ok(Self::Gguf),
            "quant" => Ok(Self::Quant),
            "lineage" => Ok(Self::Lineage),
            "eval" => Ok(Self::Eval),
            "dataset" => Ok(Self::Dataset),
            "tokenizer" => Ok(Self::Tokenizer),
            "vocab" => Ok(Self::Vocab),

            "afir" => Ok(Self::Afir),
            "afirtree" => Ok(Self::Afirtree),
            "wer" => Ok(Self::Wer),
            "mmr" => Ok(Self::Mmr),
            "mmrproof" => Ok(Self::Mmrproof),
            "consistency" => Ok(Self::Consistency),
            "checkpoint" => Ok(Self::Checkpoint),
            "attest" => Ok(Self::Attest),
            "arkbundle" => Ok(Self::Arkbundle),
            "wasm" => Ok(Self::Wasm),

            "peers" => Ok(Self::Peers),
            "peerledger" => Ok(Self::Peerledger),
            "seeds" => Ok(Self::Seeds),
            "dhtcache" => Ok(Self::Dhtcache),
            "announce" => Ok(Self::Announce),
            "gossip" => Ok(Self::Gossip),
            "netpolicy" => Ok(Self::Netpolicy),
            "pcap" => Ok(Self::Pcap),

            "policy" => Ok(Self::Policy),
            "request" => Ok(Self::Request),
            "response" => Ok(Self::Response),
            "session" => Ok(Self::Session),
            "router" => Ok(Self::Router),
            "expertmap" => Ok(Self::Expertmap),
            "kv" => Ok(Self::Kv),
            "gpu" => Ok(Self::Gpu),
            "onnx" => Ok(Self::Onnx),
            "safetensors" => Ok(Self::Safetensors),

            "fraudproof" => Ok(Self::Fraudproof),
            "reexec" => Ok(Self::Reexec),
            "zkproof" => Ok(Self::Zkproof),
            "teequote" => Ok(Self::Teequote),
            "verdict" => Ok(Self::Verdict),
            "slash" => Ok(Self::Slash),
            "golden" => Ok(Self::Golden),

            "constitution" => Ok(Self::Constitution),
            "proposal" => Ok(Self::Proposal),
            "vote" => Ok(Self::Vote),
            "canon" => Ok(Self::Canon),
            "emission" => Ok(Self::Emission),
            "reward" => Ok(Self::Reward),
            "stake" => Ok(Self::Stake),
            "epoch" => Ok(Self::Epoch),
            "gini" => Ok(Self::Gini),

            "anchor" => Ok(Self::Anchor),
            "ibc" => Ok(Self::Ibc),
            "ccip" => Ok(Self::Ccip),
            "layerzero" => Ok(Self::Layerzero),
            "abi" => Ok(Self::Abi),
            "sol" => Ok(Self::Sol),
            "move" => Ok(Self::Move),
            "tx" => Ok(Self::Tx),
            "receiptroot" => Ok(Self::Receiptroot),

            "toml" => Ok(Self::Toml),
            "rs" => Ok(Self::Rs),
            "ts" => Ok(Self::Ts),
            "cs" => Ok(Self::Cs),
            "csproj" => Ok(Self::Csproj),
            "wat" => Ok(Self::Wat),
            "json" => Ok(Self::Json),
            "lock" => Ok(Self::Lock),
            "sbom" => Ok(Self::Sbom),
            "provenance" => Ok(Self::Provenance),
            "sha256" => Ok(Self::Sha256),
            "sigstore" => Ok(Self::Sigstore),
            "log" => Ok(Self::Log),
            "trace" => Ok(Self::Trace),

            other => Err(FileClassificationError::UnknownExtension(other.to_string())),
        }
    }
}

/// Resultado de validação fail-closed de um arquivo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileValidationOutcome {
    /// Arquivo aceito segundo a especificação normativa
    Allowed(ArkheFileExtension),
    /// Arquivo sob condição de restrição (exige validações adicionais de assinatura/proveniência)
    Restricted {
        extension: String,
        reason: &'static str,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum FileClassificationError {
    InvalidPath(String),
    MissingExtension(String),
    UnknownExtension(String),
}

impl fmt::Display for FileClassificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(p) => write!(f, "Caminho de arquivo inválido: {}", p),
            Self::MissingExtension(n) => write!(f, "Arquivo sem extensão: {}", n),
            Self::UnknownExtension(e) => {
                write!(
                    f,
                    "Extensão não reconhecida na taxonomia normativa Arkhe: .{}",
                    e
                )
            }
        }
    }
}

impl std::error::Error for FileClassificationError {}

#[derive(Debug, PartialEq, Eq)]
pub enum FileValidationError {
    Prohibited {
        extension: String,
        reason: &'static str,
    },
    Classification(FileClassificationError),
}

impl fmt::Display for FileValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prohibited { extension, reason } => {
                write!(
                    f,
                    "Extensão estritamente proibida '{}': {}",
                    extension, reason
                )
            }
            Self::Classification(e) => write!(f, "Erro de classificação de arquivo: {}", e),
        }
    }
}

impl std::error::Error for FileValidationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Prohibited { .. } => None,
            Self::Classification(e) => Some(e),
        }
    }
}

impl From<FileClassificationError> for FileValidationError {
    fn from(err: FileClassificationError) -> Self {
        Self::Classification(err)
    }
}

/// Valida um caminho de arquivo aplicando regras estritas de fail-closed.
///
/// Rejeita sumariamente arquivos proibidos (.env, .pem não criptografado, .bak de mmr/checkpoint, .dump com payload).
/// Identifica extensões restritas (.dll, .exe, .so, .dylib, .tmp).
pub fn validate_file_path(path: &Path) -> Result<FileValidationOutcome, FileValidationError> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| FileClassificationError::InvalidPath(path.display().to_string()))?;

    let lower_name = file_name.to_lowercase();

    // Verificação de Proibições Estritas (Fail-Closed)
    if lower_name.ends_with(".env") || lower_name == ".env" {
        return Err(FileValidationError::Prohibited {
            extension: ".env".into(),
            reason: "Segredos e chaves de nós não devem residir em arquivos de variáveis simples",
        });
    }

    if lower_name.ends_with(".pem") {
        return Err(FileValidationError::Prohibited {
            extension: ".pem".into(),
            reason: "Chaves privadas não devem trafegar em texto claro desprotegido",
        });
    }

    if (lower_name.contains(".mmr") || lower_name.contains(".checkpoint"))
        && lower_name.ends_with(".bak")
    {
        return Err(FileValidationError::Prohibited {
            extension: ".bak".into(),
            reason: "Backups manuais de MMR/checkpoint violam append-only e podem induzir histórico divergente",
        });
    }

    if lower_name.ends_with(".dump") {
        return Err(FileValidationError::Prohibited {
            extension: ".dump".into(),
            reason: "Risco de vazamento de contexto, prompts ou saídas em texto plano",
        });
    }

    // Verificação de Extensões Restritas
    if lower_name.ends_with(".dll") {
        return Ok(FileValidationOutcome::Restricted {
            extension: ".dll".into(),
            reason: "Binário nativo; permitido apenas com assinatura e proveniência atestada",
        });
    }
    if lower_name.ends_with(".exe") {
        return Ok(FileValidationOutcome::Restricted {
            extension: ".exe".into(),
            reason: "Binário de distribuição; proibido como formato interno de protocolo",
        });
    }
    if lower_name.ends_with(".so") || lower_name.ends_with(".dylib") {
        return Ok(FileValidationOutcome::Restricted {
            extension: if lower_name.ends_with(".so") {
                ".so".into()
            } else {
                ".dylib".into()
            },
            reason: "Biblioteca compartilhada nativa; requer atestação e assinatura",
        });
    }
    if lower_name.ends_with(".tmp") {
        return Ok(FileValidationOutcome::Restricted {
            extension: ".tmp".into(),
            reason: "Arquivo temporário; deve ser atomicamente renomeado ou descartado",
        });
    }

    // Classificação Canônica
    let ext = ArkheFileExtension::from_path(path)?;
    Ok(FileValidationOutcome::Allowed(ext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_composite_extensions_recognition() {
        assert_eq!(
            ArkheFileExtension::from_path(Path::new("model.arkmanifest.sig")).unwrap(),
            ArkheFileExtension::ArkmanifestSig
        );
        assert_eq!(
            ArkheFileExtension::from_path(Path::new("fragment.afir.json")).unwrap(),
            ArkheFileExtension::AfirJson
        );
        assert_eq!(
            ArkheFileExtension::from_path(Path::new("model.gguf.part0001")).unwrap(),
            ArkheFileExtension::GgufPart
        );
        assert_eq!(
            ArkheFileExtension::from_path(Path::new("model.gguf.index")).unwrap(),
            ArkheFileExtension::GgufIndex
        );
        assert_eq!(
            ArkheFileExtension::from_path(Path::new("arkhe.constitution.sig")).unwrap(),
            ArkheFileExtension::ConstitutionSig
        );
        assert_eq!(
            ArkheFileExtension::from_path(Path::new("inference.policy.sig")).unwrap(),
            ArkheFileExtension::PolicySig
        );
    }

    #[test]
    fn test_layer_classification() {
        assert_eq!(
            ArkheFileExtension::Cid.layer(),
            ArtifactLayer::IdentityAndContent
        );
        assert_eq!(
            ArkheFileExtension::Gguf.layer(),
            ArtifactLayer::ManifestsAndModels
        );
        assert_eq!(
            ArkheFileExtension::Afir.layer(),
            ArtifactLayer::ReceiptsAndEvidence
        );
        assert_eq!(
            ArkheFileExtension::Arkbundle.layer(),
            ArtifactLayer::ReceiptsAndEvidence
        );
        assert_eq!(
            ArkheFileExtension::Peers.layer(),
            ArtifactLayer::NetworkAndDiscovery
        );
        assert_eq!(
            ArkheFileExtension::Session.layer(),
            ArtifactLayer::InferenceAndExecution
        );
        assert_eq!(
            ArkheFileExtension::Fraudproof.layer(),
            ArtifactLayer::VerificationAndFraud
        );
        assert_eq!(
            ArkheFileExtension::Constitution.layer(),
            ArtifactLayer::EconomyAndGovernance
        );
        assert_eq!(
            ArkheFileExtension::Receiptroot.layer(),
            ArtifactLayer::ChainIntegration
        );
        assert_eq!(
            ArkheFileExtension::Provenance.layer(),
            ArtifactLayer::BuildTestsSupplyChain
        );
    }

    #[test]
    fn test_prohibited_extensions_fail_closed() {
        // .env
        assert!(matches!(
            validate_file_path(Path::new(".env")),
            Err(FileValidationError::Prohibited { extension, .. }) if extension == ".env"
        ));
        assert!(matches!(
            validate_file_path(Path::new("production.env")),
            Err(FileValidationError::Prohibited { extension, .. }) if extension == ".env"
        ));

        // .pem
        assert!(matches!(
            validate_file_path(Path::new("private_key.pem")),
            Err(FileValidationError::Prohibited { extension, .. }) if extension == ".pem"
        ));

        // .bak on mmr / checkpoint
        assert!(matches!(
            validate_file_path(Path::new("device.mmr.bak")),
            Err(FileValidationError::Prohibited { extension, .. }) if extension == ".bak"
        ));
        assert!(matches!(
            validate_file_path(Path::new("epoch.checkpoint.bak")),
            Err(FileValidationError::Prohibited { extension, .. }) if extension == ".bak"
        ));

        // .dump
        assert!(matches!(
            validate_file_path(Path::new("payload.dump")),
            Err(FileValidationError::Prohibited { extension, .. }) if extension == ".dump"
        ));
    }

    #[test]
    fn test_restricted_extensions() {
        assert_eq!(
            validate_file_path(Path::new("libengine.so")).unwrap(),
            FileValidationOutcome::Restricted {
                extension: ".so".into(),
                reason: "Biblioteca compartilhada nativa; requer atestação e assinatura",
            }
        );

        assert_eq!(
            validate_file_path(Path::new("driver.dll")).unwrap(),
            FileValidationOutcome::Restricted {
                extension: ".dll".into(),
                reason: "Binário nativo; permitido apenas com assinatura e proveniência atestada",
            }
        );

        assert_eq!(
            validate_file_path(Path::new("receipt.tmp")).unwrap(),
            FileValidationOutcome::Restricted {
                extension: ".tmp".into(),
                reason: "Arquivo temporário; deve ser atomicamente renomeado ou descartado",
            }
        );
    }

    #[test]
    fn test_allowed_extensions() {
        assert_eq!(
            validate_file_path(Path::new("audit.arkbundle")).unwrap(),
            FileValidationOutcome::Allowed(ArkheFileExtension::Arkbundle)
        );
        assert_eq!(
            validate_file_path(Path::new("fragment.afir")).unwrap(),
            FileValidationOutcome::Allowed(ArkheFileExtension::Afir)
        );
        assert_eq!(
            validate_file_path(Path::new("device.checkpoint")).unwrap(),
            FileValidationOutcome::Allowed(ArkheFileExtension::Checkpoint)
        );
        assert_eq!(
            validate_file_path(Path::new("arkverify.wasm")).unwrap(),
            FileValidationOutcome::Allowed(ArkheFileExtension::Wasm)
        );
    }

    #[test]
    fn test_unknown_extension_rejected() {
        let res = validate_file_path(Path::new("unknown_file.xyz123"));
        assert!(matches!(
            res,
            Err(FileValidationError::Classification(
                FileClassificationError::UnknownExtension(ext)
            )) if ext == "xyz123"
        ));
    }
}
