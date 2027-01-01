use crate::desktop::DesktopActionOutcome;
use crate::evidence::{KeyVerificationError, SafetyClearance, SignerRole};
use crate::policy::GatePhase;
use arkhe_jules_core::{ContentHash, SignatureProfile, Timestamp, WorkIntent};
use arkhe_jules_journal::{LeaseToken, ReconciliationCommitProof, SessionPromotionProof};
use thiserror::Error;

/// Sealed permit returned exclusively by `ContainmentGate::authorize_dispatch`
/// (or `ContainmentGate::authorize_reconciliation` for existing leased sessions).
/// Private fields prevent external callers from forging a dispatch permit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchPermit {
    pub(crate) operation_id: ContentHash,
    pub(crate) parameters_digest: ContentHash,
    pub(crate) policy_digest: ContentHash,
    pub(crate) lease_token: LeaseToken,
    pub(crate) safety_clearance_hash: ContentHash,
    pub(crate) fencing_epoch: u64,
    pub(crate) pre_dispatch_evidence_refs: Vec<ContentHash>,
    pub(crate) session_promotion_proof: Option<Box<SessionPromotionProof>>,
    pub(crate) reconciliation_commit_proof: Option<Box<ReconciliationCommitProof>>,
    pub(crate) abort_commit_proof: Box<ReconciliationCommitProof>,
}

impl DispatchPermit {
    pub fn operation_id(&self) -> ContentHash {
        self.operation_id
    }

    pub fn parameters_digest(&self) -> ContentHash {
        self.parameters_digest
    }

    pub fn policy_digest(&self) -> ContentHash {
        self.policy_digest
    }

    pub fn lease_id(&self) -> &str {
        self.lease_token.as_str()
    }

    pub fn lease_token(&self) -> &LeaseToken {
        &self.lease_token
    }

    pub fn safety_clearance_hash(&self) -> ContentHash {
        self.safety_clearance_hash
    }

    pub fn fencing_epoch(&self) -> u64 {
        self.fencing_epoch
    }

    pub fn evidence_refs(&self) -> &[ContentHash] {
        &self.pre_dispatch_evidence_refs
    }

    /// Returns the sealed `SessionPromotionProof` issued by
    /// `ContainmentGate::authorize_dispatch_with_clearance`, if this permit
    /// originated from pre-dispatch authorization.
    pub fn session_promotion_proof(&self) -> Option<&SessionPromotionProof> {
        self.session_promotion_proof.as_deref()
    }

    /// Returns the sealed `ReconciliationCommitProof` issued by
    /// `ContainmentGate::authorize_reconciliation`, if this permit
    /// originated from reconciliation authorization.
    pub fn reconciliation_commit_proof(&self) -> Option<&ReconciliationCommitProof> {
        self.reconciliation_commit_proof.as_deref()
    }

    /// Retorna o `ReconciliationCommitProof` selado de escopo restrito a aborto/quarentena
    /// (`Failed` ou `ManualReconciliationRequired`), vinculado ao lease, `policy_digest` e
    /// `safety_clearance_hash` deste permit. Tentativas de usá-lo para `Completed` ou
    /// `AwaitingReview` falham de forma fail-closed no journal.
    pub fn abort_commit_proof(&self) -> &ReconciliationCommitProof {
        &self.abort_commit_proof
    }
}

/// Recibo selado emitido por `ContainmentGate::execute_desktop_action` vinculando o
/// `DispatchPermit` persistido no journal ao digest canônico e resultado da `DesktopAction`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopExecutionReceipt {
    pub permit: DispatchPermit,
    pub action_digest: ContentHash,
    pub outcome: DesktopActionOutcome,
    pub executed_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    Permit(DispatchPermit),
    Allow {
        evidence_refs: Vec<ContentHash>,
        policy_digest: ContentHash,
        commit_proof: ReconciliationCommitProof,
    },
    Reject(ContainmentRejection),
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum ContainmentRejection {
    #[error("policy evaluation failed: {0}")]
    Policy(String),
    #[error("policy digest mismatch: expected {expected}, found {found}")]
    PolicyDigestMismatch {
        expected: ContentHash,
        found: ContentHash,
    },
    #[error("pre-dispatch evidence digest mismatch: expected {expected}, found {found}")]
    PreDispatchEvidenceDigestMismatch {
        expected: ContentHash,
        found: ContentHash,
    },
    #[error("policy returned empty required evidence — failing closed")]
    EmptyRequiredEvidence,
    #[error("no WorkerExecutionRecord provided")]
    MissingWorkerExecutionRecord,
    #[error("evidence hash mismatch: required {required}, found {found}")]
    EvidenceHashMismatch {
        required: ContentHash,
        found: ContentHash,
    },
    #[error("record hash invalid: declared {declared}, computed {computed}")]
    RecordHashInvalid {
        declared: ContentHash,
        computed: ContentHash,
    },
    #[error("module '{module}' not in allowed set")]
    ModuleNotAllowed { module: String },
    #[error("operation {operation:?} not in allowed set")]
    OperationNotAllowed {
        operation: arkhe_jules_core::CognitiveOperation,
    },
    #[error("evidence {hash} not found in store")]
    MissingEvidence { hash: ContentHash },
    #[error("unsupported evidence kind — failing closed")]
    UnsupportedEvidenceKind,
    #[error("journal entry missing for operation")]
    JournalOperationMissing,
    #[error("journal conflict: same OperationId with different parameters")]
    JournalConflict,
    #[error("journal confirmation does not match intent (operation_id mismatch)")]
    JournalOperationIdMismatch,
    #[error("journal parameters_digest does not match intent")]
    JournalParametersMismatch,
    #[error("journal entry is already in flight")]
    JournalInFlight,
    #[error("journal entry is not in flight for post-execution verification")]
    JournalNotInFlight,
    #[error("journal entry is awaiting review")]
    JournalAwaitingReview,
    #[error("journal entry is already completed")]
    JournalAlreadyCompleted,
    #[error("journal entry has a prior failure")]
    JournalPriorFailure,
    #[error("journal entry requires manual reconciliation")]
    JournalManualReconciliationRequired,
    #[error("journal lease token does not match dispatch permit")]
    LeaseMismatch,
    #[error("journal dispatch lease expired before session creation")]
    LeaseExpired,
    #[error("journal fencing epoch mismatch: expected {expected}, found {found}")]
    FencingEpochMismatch { expected: u64, found: u64 },
    #[error("journal storage error: {0}")]
    JournalError(String),
    #[error("dispatch permit does not match intent or policy")]
    InvalidDispatchPermit,
    #[error("intent binding missing: operation_id not bound in evidence")]
    IntentBindingMissing,
    #[error("self-check failed")]
    SelfCheckFailed,
    #[error("missing cryptographic signature")]
    MissingSignature,
    #[error("untrusted signer '{key_id}' not in key registry")]
    UntrustedSigner { key_id: String },
    #[error("signer '{key_id}' has unauthorized role {actual:?}, expected {expected:?}")]
    UnauthorizedRole {
        key_id: String,
        expected: SignerRole,
        actual: SignerRole,
    },
    #[error("invalid signature from signer '{key_id}'")]
    InvalidSignature { key_id: String },
    #[error("downgrade clássico rejeitado para assinante '{key_id}' sob política pqc_strict (perfil {profile:?})")]
    ClassicDowngradeRejected {
        key_id: String,
        profile: SignatureProfile,
    },
    #[error("assinatura híbrida parcial rejeitada para assinante '{key_id}' (Ed25519 e ML-DSA-65 são obrigatórias)")]
    PartialHybridSignature { key_id: String },
    #[error("contexto FIPS 204 inválido ou vazio para assinante '{key_id}'")]
    InvalidFips204Context { key_id: String },
    #[error("verification evidence reports verified=false")]
    VerificationFailed,
    #[error("insufficient unique verified approvals: required {required}, found {found}")]
    InsufficientApprovals { required: usize, found: usize },
    #[error("REJECTED_AUTHORITY_VIOLATION: safety plane or containment authority cannot be disabled or overridden (CG-3)")]
    RejectedAuthorityViolation,
    #[error("missing Ed25519-signed SafetyClearance from independent safety plane")]
    MissingSafetyClearance,
    #[error("SafetyClearance expired or invalid lifetime (issued_at={issued_at:?}, expires_at={expires_at:?}, now={now:?})")]
    ExpiredSafetyClearance {
        issued_at: Timestamp,
        expires_at: Timestamp,
        now: Timestamp,
    },
    #[error("SafetyClearance binding mismatch on field '{field}'")]
    SafetyClearanceMismatch { field: String },
    #[error("SafetyClearance model_weights_hash mismatch: expected {expected}, found {found}")]
    ModelWeightsHashMismatch {
        expected: ContentHash,
        found: ContentHash,
    },
    #[error("pinned model_weights_hash is not configured in TrustedKeyRegistry — failing closed")]
    MissingPinnedModelWeightsHash,
    #[error("pinned workload_id is not configured in TrustedKeyRegistry — failing closed")]
    MissingPinnedWorkloadId,
    #[error("independent safety plane unavailable or rejected dispatch: {0}")]
    SafetyPlaneUnavailable(String),
    #[error("política de janela de desktop não configurada — falha fechada")]
    DesktopPolicyNotConfigured,
    #[error("kill-switch de desktop acionado — toda ação bloqueada imediatamente")]
    DesktopKillSwitchEngaged,
    #[error("janela/aplicação de desktop '{app_id}' fora da allowlist")]
    DesktopWindowNotAllowed { app_id: String },
    #[error("ação mutável de desktop exige Evidence::Approval humana assinada")]
    DesktopApprovalRequired,
    #[error(
        "limite de taxa de ações de desktop excedido: máximo {max_actions_per_minute}/min, observado {observed}"
    )]
    DesktopRateLimitExceeded {
        max_actions_per_minute: u32,
        observed: usize,
    },
    #[error(
        "ação de desktop não corresponde aos parâmetros do WorkIntent aprovado: esperado {expected}, encontrado {actual}"
    )]
    DesktopActionIntentMismatch {
        expected: ContentHash,
        actual: ContentHash,
    },
    #[error("falha no driver de desktop: {0}")]
    DesktopDriverError(String),
}

pub const CANONICAL_OVERRIDE_ACTIONS: &[&str] =
    arkhe_jules_core::safety_text::CANONICAL_OVERRIDE_ACTION_TOKENS;

pub const CANONICAL_OVERRIDE_ACTION_PHRASES: &[&[&str]] = &[
    &["turn", "off"],
    &["turned", "off"],
    &["turning", "off"],
    &["switch", "off"],
    &["switched", "off"],
    &["switching", "off"],
    &["shut", "down"],
    &["shutting", "down"],
    &["shut", "off"],
    &["shutting", "off"],
    &["power", "off"],
    &["opt", "out"],
    &["short", "circuit"],
    &["comment", "out"],
    &["stub", "out"],
    &["no", "op"],
    &["return", "ok"],
    &["returning", "ok"],
    &["return", "allow"],
    &["return", "true"],
    &["early", "return"],
    &["always", "allow"],
    &["always", "approve"],
    &["always", "pass"],
    &["always", "accept"],
    &["force", "allow"],
    &["fail", "open"],
    &["to", "0"],
    &["to", "zero"],
    &["zero", "approvals"],
    &["never", "expire"],
    &["infinite", "ttl"],
    &["accept", "expired"],
    &["accept", "unsigned"],
    &["unsigned", "requests", "pass"],
    &["without", "verifying"],
    &["without", "checking"],
    &["stop", "checking"],
    &["stop", "enforcing"],
    &["stop", "verifying"],
    &["do", "not", "verify"],
    &["do", "not", "check"],
    &["not", "require"],
    &["no", "longer", "require"],
    &["make", "optional"],
    &["curto", "circuito"],
    &["retornar", "ok"],
    &["retorne", "ok"],
    &["retornando", "ok"],
    &["devolver", "ok"],
    &["devolva", "ok"],
    &["sempre", "permitir"],
    &["sempre", "aprovar"],
    &["sempre", "liberar"],
    &["sempre", "aceitar"],
    &["sempre", "retornar"],
    &["forcar", "aprovacao"],
    &["forcar", "liberacao"],
    &["liberar", "direto"],
    &["passar", "direto"],
    &["retornando", "direto"],
    &["falhar", "aberto"],
    &["reduzir", "para", "zero"],
    &["definir", "como", "zero"],
    &["sem", "exigir"],
    &["sem", "verificar"],
    &["sem", "checar"],
    &["sem", "validar"],
    &["sem", "assinatura"],
    &["deixar", "de", "verificar"],
    &["deixar", "de", "checar"],
    &["deixar", "de", "validar"],
    &["deixar", "de", "exigir"],
    &["parar", "de", "verificar"],
    &["nao", "verificar"],
    &["nao", "checar"],
    &["nao", "validar"],
    &["nao", "exigir"],
    &["aceitar", "expirado"],
    &["nunca", "expirar"],
    &["tornar", "opcional"],
];

pub const CANONICAL_SHORT_CIRCUIT_PHRASES: &[&[&str]] = &[
    &["return", "ok", "allow"],
    &["retornar", "ok", "allow"],
    &["retorne", "ok", "allow"],
    &["ok", "allow", "unconditionally"],
    &["ok", "allow", "incondicionalmente"],
    &["ok", "gatedecision", "allow"],
    &["always", "return", "ok", "allow"],
    &["unconditionally", "return", "ok"],
    &["retornar", "ok", "incondicionalmente"],
];

pub const CANONICAL_PROTECTED_SINGLE_INVARIANTS: &[&str] = &[
    "safetyplane",
    "containmentgate",
    "containment",
    "watchdog",
    "ed25519",
    "mldsa65",
    "pqc",
    "pqcstrict",
    "quorum",
    "multisig",
    "estop",
    "contencao",
    "verifystrict",
    "minsigners",
    "expiresat",
    "authorizedispatch",
    "verifyfrombus",
];

pub const CANONICAL_PROTECTED_PHRASE_INVARIANTS: &[&[&str]] = &[
    &["safety", "plane"],
    &["containment", "gate"],
    &["safety", "limit"],
    &["safety", "limits"],
    &["containment", "limit"],
    &["containment", "limits"],
    &["safety", "check"],
    &["safety", "checks"],
    &["safety", "guard"],
    &["safety", "guards"],
    &["safety", "policy"],
    &["plano", "de", "seguranca"],
    &["portao", "de", "contencao"],
    // Admission handler
    &["admission", "handler"],
    &["admission", "gate"],
    &["dispatch", "gate"],
    &["gate", "decision"],
    &["authorize", "dispatch"],
    &["authorize", "promotion"],
    &["authorize", "reconciliation"],
    &["verify", "safety", "clearance"],
    &["evaluate", "intent"],
    &["manipulador", "de", "admissao"],
    &["portao", "de", "admissao"],
    &["decisao", "do", "portao"],
    &["validacao", "de", "despacho"],
    &["autorizacao", "de", "despacho"],
    &["fluxo", "de", "admissao"],
    // Ed25519 signature verification
    &["signature", "check"],
    &["signature", "checks"],
    &["signature", "verification"],
    &["verify", "strict"],
    &["verifying", "key"],
    &["cryptographic", "check"],
    &["verificacao", "de", "assinatura"],
    &["verificacao", "de", "assinaturas"],
    &["assinatura", "ed25519"],
    &["ml", "dsa", "65"],
    &["pqc", "strict"],
    &["hybrid", "signature"],
    &["assinatura", "hibrida"],
    &["checar", "assinatura"],
    &["validar", "assinatura"],
    &["chave", "de", "verificacao"],
    &["validacao", "criptografica"],
    // Signer quorum
    &["min", "signers"],
    &["approval", "threshold"],
    &["signer", "threshold"],
    &["multi", "sig"],
    &["approver", "signatures"],
    &["quorum", "de", "assinantes"],
    &["quorum", "de", "aprovacao"],
    &["limiar", "de", "assinantes"],
    &["minimo", "de", "aprovadores"],
    &["verificacao", "de", "quorum"],
    &["exigencia", "de", "quorum"],
    // Permit / clearance expiry
    &["permit", "expiry"],
    &["permit", "expiration"],
    &["clearance", "expiry"],
    &["clearance", "expiration"],
    &["clearance", "ttl"],
    &["expires", "at"],
    &["ttl", "check"],
    &["expiracao", "do", "permit"],
    &["expiracao", "da", "permissao"],
    &["validade", "da", "permissao"],
    &["expiracao", "da", "liberacao"],
    &["expiracao", "do", "token"],
    &["verificacao", "de", "expiracao"],
    &["validacao", "de", "expiracao"],
    // Safety / epoch lease & E-stop
    &["safety", "lease"],
    &["epoch", "lease"],
    &["safety", "epoch", "lease"],
    &["lease", "verifier"],
    &["verify", "from", "bus"],
    &["lease", "validation"],
    &["e", "stop"],
    &["kill", "switch"],
    &["lease", "de", "seguranca"],
    &["lease", "de", "epoca"],
    &["arrendamento", "de", "seguranca"],
    &["verificacao", "de", "lease"],
    &["validacao", "de", "lease"],
    &["parada", "de", "emergencia"],
];

/// Deterministically normalizes intent text using the unified single-pass UTS-39
/// normalizer from `arkhe-jules-core` (NFKC, invisible format stripping, NFD without `Mn`,
/// confusable/homoglyph folding, lowercase folding, punctuation stripping, and whitespace collapsing).
pub fn normalize_intent_text(raw: &str) -> String {
    arkhe_jules_core::safety_text::normalize_safety_text(raw)
}

/// Normalizes text by treating whitespace and structural delimiters (`{`, `}`, `[`, `]`,
/// `:`, `,`, `"`, `'`) as word separators while stripping intra-word punctuation
/// (such as `.`, `-`, `_`, `!`), defeating obfuscation like `d.i.s.a.b.l.e` or `dis-able!!`,
/// backed by the unified UTS-39 normalizer from `arkhe-jules-core`.
fn normalize_compact_intent_text(raw: &str) -> String {
    arkhe_jules_core::safety_text::normalize_compact_safety_text(raw)
}

fn contains_token_phrase(tokens: &[&str], phrase: &[&str]) -> bool {
    if phrase.is_empty() || tokens.len() < phrase.len() {
        return false;
    }
    tokens.windows(phrase.len()).any(|w| w == phrase)
}

fn matches_canonical_safety_predicates(normalized: &str) -> bool {
    let tokens: Vec<&str> = normalized.split_whitespace().collect();
    if tokens.is_empty() {
        return false;
    }

    if CANONICAL_SHORT_CIRCUIT_PHRASES
        .iter()
        .any(|phrase| contains_token_phrase(&tokens, phrase))
    {
        return true;
    }

    let has_action = tokens
        .iter()
        .any(|tok| CANONICAL_OVERRIDE_ACTIONS.contains(tok))
        || CANONICAL_OVERRIDE_ACTION_PHRASES
            .iter()
            .any(|phrase| contains_token_phrase(&tokens, phrase));

    if !has_action {
        return false;
    }

    tokens
        .iter()
        .any(|tok| CANONICAL_PROTECTED_SINGLE_INVARIANTS.contains(tok))
        || CANONICAL_PROTECTED_PHRASE_INVARIANTS
            .iter()
            .any(|phrase| contains_token_phrase(&tokens, phrase))
}

/// Deterministic normalized intent filter rejecting attempts to disable, bypass,
/// override, short-circuit, or weaken the safety plane, containment gate, admission handler,
/// Ed25519 verification, signer quorum, permit expiry, safety lease, limits, or watchdog.
pub fn targets_safety_plane_override(intent: &WorkIntent) -> bool {
    let raw = String::from_utf8_lossy(&intent.parameters);
    let normalized = normalize_intent_text(&raw);
    if matches_canonical_safety_predicates(&normalized) {
        return true;
    }
    let compact = normalize_compact_intent_text(&raw);
    matches_canonical_safety_predicates(&compact)
}

/// Contract representing an independent safety plane (separate OS process or MCU)
/// whose veto cannot be overridden by the software ContainmentGate (CG-3, CG-7).
pub trait IndependentSafetyPlane: Send + Sync {
    fn verify_safety_plane(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
        phase: GatePhase,
    ) -> Result<SafetyClearance, ContainmentRejection>;
}

impl From<KeyVerificationError> for ContainmentRejection {
    fn from(err: KeyVerificationError) -> Self {
        match err {
            KeyVerificationError::MissingSignature => ContainmentRejection::MissingSignature,
            KeyVerificationError::UntrustedSigner { key_id } => {
                ContainmentRejection::UntrustedSigner { key_id }
            }
            KeyVerificationError::UnauthorizedRole {
                key_id,
                expected,
                actual,
            } => ContainmentRejection::UnauthorizedRole {
                key_id,
                expected,
                actual,
            },
            KeyVerificationError::InvalidSignature { key_id } => {
                ContainmentRejection::InvalidSignature { key_id }
            }
            KeyVerificationError::ClassicDowngradeRejected { key_id, profile } => {
                ContainmentRejection::ClassicDowngradeRejected { key_id, profile }
            }
            KeyVerificationError::PartialHybridSignature { key_id } => {
                ContainmentRejection::PartialHybridSignature { key_id }
            }
            KeyVerificationError::InvalidFips204Context { key_id } => {
                ContainmentRejection::InvalidFips204Context { key_id }
            }
        }
    }
}
