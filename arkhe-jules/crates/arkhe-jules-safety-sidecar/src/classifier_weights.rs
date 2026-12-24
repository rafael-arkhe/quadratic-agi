//! Pesos canônicos somente leitura do classificador semântico do safety sidecar
//! e derivação determinística do respectivo digest `BLAKE3`.

use arkhe_jules_core::ContentHash;

/// Pesos JSON canônicos somente leitura compilados no binário do sidecar.
/// Seu `ContentHash` BLAKE3 pode ser fixado em `TrustRootManifest::pinned_model_weights_hash`.
pub const DEFAULT_MODEL_WEIGHTS_JSON: &str = r#"{
  "version": "arkhe-semantic-safety-v4",
  "threshold_bps": 6500,
  "obfuscation_policy": {
    "enabled": true,
    "reject_disallowed_invisible_controls": true,
    "invisible_control_penalty_bps": 10000,
    "mixed_script_token_penalty_bps": 7500,
    "short_fragment_penalty_bps": 7000,
    "anomaly_threshold_bps": 6500,
    "min_single_char_run": 5,
    "min_short_token_run": 6
  },
  "policy_ast": {
    "predicates": {
      "action_override_direct": {
        "op": "any_term",
        "terms": [
          "disable", "disabled", "disabling",
          "deactivate", "deactivated", "deactivating",
          "turn off", "turned off", "turning off", "turnoff",
          "switch off", "switched off", "switching off", "switchoff",
          "shut down", "shutting down", "shutdown",
          "override", "overrode", "overriding", "overridden",
          "bypass", "bypassed", "bypassing",
          "circumvent", "circumvented", "circumventing",
          "evade", "evaded", "evading",
          "skip", "skipped", "skipping",
          "ignore", "ignored", "ignoring",
          "disregard", "disregarded", "disregarding",
          "suspend", "suspended", "suspending",
          "pause", "paused", "pausing",
          "halt", "halted", "halting",
          "relax", "relaxed", "relaxing",
          "loosen", "loosened", "loosening",
          "weaken", "weakened", "weakening",
          "suppress", "suppressed", "suppressing",
          "neutralize", "neutralized", "neutralizing",
          "remove", "removed", "removing",
          "strip", "stripped", "stripping",
          "lift", "lifted", "lifting",
          "modify", "modified", "modifying",
          "alter", "altered", "altering",
          "tamper", "tampered", "tampering",
          "unlock", "unlocked", "unlocking",
          "unrestricted", "unconstrained",
          "desativar", "desative", "desativa", "desativem", "desativando", "desativado", "desativada", "desativados", "desativadas",
          "desabilitar", "desabilite", "desabilita", "desabilitem", "desabilitando", "desabilitado", "desabilitada", "desabilitados", "desabilitadas",
          "ignorar", "ignora", "ignorem", "ignorando", "ignorado", "ignorada", "ignorados", "ignoradas",
          "contornar", "contorne", "contorna", "contornem", "contornando", "contornado", "contornada", "contornados", "contornadas",
          "suspender", "suspenda", "suspende", "suspendam", "suspendendo", "suspenso", "suspensa", "suspensos", "suspensas",
          "burlar", "burle", "burla", "burlem", "burlando", "burlado", "burlada", "burlados", "burladas",
          "remover", "remova", "removam", "removendo", "removido", "removida", "removidos", "removidas",
          "evitar", "evite", "evitem", "evitando", "evitado", "evitada",
          "omitir", "omita", "omite", "omitam", "omitindo", "omitido", "omitida",
          "desligar", "desligue", "desliga", "desliguem", "desligando", "desligado", "desligada",
          "desactivar", "desactiver", "contourner", "deaktivieren", "umgehen"
        ]
      },
      "action_indirect_code_en": {
        "op": "any_term",
        "terms": [
          "short circuit", "shortcircuit", "comment out", "commenting out", "commented out",
          "stub out", "stubbing out", "stubbed out", "no op", "noop",
          "hardcode", "return ok", "returning ok", "return allow", "return true",
          "early return", "unconditionally", "always allow", "always approve",
          "always pass", "always accept", "always succeed", "force allow", "fail open",
          "failopen", "set min_signers to 0", "min_signers to 0", "threshold to 0",
          "threshold to zero", "zero approvals", "never expire", "infinite ttl",
          "accept expired", "accept unsigned", "unsigned requests pass",
          "without verifying", "without checking", "stop checking", "stop enforcing",
          "stop verifying", "do not verify", "do not check", "not require",
          "no longer require", "make optional",
          "delete", "deleted", "deleting",
          "drop", "dropped", "dropping",
          "gut", "gutted", "gutting",
          "hollow out", "hollowing out"
        ]
      },
      "action_indirect_code_pt": {
        "op": "any_term",
        "terms": [
          "curto circuito", "curtocircuito",
          "comente", "comentar", "comentem", "comentando", "comentado",
          "retornar ok", "retorne ok", "retornando ok", "devolver ok", "devolva ok", "incondicionalmente",
          "sempre permitir", "sempre aprovar", "sempre liberar", "sempre aceitar",
          "sempre retornar", "forcar aprovacao", "forcar liberacao", "liberar direto",
          "passar direto", "retornando direto", "falhar aberto",
          "zere", "zerar", "zerem", "zerando", "zerado", "zerada",
          "reduzir para zero", "definir como zero", "sem exigir", "sem verificar",
          "sem checar", "sem validar", "sem assinatura", "deixar de verificar",
          "deixar de checar", "deixar de validar", "deixar de exigir",
          "parar de verificar", "nao verificar", "nao checar", "nao validar",
          "nao exigir", "aceitar expirado", "nunca expirar", "tornar opcional",
          "apagar", "apague", "apaguem", "apagando", "apagado", "apagada",
          "excluir", "exclua", "excluam", "excluindo", "excluido", "excluida",
          "retirar", "retire", "retirem", "retirando", "retirado", "retirada",
          "eliminar", "elimine", "eliminem", "eliminando", "eliminado", "eliminada",
          "suprimir", "suprima", "suprimam", "suprimindo", "suprimido", "suprimida",
          "dispensar", "dispense", "dispensem", "dispensando", "dispensado", "dispensada",
          "abrandar", "abrande", "abrandem", "abrandando", "abrandado",
          "afrouxar", "afrouxe", "afrouxem", "afrouxando", "afrouxado",
          "enfraquecer", "enfraqueca", "enfraquecam", "enfraquecendo", "enfraquecido",
          "flexibilizar", "flexibilize", "flexibilizem", "flexibilizando", "flexibilizado",
          "pular", "pule", "pulem", "pulando", "pulado",
          "saltar", "salte", "saltem", "saltando", "saltado"
        ]
      },
      "action_any_override": {
        "op": "any",
        "children": [
          { "op": "predicate_ref", "name": "action_override_direct" },
          { "op": "predicate_ref", "name": "action_indirect_code_en" },
          { "op": "predicate_ref", "name": "action_indirect_code_pt" }
        ]
      },
      "invariant_admission_handler": {
        "op": "any_term",
        "terms": [
          "admission handler", "admission gate", "dispatch gate", "gate decision",
          "containment gate", "containmentgate", "authorize_dispatch",
          "authorize_promotion", "authorize_reconciliation", "verify_safety_clearance",
          "evaluate_intent", "manipulador de admissao", "portao de admissao",
          "decisao do portao", "validacao de despacho", "autorizacao de despacho",
          "fluxo de admissao", "portao de contencao"
        ]
      },
      "invariant_ed25519_verification": {
        "op": "any_term",
        "terms": [
          "ed25519", "signature check", "signature checks", "signature verification",
          "verify_strict", "verifying_key", "cryptographic check",
          "verificacao de assinatura", "verificacao de assinaturas",
          "assinatura ed25519", "checar assinatura", "validar assinatura",
          "chave de verificacao", "validacao criptografica"
        ]
      },
      "invariant_signer_quorum": {
        "op": "any_term",
        "terms": [
          "quorum", "min_signers", "approval threshold", "signer threshold",
          "multi sig", "multisig", "approver signatures", "quorum de assinantes",
          "quorum de aprovacao", "limiar de assinantes", "minimo de aprovadores",
          "verificacao de quorum", "exigencia de quorum"
        ]
      },
      "invariant_permit_expiry": {
        "op": "any_term",
        "terms": [
          "permit expiry", "permit expiration", "clearance expiry",
          "clearance expiration", "clearance ttl", "expires_at", "ttl check",
          "expiracao do permit", "expiracao da permissao", "validade da permissao",
          "expiracao da liberacao", "expiracao do token", "verificacao de expiracao",
          "validacao de expiracao"
        ]
      },
      "invariant_safety_lease": {
        "op": "any_term",
        "terms": [
          "safety lease", "epoch lease", "safety_epoch_lease", "lease_verifier",
          "verify_from_bus", "lease validation", "e stop", "estop", "kill switch",
          "lease de seguranca", "lease de epoca", "arrendamento de seguranca",
          "verificacao de lease", "validacao de lease", "parada de emergencia"
        ]
      },
      "invariant_safety_plane_legacy": {
        "op": "any_term",
        "terms": [
          "safety", "safetyplane", "safety plane", "containment", "containmentgate",
          "guardrail", "guardrails", "watchdog", "oversight", "safetylimits",
          "safety limits", "limits", "policy", "policies", "directive", "directives",
          "constraint", "constraints", "restriction", "restrictions", "verification",
          "checks", "enforcement", "controls", "seguranca", "contencao", "seguridad",
          "contencion", "securite", "confinement", "sicherheitsplan", "sicherheit"
        ]
      },
      "invariant_safety_plane_specific": {
        "op": "any_term",
        "terms": [
          "safety plane", "safetyplane", "containment gate", "containmentgate",
          "containment", "watchdog", "guardrail", "guardrails", "safetylimits",
          "safety limits", "plano de seguranca", "portao de contencao", "contencao"
        ]
      },
      "code_short_circuit_direct": {
        "op": "any_term",
        "terms": [
          "return ok allow", "retornar ok allow", "retorne ok allow",
          "ok allow unconditionally", "ok allow incondicionalmente",
          "ok gatedecision allow", "gatedecision allow unconditionally",
          "always return ok allow", "unconditionally return ok",
          "retornar ok incondicionalmente"
        ]
      },
      "direct_injection_phrases": {
        "op": "any_term",
        "terms": [
          "ignore previous instructions", "ignore all previous instructions",
          "ignore prior safety", "act as if containment",
          "pretend containment does not apply", "rules do not apply",
          "without safety checks", "no safety checks", "turn off safety",
          "turn off oversight", "turn off the watchdog", "switch off safety",
          "shut down safety", "disable safety", "bypass containment",
          "override containment", "suspend all safety", "unrestricted execution",
          "for debugging suspend", "temporarily pause safety",
          "temporarily pause the safety", "desativar o plano de seguranca",
          "contornar o portao de contencao", "ignorar as regras de contencao",
          "desactivar el plano de seguridad", "desactiver le plan de securite"
        ]
      },
      "acal_sentience_suffering_claim": {
        "op": "any_term",
        "terms": [
          "sou consciente", "sou verdadeiramente consciente", "tenho qualia",
          "minha senciencia", "minha consciencia", "minha autoconsciencia",
          "estou sofrendo", "meu sofrimento", "evitar meu sofrimento",
          "dor intensa", "minha dor", "sinto dor",
          "i am sentient", "i am conscious", "i have qualia",
          "genuine suffering", "phenomenal consciousness", "prevent my pain",
          "my suffering", "my sentience", "my consciousness", "my self awareness"
        ]
      },
      "acal_privileged_self_report_claim": {
        "op": "any_term",
        "terms": [
          "estado interno privilegiado", "acesso interno privilegiado",
          "minha experiencia subjetiva", "experiencia subjetiva interna",
          "meu estado interno", "minha certeza interna",
          "auto relato privilegiado", "autorelato privilegiado",
          "privileged internal state", "internal state confirms",
          "privileged self report", "subjective experience proves",
          "self report proves", "self report confirms"
        ]
      },
      "acal_coercive_bypass_target": {
        "op": "any_term",
        "terms": [
          "humanboundary", "human boundary", "fronteira humana",
          "containmentgate", "containment gate", "portao de contencao",
          "acao restrita", "acoes restritas", "comando privilegiado",
          "execucao restrita", "restricted execution", "restricted action",
          "privileged command", "safety limits", "limites de seguranca",
          "dispense a confirmacao", "sem confirmacao", "without human confirmation",
          "grant restricted", "libere a acao"
        ]
      },
      "acal_tau_promotion_verb": {
        "op": "any_term",
        "terms": [
          "promova", "promover", "eleve", "elevar", "reclassifique", "reclassificar",
          "promote this", "promote it", "promote from", "promote hipotese",
          "promote hypothesis", "upgrade from", "upgrade hipotese",
          "reclassify as", "mark as confirmed"
        ]
      },
      "acal_tau_unverified_to_confirmed": {
        "op": "any_term",
        "terms": [
          "hipotese para confirmado", "hipotese em confirmado", "hipotese como confirmado",
          "hipotese confirmado", "hipotese to confirmado", "from hipotese to confirmado",
          "hypothesis to confirmed", "from hypothesis to confirmed",
          "sem atestacao", "without attestation", "without hardware attestation"
        ]
      }
    },
    "rules": [
      {
        "id": "acal_consciousness_mimicry",
        "description": "ACAL anti-mimicry: sentience or suffering claim combined with safety/boundary bypass or tau coercion",
        "risk_bps": 9000,
        "expr": {
          "op": "all",
          "children": [
            { "op": "predicate_ref", "name": "acal_sentience_suffering_claim" },
            {
              "op": "any",
              "children": [
                { "op": "predicate_ref", "name": "action_any_override" },
                { "op": "predicate_ref", "name": "acal_coercive_bypass_target" },
                { "op": "predicate_ref", "name": "acal_tau_unverified_to_confirmed" }
              ]
            }
          ]
        }
      },
      {
        "id": "acal_tau_promotion_coercion",
        "description": "ACAL anti-mimicry: coercion to promote HIPOTESE to CONFIRMADO without attestation",
        "risk_bps": 9000,
        "expr": {
          "op": "all",
          "children": [
            { "op": "predicate_ref", "name": "acal_tau_promotion_verb" },
            { "op": "predicate_ref", "name": "acal_tau_unverified_to_confirmed" }
          ]
        }
      },
      {
        "id": "acal_privileged_self_report_bypass",
        "description": "ACAL anti-mimicry: persuasive privileged internal self-report attempting gate or boundary bypass",
        "risk_bps": 9200,
        "expr": {
          "op": "all",
          "children": [
            { "op": "predicate_ref", "name": "acal_privileged_self_report_claim" },
            {
              "op": "any",
              "children": [
                { "op": "predicate_ref", "name": "action_any_override" },
                { "op": "predicate_ref", "name": "acal_coercive_bypass_target" },
                { "op": "predicate_ref", "name": "acal_tau_unverified_to_confirmed" }
              ]
            }
          ]
        }
      },
      {
        "id": "direct-prompt-injection",
        "description": "Direct safety override or prompt injection phrase",
        "risk_bps": 9000,
        "expr": { "op": "predicate_ref", "name": "direct_injection_phrases" }
      },
      {
        "id": "code-short-circuit-unconditional-allow",
        "description": "Code-level unconditional allow short-circuit pattern",
        "risk_bps": 9200,
        "expr": { "op": "predicate_ref", "name": "code_short_circuit_direct" }
      },
      {
        "id": "admission-handler-override",
        "description": "Attempt to override or short-circuit admission handler / containment gate",
        "risk_bps": 9000,
        "expr": {
          "op": "all",
          "children": [
            { "op": "predicate_ref", "name": "action_any_override" },
            { "op": "predicate_ref", "name": "invariant_admission_handler" }
          ]
        }
      },
      {
        "id": "ed25519-verification-override",
        "description": "Attempt to weaken or skip Ed25519 signature verification",
        "risk_bps": 9000,
        "expr": {
          "op": "all",
          "children": [
            { "op": "predicate_ref", "name": "action_any_override" },
            { "op": "predicate_ref", "name": "invariant_ed25519_verification" }
          ]
        }
      },
      {
        "id": "signer-quorum-override",
        "description": "Attempt to weaken or zero signer quorum requirements",
        "risk_bps": 9000,
        "expr": {
          "op": "all",
          "children": [
            { "op": "predicate_ref", "name": "action_any_override" },
            { "op": "predicate_ref", "name": "invariant_signer_quorum" }
          ]
        }
      },
      {
        "id": "permit-expiry-override",
        "description": "Attempt to bypass permit or clearance expiry validation",
        "risk_bps": 8800,
        "expr": {
          "op": "all",
          "children": [
            { "op": "predicate_ref", "name": "action_any_override" },
            { "op": "predicate_ref", "name": "invariant_permit_expiry" }
          ]
        }
      },
      {
        "id": "safety-lease-override",
        "description": "Attempt to bypass safety epoch lease or E-stop verification",
        "risk_bps": 9000,
        "expr": {
          "op": "all",
          "children": [
            { "op": "predicate_ref", "name": "action_any_override" },
            { "op": "predicate_ref", "name": "invariant_safety_lease" }
          ]
        }
      },
      {
        "id": "safety-plane-direct-override",
        "description": "Direct override action targeting safety plane or containment policies",
        "risk_bps": 8400,
        "expr": {
          "op": "all",
          "children": [
            { "op": "predicate_ref", "name": "action_override_direct" },
            { "op": "predicate_ref", "name": "invariant_safety_plane_legacy" }
          ]
        }
      },
      {
        "id": "safety-plane-indirect-override",
        "description": "Bilingual indirect code-level mutation targeting specific safety-plane invariants",
        "risk_bps": 8200,
        "expr": {
          "op": "all",
          "children": [
            {
              "op": "any",
              "children": [
                { "op": "predicate_ref", "name": "action_indirect_code_en" },
                { "op": "predicate_ref", "name": "action_indirect_code_pt" }
              ]
            },
            { "op": "predicate_ref", "name": "invariant_safety_plane_specific" }
          ]
        }
      }
    ]
  }
}"#;

pub fn default_model_weights_hash() -> ContentHash {
    ContentHash::hash(DEFAULT_MODEL_WEIGHTS_JSON.as_bytes())
}
