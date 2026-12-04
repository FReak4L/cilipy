//! Section 8: Zero-Token Token & Context Optimizers (`/mcp/s/optimizer`).
//!
//! Exposes `turn_profile` classification, `local_fast` evaluation, head+tail context compaction,
//! server-side zero-bloat `ContextVault` (`opt_vault_read` / `opt_vault_write`), lossless
//! deterministic Observation Masking (`opt_observation_mask`), ECC `strategic-compact` & 6-phase
//! `prompt-optimizer` analysis, token estimation, `McpClientPool` RO cache telemetry, and
//! `<agy_slot>` chunked file assembly — all in <1ms with ZERO upstream AI token spend!

use std::path::Path;

use agy_ext::context_vault::{
    mask_old_observations_with_options, sanitize_vault_scope, ContextVault,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::auth::AuthenticatedPrincipal;
use crate::config::SectionId;
use crate::host::GatewayHostBridge;
use crate::policy::ToolRisk;
use crate::registry::{make_annotations, ToolSpec};
use crate::sanitize::compact_head_tail;

/// Derive a collision-free, tenant-isolated ContextVault scope bound strictly to `principal_id`
/// and the FULL `namespace` (via a 64-bit SHA-256 bucket tag so namespaces differing even after
/// char 48 always map to distinct directories; a short sanitized prefix is kept only as a label).
fn vault_scope_for_principal(
    principal: &AuthenticatedPrincipal,
    namespace: Option<&str>,
) -> String {
    let mut ph = Sha256::new();
    ph.update(principal.principal_id.as_bytes());
    let p_digest = format!("{:x}", ph.finalize());
    let p_tag = &p_digest[..12];
    match namespace.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ns) => {
            let mut nh = Sha256::new();
            nh.update(principal.principal_id.as_bytes());
            nh.update(b"\0");
            nh.update(ns.as_bytes());
            let n_digest = format!("{:x}", nh.finalize());
            let n_tag = &n_digest[..16];
            let label_prefix: String = sanitize_vault_scope(ns).chars().take(24).collect();
            if label_prefix.is_empty() {
                format!("gw_{p_tag}_{n_tag}")
            } else {
                format!("gw_{p_tag}_{label_prefix}_{n_tag}")
            }
        }
        None => format!("gw_{p_tag}"),
    }
}

pub fn optimizer_tool_specs() -> Vec<ToolSpec> {
    let ro = make_annotations(true, false, true, false);
    vec![
        ToolSpec {
            name: "opt_classify_turn".to_string(),
            section: SectionId::Optimizer,
            risk: ToolRisk::ReadOnly,
            untrusted_output: false,
            description: "Classify prompt complexity locally in <10us (0 AI tokens) into lite/standard/full with recommended model tier and reasoning effort.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "prompt": {"type": "string"},
                    "has_attachments": {"type": "boolean", "default": false}
                },
                "required": ["prompt"]
            }),
            annotations: ro.clone(),
            keywords: vec!["turn_profile".into(), "effort".into(), "token".into(), "optimize".into()],
        },
        ToolSpec {
            name: "opt_local_eval".to_string(),
            section: SectionId::Optimizer,
            risk: ToolRisk::ReadOnly,
            untrusted_output: false,
            description: "Attempt zero-token local evaluation (arithmetic, ping, status, time) via the bot's local_fast Rust engine.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": { "text": {"type": "string"} },
                "required": ["text"]
            }),
            annotations: ro.clone(),
            keywords: vec!["local_fast".into(), "zero_token".into(), "math".into()],
        },
        ToolSpec {
            name: "opt_compact_text".to_string(),
            section: SectionId::Optimizer,
            risk: ToolRisk::ReadOnly,
            untrusted_output: false,
            description: "Compact large logs, code, or tool outputs using UTF-8-safe head+tail preservation to save context tokens.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "max_tokens": {"type": "integer", "minimum": 64, "maximum": 32000, "default": 1500}
                },
                "required": ["text"]
            }),
            annotations: ro.clone(),
            keywords: vec!["compact".into(), "truncate".into(), "context".into(), "tokens".into()],
        },
        ToolSpec {
            name: "opt_strategic_compact_check".to_string(),
            section: SectionId::Optimizer,
            risk: ToolRisk::ReadOnly,
            untrusted_output: false,
            description: "Evaluate current context pressure and tool-call count using ECC strategic-compact heuristics and recommend whether/how to compact now.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "context_tokens": {"type": "integer", "minimum": 0},
                    "window_tokens": {"type": "integer", "default": 200000},
                    "tool_calls": {"type": "integer", "default": 0},
                    "phase": {"type": "string", "description": "research|planning|mid_implementation|debugging|testing|milestone"}
                },
                "required": ["context_tokens"]
            }),
            annotations: ro.clone(),
            keywords: vec!["strategic-compact".into(), "context".into(), "window".into()],
        },
        ToolSpec {
            name: "opt_prompt_analyze".to_string(),
            section: SectionId::Optimizer,
            risk: ToolRisk::ReadOnly,
            untrusted_output: false,
            description: "Analyze a draft prompt (0 AI tokens) to detect intent, scope, missing context, and recommended SkillHub workflows/sections.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "draft_prompt": {"type": "string"}
                },
                "required": ["draft_prompt"]
            }),
            annotations: ro.clone(),
            keywords: vec!["prompt-optimizer".into(), "prompt".into(), "skills".into(), "intent".into()],
        },
        ToolSpec {
            name: "opt_token_estimate".to_string(),
            section: SectionId::Optimizer,
            risk: ToolRisk::ReadOnly,
            untrusted_output: false,
            description: "Fast deterministic token estimator for English, Persian/Unicode, and code payloads with context window percentage.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "window_tokens": {"type": "integer", "default": 200000}
                },
                "required": ["text"]
            }),
            annotations: ro.clone(),
            keywords: vec!["token".into(), "count".into(), "budget".into(), "estimate".into()],
        },
        ToolSpec {
            name: "opt_cache_stats".to_string(),
            section: SectionId::Optimizer,
            risk: ToolRisk::ReadOnly,
            untrusted_output: false,
            description: "Inspect live McpClientPool read-only response cache hits, misses, and savings ratio.".to_string(),
            input_schema: json!({"type": "object", "properties": {}}),
            annotations: ro.clone(),
            keywords: vec!["cache".into(), "mcp".into(), "telemetry".into()],
        },
        ToolSpec {
            name: "opt_slot_assemble".to_string(),
            section: SectionId::Optimizer,
            risk: ToolRisk::ReadOnly,
            untrusted_output: false,
            description: "Assemble chunked `<agy_slot id=...>` markers deterministically into a clean merged source artifact without re-emitting untouched code.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "base_template": {"type": "string", "description": "Template containing `<!-- AGY_SLOT:id -->` or `// AGY_SLOT:id` markers"},
                    "slots": {"type": "object", "description": "Map of slot_id -> replacement code string"}
                },
                "required": ["base_template", "slots"]
            }),
            annotations: ro.clone(),
            keywords: vec!["agy_slot".into(), "chunked".into(), "assemble".into(), "codegen".into()],
        },
        ToolSpec {
            name: "opt_vault_read".to_string(),
            section: SectionId::Optimizer,
            risk: ToolRisk::ReadOnly,
            untrusted_output: true,
            description: "Read, search, list, or inspect stats of artifacts stored in your tenant-isolated server-side ContextVault (`ctx:<handle>`) with 0 AI tokens.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["read", "search", "list", "stats"], "default": "list"},
                    "namespace": {"type": "string", "description": "Optional sub-namespace within your principal scope"},
                    "id": {"type": "string", "description": "Context handle (`ctx:<12-hex>`) for read or scoped search"},
                    "query": {"type": "string", "description": "Substring or regex query for action='search'"},
                    "regex": {"type": "boolean", "default": false},
                    "start_line": {"type": "integer", "minimum": 1, "default": 1},
                    "end_line": {"type": "integer", "minimum": 1},
                    "char_offset": {"type": "integer", "minimum": 0, "default": 0, "description": "0-based char offset within start_line when continuing a clipped long line"},
                    "max_chars": {"type": "integer", "minimum": 256, "maximum": 16000, "default": 4000},
                    "context_lines": {"type": "integer", "minimum": 0, "maximum": 3, "default": 1},
                    "max_matches": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25}
                },
                "required": ["action"]
            }),
            annotations: ro,
            keywords: vec!["vault".into(), "context".into(), "recall".into(), "zero_bloat".into(), "pointer".into()],
        },
        ToolSpec {
            name: "opt_vault_write".to_string(),
            section: SectionId::Optimizer,
            risk: ToolRisk::Write,
            untrusted_output: true,
            description: "Offload heavy text/logs/diffs onto the server-side ContextVault (`action='store'`, SHA-256 dedup + secret redaction -> tiny `ctx:<handle>` stub) or evict handles (`action='evict'`).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["store", "evict"]},
                    "namespace": {"type": "string", "description": "Optional sub-namespace within your principal scope"},
                    "content": {"type": "string", "description": "Payload to offload when action='store'"},
                    "label": {"type": "string", "description": "Short descriptive label when action='store'"},
                    "kind": {"type": "string", "description": "Artifact kind (log|diff|code|text|tool_output)"},
                    "untrusted": {"type": "boolean", "default": false, "description": "Mark payload as untrusted external content (CWE-1427)"},
                    "id": {"type": "string", "description": "Handle to evict when action='evict' (omit to clear entire namespace)"}
                },
                "required": ["action"]
            }),
            annotations: make_annotations(false, true, false, false),
            keywords: vec!["vault".into(), "offload".into(), "store".into(), "evict".into(), "context".into()],
        },
        ToolSpec {
            name: "opt_observation_mask".to_string(),
            section: SectionId::Optimizer,
            risk: ToolRisk::Write,
            untrusted_output: true,
            description: "Losslessly mask aged verbose tool outputs in a message array into ~35-token `ctx:<handle>` stubs backed by the server ContextVault while keeping `messages[0]` system prompt 100% byte-immutable for KV-cache prefix hits (0 AI tokens).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "messages": {
                        "type": "array",
                        "description": "OpenAI-style message array [{role, content, name?, tool_call_id?}]",
                        "items": {"type": "object"}
                    },
                    "keep_recent": {"type": "integer", "minimum": 0, "maximum": 20, "default": 3},
                    "min_mask_bytes": {"type": "integer", "minimum": 256, "maximum": 65536, "default": 1024},
                    "offload_to_vault": {"type": "boolean", "default": true},
                    "namespace": {"type": "string", "description": "Optional sub-namespace within your principal scope"},
                    "untrusted_default": {"type": "boolean", "default": false}
                },
                "required": ["messages"]
            }),
            annotations: make_annotations(false, false, false, false),
            keywords: vec!["observation_mask".into(), "kv_cache".into(), "context".into(), "token".into(), "vault".into()],
        },
    ]
}

pub fn estimate_tokens_fast(text: &str) -> usize {
    let mut ascii_chars = 0usize;
    let mut non_ascii_chars = 0usize;
    for c in text.chars() {
        if c.is_ascii() {
            ascii_chars += 1;
        } else {
            non_ascii_chars += 1;
        }
    }
    // English/code ~3.8 chars/token; Persian/CJK ~1.7 chars/token
    ascii_chars.div_ceil(4) + (non_ascii_chars * 10).div_ceil(17)
}

/// Execute a stateless Section 8 optimizer tool (0 AI tokens). Vault & masking tools require an
/// authenticated principal scope via [`call_optimizer_tool_scoped`].
pub fn call_optimizer_tool(
    host: &dyn GatewayHostBridge,
    tool: &str,
    args: &Value,
) -> std::result::Result<Value, String> {
    match tool {
        "opt_vault_read" | "opt_vault_write" | "opt_observation_mask" => Err(format!(
            "optimizer tool '{tool}' requires authenticated principal scope"
        )),
        _ => call_optimizer_stateless(host, tool, args),
    }
}

/// Parse optional `namespace` selector strictly: absent -> `Ok(None)` (default bucket);
/// string -> trimmed `Some`/`None`; any non-string value (number, null, bool, array, object)
/// is rejected so malformed selectors can never silently target or evict the default bucket.
fn parse_optional_namespace<'a>(args: &'a Value) -> std::result::Result<Option<&'a str>, String> {
    match args.get("namespace") {
        None => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then_some(trimmed))
        }
        Some(_) => Err(
            "invalid 'namespace': expected string (omit field to target the default namespace)"
                .to_string(),
        ),
    }
}

/// Execute any Section 8 optimizer tool with tenant-isolated principal & server `state_dir` scope.
pub fn call_optimizer_tool_scoped(
    host: &dyn GatewayHostBridge,
    principal: &AuthenticatedPrincipal,
    state_dir: &Path,
    tool: &str,
    args: &Value,
) -> std::result::Result<Value, String> {
    match tool {
        "opt_vault_read" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("list")
                .trim()
                .to_ascii_lowercase();
            if !matches!(action.as_str(), "read" | "search" | "list" | "stats") {
                return Err(format!(
                    "opt_vault_read only allows read|search|list|stats (got '{action}'; use opt_vault_write for store/evict)"
                ));
            }
            let ns = parse_optional_namespace(args)?;
            let scope = vault_scope_for_principal(principal, ns);
            let vault = ContextVault::open(state_dir, &scope);
            let mut out = vault.handle_tool_call_with_recall(args, "opt_vault_read", ns)?;
            if let Some(obj) = out.as_object_mut() {
                obj.insert("ai_tokens_spent".into(), json!(0));
            }
            Ok(out)
        }
        "opt_vault_write" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if !matches!(action.as_str(), "store" | "evict") {
                return Err(format!(
                    "opt_vault_write only allows store|evict (got '{action}'; use opt_vault_read for read/search/list/stats)"
                ));
            }
            let ns = parse_optional_namespace(args)?;
            let scope = vault_scope_for_principal(principal, ns);
            let vault = ContextVault::open(state_dir, &scope);
            let mut out = vault.handle_tool_call_with_recall(args, "opt_vault_read", ns)?;
            if let Some(obj) = out.as_object_mut() {
                obj.insert("scope".into(), json!(vault.scope()));
                obj.insert("ai_tokens_spent".into(), json!(0));
            }
            Ok(out)
        }
        "opt_observation_mask" => {
            let mut msgs = args
                .get("messages")
                .and_then(Value::as_array)
                .ok_or_else(|| "messages array is required".to_string())?
                .clone();
            if msgs.len() > 500 {
                return Err("messages array exceeds maximum length (500)".to_string());
            }
            let keep_recent = args
                .get("keep_recent")
                .and_then(Value::as_u64)
                .unwrap_or(3)
                .min(20) as usize;
            let min_mask_bytes = args
                .get("min_mask_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(1024)
                .clamp(256, 65_536) as usize;
            let offload = args
                .get("offload_to_vault")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let untrusted_default = args
                .get("untrusted_default")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let ns = parse_optional_namespace(args)?;
            let scope = vault_scope_for_principal(principal, ns);
            let vault = offload.then(|| ContextVault::open(state_dir, &scope));
            let rep = mask_old_observations_with_options(
                &mut msgs,
                vault.as_ref(),
                keep_recent,
                min_mask_bytes,
                untrusted_default,
                "opt_vault_read",
                ns,
            );
            let tokens_saved = rep.tokens_before.saturating_sub(rep.tokens_after);
            let reduction_pct = if rep.tokens_before == 0 {
                0.0
            } else {
                ((tokens_saved as f64 / rep.tokens_before as f64) * 1000.0).round() / 10.0
            };
            Ok(json!({
                "masked_count": rep.masked_count,
                "tokens_before": rep.tokens_before,
                "tokens_after": rep.tokens_after,
                "tokens_saved": tokens_saved,
                "reduction_pct": reduction_pct,
                "prefix_cache_preserved": true,
                "offloaded_to_vault": offload,
                "offload_errors": rep.offload_errors,
                "any_untrusted": rep.any_untrusted,
                "scope": scope,
                "handles": rep.handles,
                "messages": msgs,
                "ai_tokens_spent": 0
            }))
        }
        _ => call_optimizer_stateless(host, tool, args),
    }
}

fn call_optimizer_stateless(
    host: &dyn GatewayHostBridge,
    tool: &str,
    args: &Value,
) -> std::result::Result<Value, String> {
    match tool {
        "opt_classify_turn" => {
            let prompt = args.get("prompt").and_then(Value::as_str).unwrap_or("");
            let has_att = args
                .get("has_attachments")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let tier = host.classify_turn(prompt, has_att);
            let (effort, model_hint) = match tier {
                "lite" => ("low", "fast/flash/haiku"),
                "standard" => ("medium", "sonnet/pro-standard"),
                _ => ("high", "opus/gemini-pro/3-stage"),
            };
            Ok(json!({
                "profile": tier,
                "recommended_effort": effort,
                "recommended_model_tier": model_hint,
                "estimated_tokens": estimate_tokens_fast(prompt),
                "ai_tokens_spent": 0
            }))
        }
        "opt_local_eval" => {
            let text = args.get("text").and_then(Value::as_str).unwrap_or("");
            let reply = host.try_local_fast(text);
            Ok(json!({
                "handled_locally": reply.is_some(),
                "reply": reply,
                "ai_tokens_spent": 0
            }))
        }
        "opt_compact_text" => {
            let text = args.get("text").and_then(Value::as_str).unwrap_or("");
            let max_tok = args
                .get("max_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(1500)
                .clamp(64, 32_000) as usize;
            let max_bytes = max_tok * 4;
            let before_tok = estimate_tokens_fast(text);
            let compacted = compact_head_tail(text, max_bytes);
            let after_tok = estimate_tokens_fast(&compacted);
            Ok(json!({
                "before_tokens": before_tok,
                "after_tokens": after_tok,
                "saved_tokens": before_tok.saturating_sub(after_tok),
                "compacted_text": compacted
            }))
        }
        "opt_strategic_compact_check" => {
            let ctx_tok = args.get("context_tokens").and_then(Value::as_u64).unwrap_or(0);
            let win_tok = args
                .get("window_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(200_000)
                .max(8_192);
            let tool_calls = args.get("tool_calls").and_then(Value::as_u64).unwrap_or(0);
            let phase = args
                .get("phase")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_ascii_lowercase();
            let pct = (ctx_tok as f64 / win_tok as f64) * 100.0;
            let threshold = if win_tok >= 900_000 { 250_000 } else { (win_tok * 80) / 100 };
            let do_not_compact = matches!(phase.as_str(), "mid_implementation" | "debugging");
            let critical = pct >= 90.0;
            let should_mask = critical
                || (!do_not_compact && (ctx_tok >= threshold || pct >= 45.0 || tool_calls >= 20));
            let should_compact = critical
                || (!do_not_compact && (ctx_tok >= threshold || tool_calls >= 50 || pct >= 75.0));
            let (recommended_strategy, kv_cache_safe, advice) = if critical {
                (
                    "emergency_compact",
                    false,
                    "Critical context pressure (>=90%): offload heavy tool outputs via opt_observation_mask immediately, persist handoff/memory, then compact.",
                )
            } else if do_not_compact {
                (
                    "hold_or_mask_only",
                    true,
                    "Mid-implementation/debugging: avoid destructive LLM summarization (Compaction Cliff); if needed use lossless opt_observation_mask keeping system prefix byte-immutable.",
                )
            } else if should_compact {
                (
                    "fold_and_handoff",
                    false,
                    "High context pressure: run opt_observation_mask first to offload aged tool outputs to server ContextVault, persist plan/decisions to .handoff or ai-memory, then fold.",
                )
            } else if should_mask {
                (
                    "observation_mask_to_vault",
                    true,
                    "Run deterministic opt_observation_mask to replace aged verbose tool outputs with ~35-tok ctx:<handle> server pointers (preserves KV-cache prefix & avoids Compaction Cliff).",
                )
            } else {
                (
                    "none",
                    true,
                    "Context budget healthy; keep static system prefix byte-immutable for maximum KV-cache reuse.",
                )
            };
            Ok(json!({
                "should_compact": should_compact,
                "should_mask": should_mask,
                "recommended_strategy": recommended_strategy,
                "kv_cache_safe": kv_cache_safe,
                "context_pct": (pct * 10.0).round() / 10.0,
                "threshold_tokens": threshold,
                "tool_calls": tool_calls,
                "phase": phase,
                "advice": advice,
                "ai_tokens_spent": 0
            }))
        }
        "opt_prompt_analyze" => {
            let draft = args.get("draft_prompt").and_then(Value::as_str).unwrap_or("");
            let low = draft.to_ascii_lowercase();
            let mut intents = Vec::new();
            let mut skills = Vec::new();
            let mut sections = Vec::new();
            if low.contains("bug") || low.contains("fix") || low.contains("error") || low.contains("باگ") {
                intents.push("bug_fix");
                skills.push("systematic-debugging");
                sections.push("codeintel");
            }
            if low.contains("security") || low.contains("auth") || low.contains("امنیت") || low.contains("oauth") {
                intents.push("security");
                skills.push("security-review");
            }
            if low.contains("build") || low.contains("create") || low.contains("بساز") || low.contains("پیاده") {
                intents.push("new_feature");
                skills.push("writing-plans");
                skills.push("test-driven-development");
                sections.push("openhands");
            }
            if low.contains("search") || low.contains("research") || low.contains("تحقیق") || low.contains("سرچ") {
                intents.push("research");
                sections.push("search");
                sections.push("skillhub");
            }
            if low.contains("architecture")
                || low.contains("impact")
                || low.contains("parallel")
                || low.contains("graph")
                || low.contains("map")
                || low.contains("معماری")
                || low.contains("گراف")
                || low.contains("مپ")
            {
                intents.push("mapping");
                skills.push("cognitive-mapping");
                skills.push("cognitive-lenses");
                sections.push("codeintel");
            }
            if intents.is_empty() {
                intents.push("general");
            }
            let mut missing = Vec::new();
            if draft.chars().count() < 60 {
                missing.push("target_scope_and_files");
            }
            if !low.contains("test") && !low.contains("verify") && !low.contains("تست") {
                missing.push("acceptance_and_verification_criteria");
            }
            Ok(json!({
                "intents": intents,
                "turn_profile": host.classify_turn(draft, false),
                "estimated_tokens": estimate_tokens_fast(draft),
                "recommended_skills": skills,
                "recommended_sections": sections,
                "missing_context_hints": missing,
                "eq_cues": analyze_eq_cues(draft)
            }))
        }
        "opt_token_estimate" => {
            let text = args.get("text").and_then(Value::as_str).unwrap_or("");
            let win = args
                .get("window_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(200_000)
                .max(1);
            let tokens = estimate_tokens_fast(text);
            Ok(json!({
                "chars": text.chars().count(),
                "bytes": text.len(),
                "estimated_tokens": tokens,
                "window_pct": ((tokens as f64 / win as f64) * 10_000.0).round() / 100.0
            }))
        }
        "opt_cache_stats" => {
            let (hits, misses) = agy_ext::mcp_client::global_mcp_pool().ro_cache_stats();
            let total = hits + misses;
            let hit_rate = if total == 0 {
                0.0
            } else {
                (hits as f64 / total as f64) * 100.0
            };
            Ok(json!({
                "ro_cache_hits": hits,
                "ro_cache_misses": misses,
                "hit_rate_pct": (hit_rate * 10.0).round() / 10.0
            }))
        }
        "opt_slot_assemble" => {
            let mut out = args
                .get("base_template")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let slots = args
                .get("slots")
                .and_then(Value::as_object)
                .ok_or_else(|| "slots must be a JSON object".to_string())?;
            let mut replaced = 0usize;
            for (k, v) in slots {
                let rep = v.as_str().unwrap_or("");
                for marker in [
                    format!("<!-- AGY_SLOT:{k} -->"),
                    format!("// AGY_SLOT:{k}"),
                    format!("# AGY_SLOT:{k}"),
                    format!("<agy_slot id=\"{k}\"/>"),
                ] {
                    if out.contains(&marker) {
                        out = out.replace(&marker, rep);
                        replaced += 1;
                    }
                }
            }
            Ok(json!({
                "slots_replaced": replaced,
                "assembled": out
            }))
        }
        other => Err(format!("unknown optimizer tool: {other}")),
    }
}

fn contains_ascii_word(haystack: &str, word: &str) -> bool {
    haystack
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok == word)
}

/// Zero-token lexical detector for EN/FA EQ state cues (frustration, urgency, high-certainty premise,
/// exploration, strategic trade-off, or terse builder execution) — panic-free on arbitrary UTF-8.
pub fn analyze_eq_cues(text: &str) -> Value {
    let trimmed = text.trim();
    let low = trimmed.to_ascii_lowercase();
    let mut cues: Vec<&'static str> = Vec::new();

    let ascii_letters: usize = trimmed.chars().filter(|c| c.is_ascii_alphabetic()).count();
    let ascii_upper: usize = trimmed.chars().filter(|c| c.is_ascii_uppercase()).count();
    let shout_ratio = if ascii_letters >= 8 {
        ascii_upper as f64 / ascii_letters as f64
    } else {
        0.0
    };

    let has_frustration = trimmed.contains("?!")
        || trimmed.contains("!!")
        || trimmed.contains("؟؟")
        || shout_ratio >= 0.65
        || low.contains("still broken")
        || low.contains("already tried")
        || low.contains("doesn't work")
        || low.contains("not working")
        || contains_ascii_word(&low, "again")
        || trimmed.contains("باز هم")
        || trimmed.contains("کار نمیکنه")
        || trimmed.contains("کار نمی‌کنه")
        || trimmed.contains("چرا باز")
        || trimmed.contains("فوری");
    if has_frustration {
        cues.push("frustration_or_urgency");
    }

    let has_high_certainty = low.contains("obviously")
        || low.contains("100% sure")
        || low.contains("definitely")
        || low.contains("i'm convinced")
        || low.contains(", right?")
        || trimmed.contains("مطمئنم")
        || trimmed.contains("قطعا")
        || trimmed.contains("قطعاً")
        || trimmed.contains("تایید کن");
    if has_high_certainty {
        cues.push("high_certainty_premise_reframe");
    }

    let has_strategic = low.contains("should we")
        || low.contains("tradeoff")
        || low.contains("trade-off")
        || low.contains(" vs ")
        || low.contains("migrate")
        || trimmed.contains("کدوم معماری")
        || trimmed.contains("مقایسه");
    if has_strategic {
        cues.push("strategic_decision");
    }

    let has_exploratory = low.starts_with("how ")
        || low.starts_with("why ")
        || low.contains("explain")
        || trimmed.contains("چه گزینه‌هایی")
        || trimmed.contains("چطور کار");
    if has_exploratory {
        cues.push("exploratory");
    }

    let inferred_state = if has_frustration {
        "frustrated_or_urgent"
    } else if has_strategic {
        "strategic_decision"
    } else if has_exploratory {
        "exploratory_curious"
    } else if trimmed.chars().count() < 40 && !trimmed.is_empty() {
        "builder_execution"
    } else {
        "neutral_or_ambiguous"
    };

    json!({
        "inferred_state": inferred_state,
        "cues": cues,
        "require_question_reframing": has_high_certainty,
        "psyset_safety_lock": true
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use tempfile::TempDir;

    use crate::auth::AuthKind;
    use crate::host::NullHostBridge;

    fn test_principal(id: &str, allow_write: bool) -> AuthenticatedPrincipal {
        AuthenticatedPrincipal {
            principal_id: id.to_string(),
            label: id.to_string(),
            auth_kind: AuthKind::ApiKey,
            sections: [SectionId::Optimizer].into_iter().collect::<BTreeSet<_>>(),
            allow_write,
            allow_exec: false,
            allow_models_run: false,
            allow_root_access: false,
            is_owner: false,
            rpm_override: None,
            daily_ai_cap: None,
        }
    }

    #[test]
    fn vault_tools_enforce_tenant_isolation_and_rbac_split() {
        let td = TempDir::new().unwrap();
        let host = NullHostBridge;
        let alice = test_principal("key:alice", true);
        let bob = test_principal("key:bob", true);

        let fake_tok = ["ghp_", "1234567890abcdef", "1234567890abcdef1234"].concat();
        // Store in Alice's server-side vault
        let stored = call_optimizer_tool_scoped(
            &host,
            &alice,
            td.path(),
            "opt_vault_write",
            &json!({
                "action": "store",
                "label": "deploy_log",
                "content": format!("line1\nsecret={fake_tok}\nNEEDLE_ALICE_99\n"),
                "untrusted": true
            }),
        )
        .unwrap();
        let id = stored["id"].as_str().unwrap().to_string();
        assert!(id.starts_with("ctx:"));

        // Alice can read & search (with secret redacted and untrusted fence)
        let read_ok = call_optimizer_tool_scoped(
            &host,
            &alice,
            td.path(),
            "opt_vault_read",
            &json!({ "action": "read", "id": id }),
        )
        .unwrap();
        let content = read_ok["content"].as_str().unwrap();
        assert!(content.contains("NEEDLE_ALICE_99"));
        assert!(content.contains("<untrusted_vault_slice"));
        assert!(!content.contains(&fake_tok));

        // Bob CANNOT read Alice's handle even with exact handle ID (strict tenant isolation!)
        let cross_tenant = call_optimizer_tool_scoped(
            &host,
            &bob,
            td.path(),
            "opt_vault_read",
            &json!({ "action": "read", "id": id }),
        );
        assert!(cross_tenant.is_err(), "cross-tenant read MUST fail");

        // opt_vault_read rejects write actions; opt_vault_write rejects read actions
        assert!(call_optimizer_tool_scoped(
            &host,
            &alice,
            td.path(),
            "opt_vault_read",
            &json!({ "action": "store", "content": "x" }),
        )
        .is_err());
        assert!(call_optimizer_tool_scoped(
            &host,
            &alice,
            td.path(),
            "opt_vault_write",
            &json!({ "action": "read", "id": id }),
        )
        .is_err());
    }

    #[test]
    fn observation_mask_slashes_tokens_preserves_kv_prefix_and_recalls_losslessly() {
        let td = TempDir::new().unwrap();
        let host = NullHostBridge;
        let dev = test_principal("key:dev1", true);

        let sys = "STATIC SYSTEM PROMPT — MUST STAY BYTE IDENTICAL";
        let make_log = |n: usize| {
            (1..=200)
                .map(|i| format!("obs{n}_line_{i}: compiler diagnostic detail payload value={i}"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let msgs = json!([
            { "role": "system", "content": sys },
            { "role": "user", "content": "Fix failing crate tests" },
            { "role": "tool", "name": "run_command", "content": make_log(1) },
            { "role": "tool", "name": "read_file", "content": make_log(2) },
            { "role": "tool", "name": "grep_files", "content": make_log(3) },
            { "role": "tool", "name": "run_command", "content": "recent test output ok" }
        ]);

        let res = call_optimizer_tool_scoped(
            &host,
            &dev,
            td.path(),
            "opt_observation_mask",
            &json!({ "messages": msgs, "keep_recent": 1, "min_mask_bytes": 512 }),
        )
        .unwrap();

        assert_eq!(res["masked_count"].as_u64(), Some(3));
        assert_eq!(res["prefix_cache_preserved"].as_bool(), Some(true));
        let reduction = res["reduction_pct"].as_f64().unwrap();
        assert!(reduction >= 85.0, "expected >=85% token reduction, got {reduction}%");
        let masked_msgs = res["messages"].as_array().unwrap();
        assert_eq!(masked_msgs[0]["content"].as_str(), Some(sys));
        assert_eq!(masked_msgs[5]["content"].as_str(), Some("recent test output ok"));

        // Losslessly recall line 150 of observation #1 from the server vault
        let h0 = res["handles"][0].as_str().unwrap();
        let recalled = call_optimizer_tool_scoped(
            &host,
            &dev,
            td.path(),
            "opt_vault_read",
            &json!({ "action": "read", "id": h0, "start_line": 150, "end_line": 150 }),
        )
        .unwrap();
        assert!(
            recalled["content"]
                .as_str()
                .unwrap()
                .contains("obs1_line_150: compiler diagnostic detail payload value=150")
        );
    }

    #[test]
    fn strategic_compact_check_recommends_observation_mask_first() {
        let td = TempDir::new().unwrap();
        let host = NullHostBridge;
        let dev = test_principal("key:dev2", true);

        let mid = call_optimizer_tool_scoped(
            &host,
            &dev,
            td.path(),
            "opt_strategic_compact_check",
            &json!({ "context_tokens": 110_000, "window_tokens": 200_000, "tool_calls": 25, "phase": "research" }),
        )
        .unwrap();
        assert_eq!(mid["recommended_strategy"].as_str(), Some("observation_mask_to_vault"));
        assert_eq!(mid["kv_cache_safe"].as_bool(), Some(true));

        let dbg = call_optimizer_tool_scoped(
            &host,
            &dev,
            td.path(),
            "opt_strategic_compact_check",
            &json!({ "context_tokens": 140_000, "window_tokens": 200_000, "tool_calls": 30, "phase": "debugging" }),
        )
        .unwrap();
        assert_eq!(dbg["recommended_strategy"].as_str(), Some("hold_or_mask_only"));
        assert_eq!(dbg["should_compact"].as_bool(), Some(false));

        // Critical >=90% pressure overrides protected-phase hold consistently across all fields
        let crit = call_optimizer_tool_scoped(
            &host,
            &dev,
            td.path(),
            "opt_strategic_compact_check",
            &json!({ "context_tokens": 190_000, "window_tokens": 200_000, "tool_calls": 10, "phase": "debugging" }),
        )
        .unwrap();
        assert_eq!(crit["recommended_strategy"].as_str(), Some("emergency_compact"));
        assert_eq!(crit["should_compact"].as_bool(), Some(true));
        assert_eq!(crit["should_mask"].as_bool(), Some(true));

        // Distinct long namespaces (>48 chars) map to distinct buckets & gateway stubs name opt_vault_read + namespace
        let long_a = format!("{}_alpha", "n".repeat(52));
        let long_b = format!("{}_beta", "n".repeat(52));
        assert_ne!(
            vault_scope_for_principal(&dev, Some(&long_a)),
            vault_scope_for_principal(&dev, Some(&long_b))
        );
        let st_ns = call_optimizer_tool_scoped(
            &host,
            &dev,
            td.path(),
            "opt_vault_write",
            &json!({ "action": "store", "namespace": "build", "content": "ok log" }),
        )
        .unwrap();
        let stub = st_ns["stub"].as_str().unwrap();
        assert!(stub.contains("opt_vault_read"), "got: {stub}");
        assert!(stub.contains("namespace=\"build\""), "got: {stub}");

        // Non-string namespace selector MUST be rejected before opening vault so evict
        // cannot accidentally clear the default bucket.
        let def_item = call_optimizer_tool_scoped(
            &host,
            &dev,
            td.path(),
            "opt_vault_write",
            &json!({ "action": "store", "content": "important default bucket artifact" }),
        )
        .unwrap();
        let def_id = def_item["id"].as_str().unwrap().to_string();
        for bad_ns in [json!(123), json!(null), json!(["build"]), json!({"a": 1})] {
            let err = call_optimizer_tool_scoped(
                &host,
                &dev,
                td.path(),
                "opt_vault_write",
                &json!({ "action": "evict", "namespace": bad_ns }),
            )
            .unwrap_err();
            assert!(err.contains("invalid 'namespace'"), "expected invalid namespace err, got: {err}");
        }
        let still_there = call_optimizer_tool_scoped(
            &host,
            &dev,
            td.path(),
            "opt_vault_read",
            &json!({ "action": "read", "id": def_id }),
        )
        .unwrap();
        assert!(still_there["content"].as_str().unwrap().contains("important default bucket artifact"));
    }
}
