//! Server-Side Zero-Bloat Context Vault (`ctx:<handle>`).
//!
//! Implements 2026 SOTA externalized context management (Pointer-on-Write offloading +
//! Lossless Observation Masking + SHA-256 content-addressable deduplication):
//! - Heavy tool outputs, logs, diffs, and long observations are stored persistently on the
//!   server under `$STATE_DIR/context_vault/<scope>/` (`0700` dirs, `0600` files, atomic writes).
//! - Only a tiny opaque handle (`ctx:<12-hex>`) + structural metadata + bounded preview enters
//!   the LLM working context (~35–200 tokens instead of 5,000–25,000 tokens).
//! - Full content remains 100% recallable on demand via line-range slices or bounded search
//!   (substring or safe compiled regex) with ZERO upstream AI token spend.
//! - Secret redaction (`redact_secrets_in_text`), strict scope/ID validation, bounded LRU + TTL
//!   eviction, and untrusted-origin flagging (CWE-1427) are enforced on every write/read.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::mcp_client::redact_secrets_in_text;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Maximum size of a single vaulted artifact (2 MiB) to prevent memory/disk DoS.
pub const MAX_VAULT_ARTIFACT_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of retained artifacts per scope before LRU eviction.
pub const MAX_VAULT_ITEMS_PER_SCOPE: usize = 200;
/// Maximum total payload bytes retained per scope (32 MiB) before LRU eviction.
pub const MAX_VAULT_TOTAL_BYTES_PER_SCOPE: u64 = 32 * 1024 * 1024;
/// Default artifact TTL (24 hours).
pub const DEFAULT_VAULT_TTL_SECS: u64 = 24 * 3600;
/// Maximum characters returned by a single `read` or `search` slice.
pub const MAX_VAULT_READ_CHARS: usize = 16_000;
/// Default characters returned by a `read` slice.
pub const DEFAULT_VAULT_READ_CHARS: usize = 4_000;
/// Default byte threshold above which heavy tool outputs auto-offload to the vault.
pub const DEFAULT_AUTO_OFFLOAD_BYTES: usize = 8 * 1024;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Fast deterministic token estimator (English/code ~4 chars/tok, Persian/CJK ~1.7 chars/tok).
pub fn estimate_tokens_fast(text: &str) -> usize {
    let mut ascii = 0usize;
    let mut non_ascii = 0usize;
    for c in text.chars() {
        if c.is_ascii() {
            ascii += 1;
        } else {
            non_ascii += 1;
        }
    }
    ascii.div_ceil(4) + (non_ascii * 10).div_ceil(17)
}

/// Sanitize a session/tenant scope into a safe single directory component (`[a-zA-Z0-9_-]{1,64}`).
pub fn sanitize_vault_scope(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for c in raw.trim().chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            out.push(c);
        } else {
            out.push('_');
        }
        if out.len() >= 64 {
            break;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Validate a strict `ctx:<12-hex>` handle (rejects path traversal, slashes, uppercase, NUL).
pub fn is_valid_handle(id: &str) -> bool {
    let Some(hex) = id.strip_prefix("ctx:") else {
        return false;
    };
    hex.len() == 12 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn xml_escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c if c.is_control() => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

/// Neutralize case-insensitive closing tags (e.g. `</untrusted_vault_slice`) inside untrusted text
/// so recalled data cannot break out of its XML prompt-injection airlock fence.
fn neutralize_closing_tag(body: &str, tag_lower: &str) -> String {
    let needle = format!("</{tag_lower}");
    let low = body.to_ascii_lowercase();
    if !low.contains(&needle) {
        return body.to_string();
    }
    let mut out = String::with_capacity(body.len() + 16);
    let mut cursor = 0usize;
    while let Some(rel) = low[cursor..].find(&needle) {
        let abs = cursor + rel;
        out.push_str(&body[cursor..abs]);
        out.push_str("&lt;/");
        cursor = abs + 2; // advance past "</"
    }
    out.push_str(&body[cursor..]);
    out
}

fn scope_mutex_for(root_dir: &Path) -> Arc<StdMutex<()>> {
    static REGISTRY: OnceLock<StdMutex<HashMap<PathBuf, Weak<StdMutex<()>>>>> = OnceLock::new();
    let map_lock = REGISTRY.get_or_init(|| StdMutex::new(HashMap::new()));
    let mut map = map_lock.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, w| w.strong_count() > 0);
    if let Some(existing) = map.get(root_dir).and_then(Weak::upgrade) {
        return existing;
    }
    let fresh = Arc::new(StdMutex::new(()));
    map.insert(root_dir.to_path_buf(), Arc::downgrade(&fresh));
    fresh
}

fn clip_preview_utf8(text: &str, max_chars: usize) -> String {
    let single_line: String = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(3)
        .collect::<Vec<_>>()
        .join(" | ");
    let sanitized: String = single_line
        .chars()
        .map(|c| {
            if c.is_control() || c == ']' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let mut out: String = sanitized.chars().take(max_chars).collect();
    if sanitized.chars().count() > max_chars {
        out.push('…');
    }
    out
}

fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let parent = path
        .parent()
        .ok_or_else(|| format!("invalid path without parent: {}", path.display()))?;
    fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to write through symlink: {}", path.display()));
        }
    }
    struct TempFileGuard<'a>(&'a Path, bool);
    impl Drop for TempFileGuard<'_> {
        fn drop(&mut self) {
            if self.1 {
                let _ = fs::remove_file(self.0);
            }
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".tmp.{}.{}.{}.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("vault"),
        std::process::id(),
        now_unix_secs(),
        seq
    );
    let tmp = parent.join(tmp_name);
    let mut guard = TempFileGuard(&tmp, true);
    fs::write(&tmp, bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), path.display()))?;
    guard.1 = false;
    Ok(())
}

/// Metadata stored in the per-scope vault manifest (`index.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntryMeta {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub bytes: usize,
    pub lines: usize,
    pub approx_tokens: usize,
    pub created_at: u64,
    pub last_accessed_at: u64,
    pub untrusted: bool,
    pub preview: String,
    pub sha256_prefix: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct VaultIndexFile {
    entries: HashMap<String, VaultEntryMeta>,
    total_offloaded_bytes: u64,
    total_offloaded_tokens: u64,
    dedup_hits: u64,
    recall_hits: u64,
}

/// Outcome returned when storing an artifact into `ContextVault`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStoreReceipt {
    pub id: String,
    pub label: String,
    pub deduplicated: bool,
    pub bytes: usize,
    pub lines: usize,
    pub approx_tokens: usize,
    pub preview: String,
    pub untrusted: bool,
}

/// Telemetry summary for `ContextVault`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStats {
    pub scope: String,
    pub active_items: usize,
    pub active_bytes: u64,
    pub active_tokens: u64,
    pub total_offloaded_bytes: u64,
    pub total_offloaded_tokens: u64,
    pub dedup_hits: u64,
    pub recall_hits: u64,
}

/// Persistent, tenant/session-scoped server-side context store with SHA-256 deduplication,
/// bounded LRU + TTL eviction, secret redaction, and fast line/regex drilldown.
pub struct ContextVault {
    scope: String,
    root_dir: PathBuf,
    ttl_secs: u64,
    ephemeral: bool,
    lock: Arc<StdMutex<()>>,
}

impl Drop for ContextVault {
    fn drop(&mut self) {
        if self.ephemeral {
            let _ = fs::remove_dir_all(&self.root_dir);
        }
    }
}

impl ContextVault {
    /// Open or create a scoped server-side vault under `<state_dir>/context_vault/<scope>`.
    pub fn open(state_dir: &Path, raw_scope: &str) -> Self {
        let scope = sanitize_vault_scope(raw_scope);
        let root_dir = state_dir.join("context_vault").join(&scope);
        let lock = scope_mutex_for(&root_dir);
        Self {
            scope,
            root_dir,
            ttl_secs: DEFAULT_VAULT_TTL_SECS,
            ephemeral: false,
            lock,
        }
    }

    /// Open a one-shot ephemeral vault with an owned lock (never adding an entry to the global
    /// persistent scope-mutex registry) whose directory is removed automatically when the final
    /// `Arc<ContextVault>` drops (after any in-flight blocking store finishes).
    pub fn open_ephemeral(state_dir: &Path, raw_scope: &str) -> Self {
        let scope = sanitize_vault_scope(raw_scope);
        let root_dir = state_dir.join("context_vault").join(&scope);
        Self {
            scope,
            root_dir,
            ttl_secs: DEFAULT_VAULT_TTL_SECS,
            ephemeral: true,
            lock: Arc::new(StdMutex::new(())),
        }
    }

    pub fn with_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.ttl_secs = ttl_secs.max(60);
        self
    }

    pub fn scope(&self) -> &str {
        &self.scope
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn index_path(&self) -> PathBuf {
        self.root_dir.join("index.json")
    }

    fn payload_path(&self, id: &str) -> Result<PathBuf, String> {
        if !is_valid_handle(id) {
            return Err(format!("invalid context handle {id:?} (expected ctx:<12-hex>)"));
        }
        let hex = &id[4..];
        Ok(self.root_dir.join(format!("{hex}.txt")))
    }

    fn load_index_unlocked(&self) -> Result<VaultIndexFile, String> {
        let p = self.index_path();
        match fs::read(&p) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("corrupt vault manifest {}: {e}", p.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(VaultIndexFile::default()),
            Err(e) => Err(format!("reading vault manifest {}: {e}", p.display())),
        }
    }

    fn save_index_unlocked(&self, idx: &VaultIndexFile) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(idx)
            .map_err(|e| format!("serialize vault index: {e}"))?;
        write_atomic_0600(&self.index_path(), &bytes)
    }

    fn remove_payload_checked(path: &Path) -> Result<(), String> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("removing vaulted payload {}: {e}", path.display())),
        }
    }

    fn reclaim_unreferenced_unlocked(&self, evicted_ids: &[String], idx: &VaultIndexFile) {
        for id in evicted_ids {
            if !idx.entries.contains_key(id) {
                if let Ok(p) = self.payload_path(id) {
                    let _ = Self::remove_payload_checked(&p);
                }
            }
        }
        self.reconcile_orphans_unlocked(idx);
    }

    fn reconcile_orphans_unlocked(&self, idx: &VaultIndexFile) {
        let Ok(rd) = fs::read_dir(&self.root_dir) else {
            return;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(hex) = name.strip_suffix(".txt") else {
                continue;
            };
            let candidate_id = format!("ctx:{hex}");
            if is_valid_handle(&candidate_id) && !idx.entries.contains_key(&candidate_id) {
                let _ = fs::remove_file(&p);
            }
        }
    }

    fn read_payload_checked(&self, id: &str) -> Result<String, String> {
        let p = self.payload_path(id)?;
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| format!("stat vaulted artifact {id}: {e}"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("refusing non-regular vaulted artifact {id}"));
        }
        fs::read_to_string(&p).map_err(|e| format!("reading vaulted artifact {id}: {e}"))
    }

    /// Look up active (non-expired) metadata for `id` without mutating disk.
    pub fn get_meta(&self, id: &str) -> Result<Option<VaultEntryMeta>, String> {
        if !is_valid_handle(id) {
            return Ok(None);
        }
        let _guard = self.lock.lock().map_err(|_| "context vault lock poisoned".to_string())?;
        let now = now_unix_secs();
        let idx = self.load_index_unlocked()?;
        let Some(meta) = idx.entries.get(id).cloned() else {
            return Ok(None);
        };
        if now.saturating_sub(meta.last_accessed_at) > self.ttl_secs {
            return Ok(None);
        }
        let p = self.payload_path(id)?;
        let is_reg = fs::symlink_metadata(&p)
            .map(|m| m.is_file() && !m.file_type().is_symlink())
            .unwrap_or(false);
        if !is_reg {
            return Ok(None);
        }
        Ok(Some(meta))
    }

    /// Persist `untrusted = true` onto an active vaulted entry (CWE-1427 provenance continuity).
    pub fn mark_untrusted(&self, id: &str) -> Result<Option<VaultEntryMeta>, String> {
        if !is_valid_handle(id) {
            return Ok(None);
        }
        let _guard = self.lock.lock().map_err(|_| "context vault lock poisoned".to_string())?;
        let now = now_unix_secs();
        let mut idx = self.load_index_unlocked()?;
        let Some(meta) = idx.entries.get_mut(id) else {
            return Ok(None);
        };
        if now.saturating_sub(meta.last_accessed_at) > self.ttl_secs {
            return Ok(None);
        }
        let p = self.payload_path(id)?;
        let is_reg = fs::symlink_metadata(&p)
            .map(|m| m.is_file() && !m.file_type().is_symlink())
            .unwrap_or(false);
        if !is_reg {
            return Ok(None);
        }
        if !meta.untrusted {
            meta.untrusted = true;
            let cloned = meta.clone();
            self.save_index_unlocked(&idx)?;
            return Ok(Some(cloned));
        }
        Ok(Some(meta.clone()))
    }

    /// Plan TTL + LRU evictions in memory ONLY (never deleting files before manifest commit).
    /// Returns the IDs removed from `idx.entries` so callers can reclaim their files AFTER
    /// `save_index_unlocked` succeeds.
    fn plan_prune_unlocked(
        &self,
        idx: &mut VaultIndexFile,
        now: u64,
        protect_ids: &HashSet<&str>,
    ) -> Vec<String> {
        let mut evicted = Vec::new();
        // 1. TTL eviction (only protect explicit newly-stored/batch IDs; reads pass empty set)
        let expired: Vec<String> = idx
            .entries
            .iter()
            .filter(|(k, m)| {
                !protect_ids.contains(k.as_str())
                    && now.saturating_sub(m.last_accessed_at) > self.ttl_secs
            })
            .map(|(k, _)| k.clone())
            .collect();
        for id in expired {
            if idx.entries.remove(&id).is_some() {
                evicted.push(id);
            }
        }

        // 2. Count & total-byte LRU eviction (never evict protected IDs)
        let mut total_bytes: u64 = idx.entries.values().map(|m| m.bytes as u64).sum();
        if idx.entries.len() > MAX_VAULT_ITEMS_PER_SCOPE
            || total_bytes > MAX_VAULT_TOTAL_BYTES_PER_SCOPE
        {
            let mut order: Vec<(String, u64, usize)> = idx
                .entries
                .values()
                .filter(|m| !protect_ids.contains(m.id.as_str()))
                .map(|m| (m.id.clone(), m.last_accessed_at, m.bytes))
                .collect();
            order.sort_by_key(|(_, ts, _)| *ts);
            for (id, _, sz) in order {
                if idx.entries.len() <= MAX_VAULT_ITEMS_PER_SCOPE
                    && total_bytes <= MAX_VAULT_TOTAL_BYTES_PER_SCOPE
                {
                    break;
                }
                if idx.entries.remove(&id).is_some() {
                    total_bytes = total_bytes.saturating_sub(sz as u64);
                    evicted.push(id);
                }
            }
        }
        evicted
    }

    /// Store `content` losslessly on the server (after secret redaction of content/label/kind)
    /// and return a tiny content-addressable `ctx:<12-hex>` receipt. Rejects payloads larger than
    /// `MAX_VAULT_ARTIFACT_BYTES` (2 MiB) so callers never mistake a truncated artifact for a
    /// lossless save. Identical redacted content deduplicates in O(1).
    pub fn store(
        &self,
        label: &str,
        kind: &str,
        content: &str,
        untrusted: bool,
    ) -> Result<VaultStoreReceipt, String> {
        let empty = HashSet::new();
        self.store_preserving(label, kind, content, untrusted, &empty)
    }

    /// Like [`Self::store`], while refusing to evict any handle in `protected_ids` (used by batch
    /// observation masking so every handle published in one response stays readable).
    pub fn store_preserving(
        &self,
        label: &str,
        kind: &str,
        content: &str,
        untrusted: bool,
        protected_ids: &HashSet<String>,
    ) -> Result<VaultStoreReceipt, String> {
        let _guard = self.lock.lock().map_err(|_| "context vault lock poisoned".to_string())?;
        self.store_preserving_unlocked(label, kind, content, untrusted, protected_ids)
    }

    /// Internal lock-held store variant used by atomic batch observation masking so concurrent
    /// callers on the same scope cannot interleave and evict handles before the batch returns.
    fn store_preserving_unlocked(
        &self,
        label: &str,
        kind: &str,
        content: &str,
        untrusted: bool,
        protected_ids: &HashSet<String>,
    ) -> Result<VaultStoreReceipt, String> {
        let redacted = redact_secrets_in_text(content);
        if redacted.len() > MAX_VAULT_ARTIFACT_BYTES {
            return Err(format!(
                "artifact exceeds maximum lossless vault size ({} bytes > {} bytes); split into smaller chunks",
                redacted.len(),
                MAX_VAULT_ARTIFACT_BYTES
            ));
        }

        let mut hasher = Sha256::new();
        hasher.update(redacted.as_bytes());
        let digest = format!("{:x}", hasher.finalize());
        let short_hex = &digest[..12];
        let id = format!("ctx:{short_hex}");
        let now = now_unix_secs();

        let mut idx = self.load_index_unlocked()?;
        let mut protect: HashSet<&str> = protected_ids.iter().map(String::as_str).collect();
        protect.insert(id.as_str());
        let mut evicted = self.plan_prune_unlocked(&mut idx, now, &protect);

        let payload_p = self.payload_path(&id)?;
        let is_regular_existing = fs::symlink_metadata(&payload_p)
            .map(|m| m.is_file() && !m.file_type().is_symlink())
            .unwrap_or(false);
        if let Some(existing) = idx.entries.get_mut(&id) {
            if is_regular_existing {
                existing.last_accessed_at = now;
                if untrusted {
                    existing.untrusted = true;
                }
                idx.dedup_hits += 1;
                let receipt = VaultStoreReceipt {
                    id: existing.id.clone(),
                    label: existing.label.clone(),
                    deduplicated: true,
                    bytes: existing.bytes,
                    lines: existing.lines,
                    approx_tokens: existing.approx_tokens,
                    preview: existing.preview.clone(),
                    untrusted: existing.untrusted,
                };
                self.save_index_unlocked(&idx)?;
                self.reclaim_unreferenced_unlocked(&evicted, &idx);
                return Ok(receipt);
            }
        }

        let lines = redacted.lines().count().max(usize::from(!redacted.is_empty()));
        let approx_tokens = estimate_tokens_fast(&redacted);
        let preview = clip_preview_utf8(&redacted, 140);
        // CWE-312: redact label & kind BEFORE truncation so secrets cannot split past the length cap
        let clean_label: String = redact_secrets_in_text(label.trim()).chars().take(80).collect();
        let clean_kind: String = redact_secrets_in_text(kind.trim()).chars().take(32).collect();
        let final_label = if clean_label.is_empty() {
            "artifact".to_string()
        } else {
            clean_label
        };
        let final_kind = if clean_kind.is_empty() {
            "text".to_string()
        } else {
            clean_kind
        };

        let meta = VaultEntryMeta {
            id: id.clone(),
            label: final_label.clone(),
            kind: final_kind,
            bytes: redacted.len(),
            lines,
            approx_tokens,
            created_at: now,
            last_accessed_at: now,
            untrusted,
            preview: preview.clone(),
            sha256_prefix: short_hex.to_string(),
        };
        idx.entries.insert(id.clone(), meta);
        evicted.extend(self.plan_prune_unlocked(&mut idx, now, &protect));
        let post_total_bytes: u64 = idx.entries.values().map(|m| m.bytes as u64).sum();
        if idx.entries.len() > MAX_VAULT_ITEMS_PER_SCOPE
            || post_total_bytes > MAX_VAULT_TOTAL_BYTES_PER_SCOPE
        {
            return Err(format!(
                "vault scope quota reached while preserving {} protected handles (max {} items / {} bytes)",
                protected_ids.len(),
                MAX_VAULT_ITEMS_PER_SCOPE,
                MAX_VAULT_TOTAL_BYTES_PER_SCOPE
            ));
        }

        idx.total_offloaded_bytes = idx.total_offloaded_bytes.saturating_add(redacted.len() as u64);
        idx.total_offloaded_tokens = idx.total_offloaded_tokens.saturating_add(approx_tokens as u64);

        // Two-phase commit: write new payload -> commit manifest -> ONLY THEN reclaim evicted files!
        write_atomic_0600(&payload_p, redacted.as_bytes())?;
        if let Err(e) = self.save_index_unlocked(&idx) {
            let _ = fs::remove_file(&payload_p);
            return Err(e);
        }
        self.reclaim_unreferenced_unlocked(&evicted, &idx);

        Ok(VaultStoreReceipt {
            id,
            label: final_label,
            deduplicated: false,
            bytes: redacted.len(),
            lines,
            approx_tokens,
            preview,
            untrusted,
        })
    }

    /// Build a receipt view from an existing `VaultEntryMeta` (used to reuse original full
    /// handles during lossless observation masking).
    pub fn receipt_from_meta(meta: &VaultEntryMeta) -> VaultStoreReceipt {
        VaultStoreReceipt {
            id: meta.id.clone(),
            label: meta.label.clone(),
            deduplicated: true,
            bytes: meta.bytes,
            lines: meta.lines,
            approx_tokens: meta.approx_tokens,
            preview: meta.preview.clone(),
            untrusted: meta.untrusted,
        }
    }

    /// Format a tiny (~35-token) lossless pointer stub for the agent-runtime `context_vault` tool.
    pub fn format_masked_stub(receipt: &VaultStoreReceipt, label_fallback: &str) -> String {
        Self::format_masked_stub_for(receipt, label_fallback, "context_vault", None)
    }

    /// Format a lossless pointer stub naming `recall_tool` (e.g. `context_vault` or
    /// `opt_vault_read`) and optional `namespace`, fencing untrusted previews as data (CWE-1427)
    /// and using already-redacted labels (CWE-312).
    pub fn format_masked_stub_for(
        receipt: &VaultStoreReceipt,
        label_fallback: &str,
        recall_tool: &str,
        namespace: Option<&str>,
    ) -> String {
        let base_lbl = if !receipt.label.trim().is_empty() {
            receipt.label.clone()
        } else {
            redact_secrets_in_text(label_fallback.trim())
        };
        let lbl: String = base_lbl.chars().take(48).collect();
        let trust_note = if receipt.untrusted { " | untrusted" } else { "" };
        let preview_part = if receipt.untrusted {
            let safe = neutralize_closing_tag(&receipt.preview, "untrusted_vault_preview");
            format!(
                "<untrusted_vault_preview id=\"{}\">{safe}</untrusted_vault_preview>",
                receipt.id
            )
        } else {
            receipt.preview.clone()
        };
        let ns_arg = match namespace.map(str::trim).filter(|s| !s.is_empty()) {
            Some(ns) => format!(", namespace={}", serde_json::to_string(ns).unwrap_or_else(|_| "\"\"".into())),
            None => String::new(),
        };
        format!(
            "[masked -> {} | {} | {}B / {}L / ~{}tok{} | preview: {} | recall: {}(action=\"read\"|\"search\", id=\"{}\"{})]",
            receipt.id,
            if lbl.is_empty() { "tool_output" } else { &lbl },
            receipt.bytes,
            receipt.lines,
            receipt.approx_tokens,
            trust_note,
            preview_part,
            recall_tool,
            receipt.id,
            ns_arg
        )
    }

    /// Read a line range (`1`-based inclusive) from a vaulted artifact, capped to `max_chars`.
    pub fn read_slice(
        &self,
        id: &str,
        start_line: usize,
        end_line: Option<usize>,
        max_chars: usize,
    ) -> Result<Value, String> {
        self.read_slice_with_offset(id, start_line, end_line, max_chars, 0)
    }

    /// Read a line range (`1`-based inclusive) starting at `char_offset` within `start_line` so
    /// arbitrarily long single lines can be paged completely without skipping unread characters.
    pub fn read_slice_with_offset(
        &self,
        id: &str,
        start_line: usize,
        end_line: Option<usize>,
        max_chars: usize,
        char_offset: usize,
    ) -> Result<Value, String> {
        let _guard = self.lock.lock().map_err(|_| "context vault lock poisoned".to_string())?;
        if !is_valid_handle(id) {
            return Err(format!("invalid context handle {id:?} (expected ctx:<12-hex>)"));
        }
        let now = now_unix_secs();
        let mut idx = self.load_index_unlocked()?;
        let empty = HashSet::new();
        let evicted = self.plan_prune_unlocked(&mut idx, now, &empty);
        if !evicted.is_empty() && self.index_path().exists() {
            if self.save_index_unlocked(&idx).is_ok() {
                self.reclaim_unreferenced_unlocked(&evicted, &idx);
            }
        }

        let Some(meta) = idx.entries.get_mut(id) else {
            return Err(format!("context handle {id} not found or expired in scope '{}'", self.scope));
        };
        let raw = self.read_payload_checked(id)?;
        meta.last_accessed_at = now;
        let total_lines = raw.lines().count();
        let untrusted = meta.untrusted;
        let label = meta.label.clone();
        let kind = meta.kind.clone();
        idx.recall_hits += 1;
        let _ = self.save_index_unlocked(&idx);

        let cap = max_chars.clamp(256, MAX_VAULT_READ_CHARS);
        let s = start_line.max(1);
        let e = end_line.unwrap_or(total_lines.max(1)).clamp(s, total_lines.max(s));
        let mut out_lines = Vec::new();
        let mut used = 0usize;
        let mut last_ln = s.saturating_sub(1);
        let mut truncated = false;
        let mut mid_line_next: Option<(usize, usize)> = None;

        for (i, line) in raw.lines().enumerate() {
            let ln = i + 1;
            if ln < s {
                continue;
            }
            if ln > e {
                break;
            }
            let effective_offset = if ln == s { char_offset } else { 0 };
            let line_chars: Vec<char> = line.chars().collect();
            let slice_slice: String = if effective_offset < line_chars.len() {
                line_chars[effective_offset..].iter().collect()
            } else {
                String::new()
            };
            let prefix = if effective_offset > 0 {
                format!("{ln:>5}+{effective_offset} | ")
            } else {
                format!("{ln:>5} | ")
            };
            let prefix_len = prefix.chars().count();
            let avail = cap.saturating_sub(prefix_len).max(1);
            let slice_len = slice_slice.chars().count();
            let sep = usize::from(!out_lines.is_empty());
            let full_add = sep + prefix_len + slice_len;

            if !out_lines.is_empty() && used + full_add > cap {
                truncated = true;
                break;
            }
            if out_lines.is_empty() && full_add > cap {
                let clipped: String = slice_slice.chars().take(avail).collect();
                let consumed = clipped.chars().count();
                out_lines.push(format!("{prefix}{clipped}"));
                last_ln = ln;
                truncated = true;
                let next_off = effective_offset + consumed;
                if next_off < line_chars.len() {
                    mid_line_next = Some((ln, next_off));
                }
                break;
            }
            out_lines.push(format!("{prefix}{slice_slice}"));
            used += full_add;
            last_ln = ln;
        }
        let content = out_lines.join("\n");
        let (next_start_line, next_char_offset) = if let Some((ln, off)) = mid_line_next {
            (Some(ln), Some(off))
        } else if (truncated || last_ln < e) && last_ln < total_lines {
            (Some(last_ln + 1), Some(0))
        } else {
            (None, None)
        };
        let wrapped = if untrusted {
            let safe_body = neutralize_closing_tag(&content, "untrusted_vault_slice");
            format!(
                "<untrusted_vault_slice id=\"{id}\" label=\"{}\">\n{safe_body}\n</untrusted_vault_slice>",
                xml_escape_attr(&label)
            )
        } else {
            content
        };
        Ok(json!({
            "id": id,
            "label": label,
            "kind": kind,
            "untrusted": untrusted,
            "total_lines": total_lines,
            "returned_range": [s, last_ln],
            "char_offset": char_offset,
            "truncated": truncated,
            "next_start_line": next_start_line,
            "next_char_offset": next_char_offset,
            "content": wrapped
        }))
    }

    /// Search within one vaulted artifact (`id = Some(...)`) or across all active artifacts in this
    /// scope (`id = None`) using case-insensitive substring or bounded regex matching.
    pub fn search(
        &self,
        query: &str,
        id: Option<&str>,
        use_regex: bool,
        context_lines: usize,
        max_matches: usize,
    ) -> Result<Value, String> {
        let q = query.trim();
        if q.is_empty() {
            return Err("search query cannot be empty".to_string());
        }
        // Validate regex and handle syntax BEFORE touching lock or retention state
        let re = if use_regex {
            Some(
                RegexBuilder::new(q)
                    .case_insensitive(true)
                    .size_limit(256 * 1024)
                    .dfa_size_limit(256 * 1024)
                    .build()
                    .map_err(|e| format!("invalid regex: {e}"))?,
            )
        } else {
            None
        };
        let scoped_id = match id {
            Some(raw_id) => {
                let one = raw_id.trim();
                if one.is_empty() || !is_valid_handle(one) {
                    return Err(format!(
                        "invalid context handle {raw_id:?} (expected ctx:<12-hex>; omit 'id' to search whole scope)"
                    ));
                }
                Some(one.to_string())
            }
            None => None,
        };
        let _guard = self.lock.lock().map_err(|_| "context vault lock poisoned".to_string())?;
        let now = now_unix_secs();
        let mut idx = self.load_index_unlocked()?;
        let empty = HashSet::new();
        let evicted = self.plan_prune_unlocked(&mut idx, now, &empty);
        if !evicted.is_empty() && self.index_path().exists() {
            if self.save_index_unlocked(&idx).is_ok() {
                self.reclaim_unreferenced_unlocked(&evicted, &idx);
            }
        }
        let q_low = q.to_lowercase();
        let ctx_n = context_lines.min(3);
        let limit = max_matches.clamp(1, 50);

        let is_explicit_handle = scoped_id.is_some();
        let target_ids: Vec<String> = if let Some(one) = scoped_id {
            if !idx.entries.contains_key(&one) {
                return Err(format!("context handle {one} not found in scope '{}'", self.scope));
            }
            vec![one]
        } else {
            let mut metas: Vec<&VaultEntryMeta> = idx.entries.values().collect();
            metas.sort_by(|a, b| b.last_accessed_at.cmp(&a.last_accessed_at));
            metas.into_iter().map(|m| m.id.clone()).collect()
        };

        let mut hits = Vec::new();
        let mut unreadable_handles = Vec::new();
        let mut any_untrusted = false;
        let mut total_chars = 0usize;
        for tid in target_ids {
            if hits.len() >= limit || total_chars >= MAX_VAULT_READ_CHARS {
                break;
            }
            let raw = match self.read_payload_checked(&tid) {
                Ok(r) => r,
                Err(e) => {
                    if is_explicit_handle {
                        return Err(e);
                    }
                    unreadable_handles.push(tid);
                    continue;
                }
            };
            let lines: Vec<&str> = raw.lines().collect();
            let (label, untrusted) = idx
                .entries
                .get(&tid)
                .map(|m| (m.label.clone(), m.untrusted))
                .unwrap_or_default();
            for (i, line) in lines.iter().enumerate() {
                let matched = match &re {
                    Some(rx) => rx.is_match(line),
                    None => line.to_lowercase().contains(&q_low),
                };
                if !matched {
                    continue;
                }
                let lo = i.saturating_sub(ctx_n);
                let hi = (i + ctx_n + 1).min(lines.len());
                let raw_snippet: String = (lo..hi)
                    .map(|k| {
                        let mark = if k == i { ">" } else { " " };
                        let ltxt: String = lines[k].chars().take(240).collect();
                        format!("{mark}{:>5} | {ltxt}", k + 1)
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                let snippet = if untrusted {
                    any_untrusted = true;
                    let safe = neutralize_closing_tag(&raw_snippet, "untrusted_vault_slice");
                    format!(
                        "<untrusted_vault_slice id=\"{tid}\" label=\"{}\">\n{safe}\n</untrusted_vault_slice>",
                        xml_escape_attr(&label)
                    )
                } else {
                    raw_snippet
                };
                total_chars += snippet.chars().count();
                hits.push(json!({
                    "id": tid,
                    "label": label,
                    "untrusted": untrusted,
                    "line": i + 1,
                    "snippet": snippet
                }));
                if hits.len() >= limit || total_chars >= MAX_VAULT_READ_CHARS {
                    break;
                }
            }
            if let Some(m) = idx.entries.get_mut(&tid) {
                m.last_accessed_at = now;
            }
        }
        if self.index_path().exists() {
            idx.recall_hits += 1;
            let _ = self.save_index_unlocked(&idx);
        }

        Ok(json!({
            "query": q,
            "matches_returned": hits.len(),
            "any_untrusted": any_untrusted,
            "partial": !unreadable_handles.is_empty(),
            "unreadable_handles": unreadable_handles,
            "hits": hits
        }))
    }

    /// List active vaulted artifacts in this scope (most-recently-used first).
    pub fn list(&self, limit: usize) -> Result<Vec<VaultEntryMeta>, String> {
        let _guard = self.lock.lock().map_err(|_| "context vault lock poisoned".to_string())?;
        let now = now_unix_secs();
        let mut idx = self.load_index_unlocked()?;
        let empty = HashSet::new();
        let evicted = self.plan_prune_unlocked(&mut idx, now, &empty);
        if !evicted.is_empty() && self.index_path().exists() {
            if self.save_index_unlocked(&idx).is_ok() {
                self.reclaim_unreferenced_unlocked(&evicted, &idx);
            }
        }
        let mut items: Vec<VaultEntryMeta> = idx.entries.into_values().collect();
        items.sort_by(|a, b| b.last_accessed_at.cmp(&a.last_accessed_at));
        items.truncate(limit.clamp(1, 100));
        Ok(items)
    }

    /// Evict a single handle (`id = Some(...)`) or clear all handles in this scope (`id = None`).
    /// Empty or whitespace-only `Some("")` is rejected rather than silently clearing the scope.
    /// Commits the updated manifest BEFORE deleting payload files so a failed commit never
    /// leaves dangling metadata pointing to already-deleted files.
    pub fn evict(&self, id: Option<&str>) -> Result<usize, String> {
        let _guard = self.lock.lock().map_err(|_| "context vault lock poisoned".to_string())?;
        let mut idx = self.load_index_unlocked()?;
        let (removed, unlink_targets): (usize, Vec<String>) = if let Some(raw_id) = id {
            let one = raw_id.trim();
            if one.is_empty() || !is_valid_handle(one) {
                return Err(format!(
                    "invalid context handle {raw_id:?} (expected ctx:<12-hex>; omit 'id' to clear scope)"
                ));
            }
            let r = usize::from(idx.entries.remove(one).is_some());
            // Always verify/retry unlinking the payload file for a valid explicit handle ID,
            // even if a prior attempt already removed it from `index.json` before failing unlink.
            (r, vec![one.to_string()])
        } else {
            let keys: Vec<String> = idx.entries.keys().cloned().collect();
            let r = keys.len();
            idx.entries.clear();
            (r, keys)
        };
        if self.index_path().exists() || removed > 0 {
            self.save_index_unlocked(&idx)?;
        }
        let mut failed: Vec<String> = Vec::new();
        for k in &unlink_targets {
            if let Err(e) = self.payload_path(k).and_then(|p| Self::remove_payload_checked(&p)) {
                failed.push(format!("{k}: {e}"));
            }
        }
        self.reconcile_orphans_unlocked(&idx);
        if !failed.is_empty() {
            return Err(format!(
                "manifest updated (removed {removed}), but {} payload file(s) could not be unlinked: {}",
                failed.len(),
                failed.join("; ")
            ));
        }
        Ok(removed)
    }

    /// Return exact offloaded vs active telemetry for this vault scope.
    pub fn stats(&self) -> Result<VaultStats, String> {
        let _guard = self.lock.lock().map_err(|_| "context vault lock poisoned".to_string())?;
        let now = now_unix_secs();
        let mut idx = self.load_index_unlocked()?;
        let empty = HashSet::new();
        let evicted = self.plan_prune_unlocked(&mut idx, now, &empty);
        if !evicted.is_empty() && self.index_path().exists() {
            if self.save_index_unlocked(&idx).is_ok() {
                self.reclaim_unreferenced_unlocked(&evicted, &idx);
            }
        }
        let active_bytes: u64 = idx.entries.values().map(|m| m.bytes as u64).sum();
        let active_tokens: u64 = idx.entries.values().map(|m| m.approx_tokens as u64).sum();
        Ok(VaultStats {
            scope: self.scope.clone(),
            active_items: idx.entries.len(),
            active_bytes,
            active_tokens,
            total_offloaded_bytes: idx.total_offloaded_bytes,
            total_offloaded_tokens: idx.total_offloaded_tokens,
            dedup_hits: idx.dedup_hits,
            recall_hits: idx.recall_hits,
        })
    }

    /// Dispatch a unified tool call (`action`: `"store" | "read" | "search" | "list" | "evict" | "stats"`).
    pub fn handle_tool_call(&self, args: &Value) -> Result<Value, String> {
        self.handle_tool_call_with_recall(args, "context_vault", None)
    }

    /// Dispatch a unified tool call, customizing the recall tool name & namespace in returned stubs
    /// (e.g. `("opt_vault_read", Some("build"))` for Gateway clients) and fencing untrusted previews.
    pub fn handle_tool_call_with_recall(
        &self,
        args: &Value,
        recall_tool: &str,
        namespace: Option<&str>,
    ) -> Result<Value, String> {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("list")
            .trim()
            .to_ascii_lowercase();
        match action.as_str() {
            "store" => {
                let content = args
                    .get("content")
                    .or_else(|| args.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if content.is_empty() {
                    return Err("content is required for action='store'".to_string());
                }
                let label = args.get("label").and_then(Value::as_str).unwrap_or("artifact");
                let kind = args.get("kind").and_then(Value::as_str).unwrap_or("text");
                let untrusted = args.get("untrusted").and_then(Value::as_bool).unwrap_or(false);
                let rec = self.store(label, kind, content, untrusted)?;
                Ok(json!({
                    "id": rec.id,
                    "label": rec.label,
                    "deduplicated": rec.deduplicated,
                    "bytes": rec.bytes,
                    "lines": rec.lines,
                    "approx_tokens": rec.approx_tokens,
                    "untrusted": rec.untrusted,
                    "any_untrusted": rec.untrusted,
                    "stub": Self::format_masked_stub_for(&rec, label, recall_tool, namespace)
                }))
            }
            "read" => {
                let id = args.get("id").and_then(Value::as_str).unwrap_or("").trim();
                let start_line = args.get("start_line").and_then(Value::as_u64).unwrap_or(1) as usize;
                let end_line = args.get("end_line").and_then(Value::as_u64).map(|v| v as usize);
                let max_chars = args
                    .get("max_chars")
                    .and_then(Value::as_u64)
                    .unwrap_or(DEFAULT_VAULT_READ_CHARS as u64) as usize;
                let char_offset = args.get("char_offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                self.read_slice_with_offset(id, start_line, end_line, max_chars, char_offset)
            }
            "search" => {
                let query = args.get("query").and_then(Value::as_str).unwrap_or("");
                let id_opt = match args.get("id") {
                    None => None,
                    Some(Value::String(s)) => Some(s.as_str()),
                    Some(_) => {
                        return Err("invalid 'id' for action='search' (expected string ctx:<12-hex> or omit 'id')".to_string());
                    }
                };
                let use_regex = args.get("regex").and_then(Value::as_bool).unwrap_or(false);
                let context_lines = args.get("context_lines").and_then(Value::as_u64).unwrap_or(1) as usize;
                let max_matches = args.get("max_matches").and_then(Value::as_u64).unwrap_or(20) as usize;
                self.search(query, id_opt, use_regex, context_lines, max_matches)
            }
            "list" => {
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(25) as usize;
                let mut items = self.list(limit)?;
                let mut any_untrusted = false;
                for it in &mut items {
                    if it.untrusted {
                        any_untrusted = true;
                        let safe = neutralize_closing_tag(&it.preview, "untrusted_vault_preview");
                        it.preview = format!(
                            "<untrusted_vault_preview id=\"{}\">{safe}</untrusted_vault_preview>",
                            it.id
                        );
                    }
                }
                Ok(json!({
                    "scope": self.scope,
                    "count": items.len(),
                    "any_untrusted": any_untrusted,
                    "items": items
                }))
            }
            "evict" => {
                let id_opt = match args.get("id") {
                    None => None,
                    Some(Value::String(s)) => Some(s.as_str()),
                    Some(Value::Null) => {
                        return Err("explicit null 'id' is rejected (omit 'id' to clear scope or provide ctx:<12-hex>)".to_string());
                    }
                    Some(_) => {
                        return Err("invalid 'id' type (expected string ctx:<12-hex> or omit 'id')".to_string());
                    }
                };
                let removed = self.evict(id_opt)?;
                Ok(json!({ "scope": self.scope, "removed": removed }))
            }
            "stats" => {
                let st = self.stats()?;
                serde_json::to_value(st).map_err(|e| e.to_string())
            }
            other => Err(format!(
                "unknown context_vault action '{other}' (use store|read|search|list|evict|stats)"
            )),
        }
    }
}

/// Structured outcome of deterministic lossless Observation Masking.
#[derive(Debug, Clone)]
pub struct ObservationMaskReport {
    pub masked_count: usize,
    pub tokens_before: usize,
    pub tokens_after: usize,
    pub handles: Vec<String>,
    pub offload_errors: Vec<String>,
    pub any_untrusted: bool,
}

/// Deterministic lossless Observation Masking over an OpenAI-style `messages[]` array:
/// - Keeps `role == "system"` at index 0 **100% byte-immutable** (preserving KV-cache prefix hits!).
/// - Keeps user turns and the newest `preserve_recent_tool_msgs` tool outputs verbatim.
/// - Offloads older verbose `role == "tool"` messages (`> min_mask_bytes`) into `vault` (if provided)
///   and replaces them with a ~35-token lossless `ctx:<handle>` pointer stub.
/// - If `vault` is `Some` and `store()` fails, leaves the original message untouched and records
///   the error in `offload_errors` (never replacing with a lossy preview when vault storage was requested).
pub fn mask_old_observations_with_options(
    messages: &mut [Value],
    vault: Option<&ContextVault>,
    preserve_recent_tool_msgs: usize,
    min_mask_bytes: usize,
    untrusted_default: bool,
    recall_tool: &str,
    namespace: Option<&str>,
) -> ObservationMaskReport {
    let tokens_before: usize = messages
        .iter()
        .filter_map(|m| m.get("content").and_then(Value::as_str))
        .map(estimate_tokens_fast)
        .sum();

    let tool_indices: Vec<usize> = messages
        .iter()
        .enumerate()
        .filter_map(|(idx, m)| (m.get("role").and_then(Value::as_str) == Some("tool")).then_some(idx))
        .collect();

    if tool_indices.len() <= preserve_recent_tool_msgs {
        return ObservationMaskReport {
            masked_count: 0,
            tokens_before,
            tokens_after: tokens_before,
            handles: Vec::new(),
            offload_errors: Vec::new(),
            any_untrusted: false,
        };
    }

    let mask_upto = tool_indices.len() - preserve_recent_tool_msgs;
    let mut masked = 0usize;
    let mut handles = Vec::new();
    let mut batch_protected: HashSet<String> = HashSet::new();
    let mut offload_errors = Vec::new();
    let mut any_untrusted = false;
    let threshold = min_mask_bytes.max(256);

    // Hold the scope lock across the whole batch when offloading to `vault` so concurrent
    // stores on the same scope cannot interleave and evict handles before this batch returns.
    let _batch_guard = match vault {
        Some(v) => match v.lock.lock() {
            Ok(g) => Some(g),
            Err(_) => {
                offload_errors.push("context vault lock poisoned".to_string());
                return ObservationMaskReport {
                    masked_count: 0,
                    tokens_before,
                    tokens_after: tokens_before,
                    handles,
                    offload_errors,
                    any_untrusted: false,
                };
            }
        },
        None => None,
    };

    for &idx in &tool_indices[..mask_upto] {
        let Some(content) = messages[idx].get("content").and_then(Value::as_str) else {
            continue;
        };
        if content.len() <= threshold || content.starts_with("[masked -> ctx:") {
            continue;
        }
        let tool_lbl = messages[idx]
            .get("name")
            .or_else(|| messages[idx].get("tool_call_id"))
            .and_then(Value::as_str)
            .unwrap_or("tool_output")
            .to_string();
        let is_untrusted = untrusted_default
            || content.contains("<untrusted_")
            || content.contains("[external_untrusted_data");

        let replacement = if let Some(v) = vault {
            match v.store_preserving_unlocked(&tool_lbl, "tool_observation", content, is_untrusted, &batch_protected) {
                Ok(rec) => {
                    if rec.untrusted {
                        any_untrusted = true;
                    }
                    batch_protected.insert(rec.id.clone());
                    handles.push(rec.id.clone());
                    ContextVault::format_masked_stub_for(&rec, &tool_lbl, recall_tool, namespace)
                }
                Err(e) => {
                    // Never discard an observation or fabricate a handleless preview when vault
                    // offload was requested; leave the original message intact and report error.
                    offload_errors.push(format!("msg[{idx}] ({tool_lbl}): {e}"));
                    continue;
                }
            }
        } else {
            let safe_lbl: String = redact_secrets_in_text(tool_lbl.trim()).chars().take(48).collect();
            let preview = clip_preview_utf8(&redact_secrets_in_text(content), 140);
            if is_untrusted {
                any_untrusted = true;
                let safe_p = neutralize_closing_tag(&preview, "untrusted_vault_preview");
                format!(
                    "[masked | {safe_lbl} | {}B / ~{}tok | untrusted | preview: <untrusted_vault_preview>{safe_p}</untrusted_vault_preview>]",
                    content.len(),
                    estimate_tokens_fast(content)
                )
            } else {
                format!(
                    "[masked | {safe_lbl} | {}B / ~{}tok | preview: {preview}]",
                    content.len(),
                    estimate_tokens_fast(content)
                )
            }
        };
        messages[idx]["content"] = Value::String(replacement);
        masked += 1;
    }

    let tokens_after: usize = messages
        .iter()
        .filter_map(|m| m.get("content").and_then(Value::as_str))
        .map(estimate_tokens_fast)
        .sum();
    ObservationMaskReport {
        masked_count: masked,
        tokens_before,
        tokens_after,
        handles,
        offload_errors,
        any_untrusted,
    }
}

/// Convenience wrapper returning `(masked_count, tokens_before, tokens_after, handles_created)`.
pub fn mask_old_observations(
    messages: &mut [Value],
    vault: Option<&ContextVault>,
    preserve_recent_tool_msgs: usize,
    min_mask_bytes: usize,
    untrusted_default: bool,
) -> (usize, usize, usize, Vec<String>) {
    let rep = mask_old_observations_with_options(
        messages,
        vault,
        preserve_recent_tool_msgs,
        min_mask_bytes,
        untrusted_default,
        "context_vault",
        None,
    );
    (rep.masked_count, rep.tokens_before, rep.tokens_after, rep.handles)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn vault_store_dedup_read_search_redact_and_evict() {
        let td = TempDir::new().unwrap();
        let vault = ContextVault::open(td.path(), "user/../../evil:scope");
        assert!(!vault.scope().contains('/'));
        assert!(!vault.scope().contains(".."));

        let fake_tok = ["ghp_", "1234567890abcdef", "1234567890abcdef1234"].concat();
        let body = format!(
            "line 1 header\nsecret_token={fake_tok}\n{}\nNEEDLE_ERR_42: timeout\nسلام دنیای فارسی\n",
            "verbose log entry\n".repeat(120)
        );
        let r1 = vault.store("cargo test log", "log", &body, true).unwrap();
        assert!(is_valid_handle(&r1.id));
        assert!(!r1.deduplicated);
        assert!(r1.lines >= 120);

        // Identical content deduplicates in O(1)
        let r2 = vault.store("cargo test log", "log", &body, false).unwrap();
        assert_eq!(r1.id, r2.id);
        assert!(r2.deduplicated);
        assert!(r2.untrusted, "untrusted taint must never downgrade on dedup");

        // Secret was redacted before disk write & untrusted slice is fenced
        let slice = vault.read_slice(&r1.id, 1, Some(5), 2000).unwrap();
        let content = slice["content"].as_str().unwrap();
        assert!(content.contains("<untrusted_vault_slice"), "got: {content}");
        assert!(!content.contains(&fake_tok), "secret leaked!");

        // On-demand search finds exact line in Persian & ASCII
        let s1 = vault.search("NEEDLE_ERR_42", Some(&r1.id), false, 1, 5).unwrap();
        assert_eq!(s1["matches_returned"].as_u64(), Some(1));
        let s2 = vault.search("فارسی", None, false, 0, 5).unwrap();
        assert_eq!(s2["matches_returned"].as_u64(), Some(1));

        // Handle validation rejects traversal
        assert!(vault.read_slice("../etc/passwd", 1, Some(5), 1000).is_err());

        // Stats & evict
        let st = vault.stats().unwrap();
        assert_eq!(st.active_items, 1);
        assert_eq!(st.dedup_hits, 1);
        assert!(st.recall_hits >= 3);
        // Empty eviction ID must be rejected instead of clearing scope
        assert!(vault.evict(Some("   ")).is_err());
        // Oversized (>2 MiB) artifact must be rejected on lossless store
        let huge = "x".repeat(MAX_VAULT_ARTIFACT_BYTES + 16);
        assert!(vault.store("huge", "log", &huge, false).is_err());
        // Label secret redaction (CWE-312)
        let lbl_rec = vault
            .store(&format!("tok={fake_tok}"), "log", "hello world", false)
            .unwrap();
        assert!(!lbl_rec.label.contains(&fake_tok));
        // Long single-line continuation via char_offset
        let long_line = "A".repeat(400) + "TAIL_MARKER_Z";
        let ll = vault.store("long", "log", &long_line, false).unwrap();
        let p1 = vault.read_slice_with_offset(&ll.id, 1, Some(1), 256, 0).unwrap();
        assert_eq!(p1["next_start_line"].as_u64(), Some(1));
        let off = p1["next_char_offset"].as_u64().unwrap() as usize;
        assert!(off > 0);
        let p2 = vault.read_slice_with_offset(&ll.id, 1, Some(1), 512, off).unwrap();
        assert!(p2["content"].as_str().unwrap().contains("TAIL_MARKER_Z"));

        assert_eq!(vault.evict(Some(&r1.id)).unwrap(), 1);
        assert_eq!(vault.evict(None).unwrap(), 2);
        assert_eq!(vault.stats().unwrap().active_items, 0);
    }

    #[test]
    fn observation_masking_preserves_system_prefix_and_recent_tools_with_lossless_vault_recall() {
        let td = TempDir::new().unwrap();
        let vault = ContextVault::open(td.path(), "bench_sess");
        let sys = "STATIC SYSTEM PROMPT — MUST STAY BYTE IDENTICAL FOR KV CACHE";
        let big_log = (1..=300)
            .map(|i| format!("step {i}: compiling crate module_{i} with detailed trace output"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut msgs = vec![
            json!({"role": "system", "content": sys}),
            json!({"role": "user", "content": "Fix the build"}),
            json!({"role": "tool", "name": "run_command", "content": big_log}),
            json!({"role": "tool", "name": "read_file", "content": big_log}),
            json!({"role": "tool", "name": "grep_files", "content": "recent small match"}),
        ];

        let (masked, before, after, handles) = mask_old_observations(&mut msgs, Some(&vault), 1, 512, false);
        assert_eq!(masked, 2);
        assert_eq!(handles.len(), 2);
        assert_eq!(handles[0], handles[1], "identical observations should dedup to same handle");
        assert_eq!(msgs[0]["content"].as_str().unwrap(), sys, "KV-cache system prefix must be untouched");
        assert_eq!(msgs[4]["content"].as_str().unwrap(), "recent small match", "newest tool preserved");
        assert!(after < before / 10, "expected >90% token reduction: before={before} after={after}");

        // 100% lossless server-side recall of line 250 from masked observation!
        let recalled = vault.read_slice(&handles[0], 250, Some(250), 1000).unwrap();
        assert!(recalled["content"].as_str().unwrap().contains("step 250: compiling crate module_250"));
    }

    #[test]
    fn ephemeral_vault_removes_dir_only_when_final_arc_drops() {
        let td = TempDir::new().unwrap();
        let v1 = Arc::new(ContextVault::open_ephemeral(td.path(), "ephemeral_drop_test"));
        let root = v1.root_dir().to_path_buf();
        let _ = v1.store("probe", "text", "hello ephemeral", false).unwrap();
        assert!(root.exists(), "ephemeral root should exist while vault is alive");
        let v2 = Arc::clone(&v1);
        drop(v1);
        assert!(root.exists(), "ephemeral root must remain while worker Arc still holds vault");
        drop(v2);
        assert!(!root.exists(), "ephemeral root must be cleaned up when final Arc drops");
    }
}
