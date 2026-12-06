//! Section 10: Hybrid Fast & Interactive Browser Automation (`/mcp/s/browser`).
//!
//! Combines two complementary engines to keep RAM minimal on a 4 GB VPS while supporting
//! full interactive workflows (login, forms, product creation, file upload, screenshots):
//! - **Moli** (`/root/.local/bin/moli`): ~73 MB single-process Rust browser for fast reads & on-demand screenshots.
//! - **agent-browser** (`/usr/bin/agent-browser`): Rust daemon + Chrome headless with `@e1` accessibility refs
//!   (70-90% fewer tokens than screenshots) and persistent login profiles under `$STATE_DIR/browser_profiles/`.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::process::Command;
use url::Url;

use crate::auth::AuthenticatedPrincipal;
use crate::config::SectionId;
use crate::policy::ToolRisk;
use crate::registry::{make_annotations, ToolSpec};
use crate::sanitize::is_forbidden_path;

pub const DEFAULT_MOLI_BIN: &str = "/root/.local/bin/moli";
pub const DEFAULT_AGENT_BROWSER_BIN: &str = "/usr/bin/agent-browser";
pub const DEFAULT_CHROME_BIN: &str = "/root/.agent-browser/browsers/chrome-158.0.8127.88/chrome";
pub const DEFAULT_BROWSER_CFG: &str = "/root/agy-stack/config/mcp/agent-browser.json";

pub fn browser_tool_specs() -> Vec<ToolSpec> {
    let ro = make_annotations(true, false, true, true);
    let wr = make_annotations(false, true, false, true);
    vec![
        ToolSpec {
            name: "browser_fast_read".to_string(),
            section: SectionId::Browser,
            risk: ToolRisk::ReadOnly,
            untrusted_output: true,
            description: "Ultra-fast, low-RAM (~73 MB) headless page reader powered by Moli (Rust + V8). Extracts semantic_tree_text or markdown after JS execution.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "format": {"type": "string", "enum": ["semantic_tree_text", "markdown", "html"], "default": "semantic_tree_text"},
                    "wait": {"type": "string", "default": "done", "description": "done | load | networkidle | ms:<n>"}
                },
                "required": ["url"]
            }),
            annotations: ro.clone(),
            keywords: vec!["browser".into(), "moli".into(), "read".into(), "webpage".into(), "scrape".into()],
        },
        ToolSpec {
            name: "browser_fast_screenshot".to_string(),
            section: SectionId::Browser,
            risk: ToolRisk::Write,
            untrusted_output: false,
            description: "Capture a quick viewport screenshot using Moli's on-demand layout renderer and save to a workspace path.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "output_path": {"type": "string", "description": "Relative or workspace-absolute .png path"}
                },
                "required": ["url", "output_path"]
            }),
            annotations: wr.clone(),
            keywords: vec!["browser".into(), "moli".into(), "screenshot".into()],
        },
        ToolSpec {
            name: "browser_open".to_string(),
            section: SectionId::Browser,
            risk: ToolRisk::Write,
            untrusted_output: true,
            description: "Open a URL in a stateful interactive Chrome headless session via agent-browser (supports persistent login profiles & isolated sessions).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "session": {"type": "string", "default": "default", "description": "Session name (alphanumeric/_/-)"},
                    "profile": {"type": "string", "description": "Optional persistent profile name under browser_profiles/ so login cookies survive restarts"}
                },
                "required": ["url"]
            }),
            annotations: wr.clone(),
            keywords: vec!["browser".into(), "open".into(), "login".into(), "session".into(), "agent-browser".into()],
        },
        ToolSpec {
            name: "browser_snapshot".to_string(),
            section: SectionId::Browser,
            risk: ToolRisk::ReadOnly,
            untrusted_output: true,
            description: "Get a token-efficient interactive accessibility tree with element refs (@e1, @e2, ...) for clicking, filling forms, and uploading files.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "session": {"type": "string", "default": "default"},
                    "interactive_only": {"type": "boolean", "default": true}
                }
            }),
            annotations: ro.clone(),
            keywords: vec!["browser".into(), "snapshot".into(), "refs".into(), "a11y".into()],
        },
        ToolSpec {
            name: "browser_click".to_string(),
            section: SectionId::Browser,
            risk: ToolRisk::Write,
            untrusted_output: true,
            description: "Click an element by @eN ref (from browser_snapshot) or CSS/text selector.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Element ref (e.g. '@e1') or CSS selector"},
                    "session": {"type": "string", "default": "default"}
                },
                "required": ["target"]
            }),
            annotations: wr.clone(),
            keywords: vec!["browser".into(), "click".into(), "button".into()],
        },
        ToolSpec {
            name: "browser_fill".to_string(),
            section: SectionId::Browser,
            risk: ToolRisk::Write,
            untrusted_output: true,
            description: "Clear and fill an input/textarea by @eN ref or CSS selector (e.g. product title, price, description, login credentials).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "value": {"type": "string"},
                    "session": {"type": "string", "default": "default"}
                },
                "required": ["target", "value"]
            }),
            annotations: wr.clone(),
            keywords: vec!["browser".into(), "fill".into(), "form".into(), "input".into(), "product".into()],
        },
        ToolSpec {
            name: "browser_press".to_string(),
            section: SectionId::Browser,
            risk: ToolRisk::Write,
            untrusted_output: true,
            description: "Press a keyboard key (Enter, Tab, Escape, ArrowDown) or select a dropdown option.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["press", "select"], "default": "press"},
                    "key_or_target": {"type": "string", "description": "Key name for 'press' (e.g. 'Enter'), or @ref/selector for 'select'"},
                    "value": {"type": "string", "description": "Option value when action='select'"},
                    "session": {"type": "string", "default": "default"}
                },
                "required": ["key_or_target"]
            }),
            annotations: wr.clone(),
            keywords: vec!["browser".into(), "key".into(), "select".into(), "enter".into()],
        },
        ToolSpec {
            name: "browser_upload".to_string(),
            section: SectionId::Browser,
            risk: ToolRisk::Write,
            untrusted_output: true,
            description: "Upload a file (e.g. product image) from the workspace into a file input element (@eN ref or selector).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "file_path": {"type": "string"},
                    "session": {"type": "string", "default": "default"}
                },
                "required": ["target", "file_path"]
            }),
            annotations: wr.clone(),
            keywords: vec!["browser".into(), "upload".into(), "image".into(), "file".into()],
        },
        ToolSpec {
            name: "browser_wait".to_string(),
            section: SectionId::Browser,
            risk: ToolRisk::ReadOnly,
            untrusted_output: true,
            description: "Wait for an element, text, URL pattern, or networkidle in the active browser session.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Selector/@ref, or '--text \"Saved\"', or '--load networkidle'"},
                    "session": {"type": "string", "default": "default"}
                },
                "required": ["target"]
            }),
            annotations: ro,
            keywords: vec!["browser".into(), "wait".into()],
        },
        ToolSpec {
            name: "browser_screenshot".to_string(),
            section: SectionId::Browser,
            risk: ToolRisk::Write,
            untrusted_output: false,
            description: "Take a screenshot of the current page in agent-browser and save inside workspace/outbox.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "output_path": {"type": "string"},
                    "full_page": {"type": "boolean", "default": false},
                    "session": {"type": "string", "default": "default"}
                },
                "required": ["output_path"]
            }),
            annotations: wr.clone(),
            keywords: vec!["browser".into(), "screenshot".into(), "visual".into()],
        },
        ToolSpec {
            name: "browser_eval".to_string(),
            section: SectionId::Browser,
            risk: ToolRisk::HighRiskExec,
            untrusted_output: true,
            description: "Evaluate a JavaScript expression inside the active page context (HighRiskExec: subject to HITL for non-owner keys).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "expression": {"type": "string"},
                    "session": {"type": "string", "default": "default"}
                },
                "required": ["expression"]
            }),
            annotations: make_annotations(false, true, false, true),
            keywords: vec!["browser".into(), "eval".into(), "javascript".into()],
        },
        ToolSpec {
            name: "browser_session".to_string(),
            section: SectionId::Browser,
            risk: ToolRisk::Write,
            untrusted_output: false,
            description: "Manage browser sessions to preserve login cookies or free server RAM: url, title, close, close_all, list_profiles.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["url", "title", "close", "close_all", "list_profiles"]},
                    "session": {"type": "string", "default": "default"}
                },
                "required": ["action"]
            }),
            annotations: wr,
            keywords: vec!["browser".into(), "session".into(), "close".into(), "profile".into()],
        },
    ]
}

fn sanitize_ident(raw: &str, fallback: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(40)
        .collect();
    if clean.is_empty() {
        fallback.to_string()
    } else {
        clean
    }
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
        }
    }
}

fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4 == std::net::Ipv4Addr::new(169, 254, 169, 254),
        IpAddr::V6(v6) => {
            v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                || v6.to_ipv4_mapped() == Some(std::net::Ipv4Addr::new(169, 254, 169, 254))
        }
    }
}

/// Strict SSRF protection for remote browser requests (syntax & literal checks).
pub fn validate_browser_url(raw_url: &str, is_owner: bool) -> std::result::Result<String, String> {
    let trimmed = raw_url.trim();
    let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid URL: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "Forbidden URL scheme '{other}'. Only http:// and https:// are allowed."
            ));
        }
    }
    let Some(host) = parsed.host_str() else {
        return Err("URL missing host".to_string());
    };
    let host_l = host.trim_matches(['[', ']']).to_ascii_lowercase();

    // Cloud metadata endpoints are ALWAYS blocked even for Owner
    if host_l == "169.254.169.254"
        || host_l == "fd00:ec2::254"
        || host_l == "metadata.google.internal"
    {
        return Err("Access to cloud metadata endpoint is forbidden".to_string());
    }
    if let Ok(ip) = host_l.parse::<IpAddr>() {
        if is_cloud_metadata_ip(ip) {
            return Err("Access to cloud metadata endpoint is forbidden".to_string());
        }
        if !is_owner && is_non_public_ip(ip) {
            return Err(format!("SSRF guard: non-public IP '{ip}' blocked"));
        }
    }
    if !is_owner {
        if host_l == "localhost"
            || host_l.ends_with(".local")
            || host_l.ends_with(".internal")
        {
            return Err(format!("SSRF guard: private/local host '{host_l}' blocked"));
        }
    }
    Ok(parsed.to_string())
}

const METADATA_BLOCK_CIDRS: &str = "169.254.169.254/32,fd00:ec2::254/128";
const NON_OWNER_BLOCK_CIDRS: &str =
    "100.64.0.0/10,169.254.0.0/16,127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,fe80::/10,::1/128";

/// Async SSRF check that resolves DNS, rejects non-public IPs, and returns a validated
/// `(url, host, pinned_ip)` tuple so downstream browser connections pin the checked address.
async fn validate_browser_url_resolved(
    raw_url: &str,
    is_owner: bool,
) -> std::result::Result<(String, String, Option<IpAddr>), String> {
    let safe = validate_browser_url(raw_url, is_owner)?;
    let parsed = Url::parse(&safe).map_err(|e| format!("Invalid URL: {e}"))?;
    let host_l = parsed
        .host_str()
        .unwrap_or("")
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    if let Ok(ip) = host_l.parse::<IpAddr>() {
        return Ok((safe, host_l, Some(ip)));
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    let addrs = tokio::net::lookup_host((host_l.as_str(), port))
        .await
        .map_err(|e| format!("SSRF guard: DNS resolution failed for '{host_l}': {e}"))?;
    let mut first_ip: Option<IpAddr> = None;
    for sa in addrs {
        let ip = sa.ip();
        if is_cloud_metadata_ip(ip) {
            return Err("Access to cloud metadata endpoint is forbidden".to_string());
        }
        if !is_owner && is_non_public_ip(ip) {
            return Err(format!(
                "SSRF guard: host '{host_l}' resolved to non-public IP '{ip}'"
            ));
        }
        if first_ip.is_none() {
            first_ip = Some(ip);
        }
    }
    if first_ip.is_none() {
        return Err(format!("SSRF guard: DNS returned no addresses for '{host_l}'"));
    }
    Ok((safe, host_l, first_ip))
}

fn moli_ssrf_args_and_envs(is_owner: bool) -> (Vec<String>, Vec<(&'static str, String)>) {
    if is_owner {
        (
            vec!["--block-cidrs".to_string(), METADATA_BLOCK_CIDRS.to_string()],
            Vec::new(),
        )
    } else {
        (
            vec!["--block-cidrs".to_string(), NON_OWNER_BLOCK_CIDRS.to_string()],
            vec![("MOLI_BLOCK_PRIVATE_NETWORKS", "1".to_string())],
        )
    }
}

fn base_chrome_hardening_args(is_owner: bool) -> String {
    if is_owner {
        "--disable-dev-shm-usage,--no-sandbox,--disable-gpu,--disable-extensions,--host-resolver-rules=MAP metadata.google.internal ~NOTFOUND,MAP 169.254.169.254 ~NOTFOUND".to_string()
    } else {
        "--disable-dev-shm-usage,--no-sandbox,--disable-gpu,--disable-extensions,--host-resolver-rules=MAP metadata.google.internal ~NOTFOUND,MAP 169.254.169.254 ~NOTFOUND,MAP localhost ~NOTFOUND,MAP *.localhost ~NOTFOUND,MAP *.local ~NOTFOUND,MAP *.internal ~NOTFOUND".to_string()
    }
}

fn host_pin_chrome_args(host: &str, ip: IpAddr, is_owner: bool) -> String {
    let ip_fmt = match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    format!("{},MAP {host} {ip_fmt}", base_chrome_hardening_args(is_owner))
}

fn principal_browser_prefix(principal: &AuthenticatedPrincipal) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(principal.principal_id.as_bytes());
    format!("p{}", hex::encode(&hash[..6]))
}

fn pinned_session_hosts() -> &'static dashmap::DashMap<String, (String, Option<IpAddr>)> {
    static MAP: std::sync::OnceLock<dashmap::DashMap<String, (String, Option<IpAddr>)>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(dashmap::DashMap::new)
}

fn non_owner_session_locks() -> &'static dashmap::DashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>> {
    static MAP: std::sync::OnceLock<
        dashmap::DashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>,
    > = std::sync::OnceLock::new();
    MAP.get_or_init(dashmap::DashMap::new)
}

fn session_mutex_for(session: &str) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    let map = non_owner_session_locks();
    if map.len() > 256 {
        map.retain(|_, v| std::sync::Arc::strong_count(v) > 1);
    }
    map.entry(session.to_string())
        .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

fn prune_session_mutex_if_idle(session: &str) {
    non_owner_session_locks().remove_if(session, |_, v| std::sync::Arc::strong_count(v) <= 1);
}

fn non_owner_ephemeral_profile_dir(state_dir: &Path, session: &str) -> PathBuf {
    state_dir
        .join("browser_ephemeral_profiles")
        .join(format!("{session}-ephemeral"))
}

fn scoped_browser_ident(
    principal: &AuthenticatedPrincipal,
    raw: &str,
    default: &str,
) -> String {
    let base = sanitize_ident(raw, default);
    if principal.is_owner {
        base
    } else {
        format!("{}-{base}", principal_browser_prefix(principal))
    }
}

fn canonicalize_or_nearest_parent(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::Prefix(p) => cur.push(p.as_os_str()),
            std::path::Component::RootDir => cur.push(comp.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                // Resolve existing symlink targets BEFORE applying `..` so
                // `link/../shot.png` (where `link -> a/b`) resolves to `a/shot.png`.
                if cur.exists() {
                    if let Ok(canon) = std::fs::canonicalize(&cur) {
                        cur = canon;
                    }
                }
                cur.pop();
            }
            std::path::Component::Normal(part) => {
                cur.push(part);
                if cur.exists() {
                    if let Ok(canon) = std::fs::canonicalize(&cur) {
                        cur = canon;
                    }
                }
            }
        }
    }
    cur
}

fn resolve_workspace_file(workspace: &Path, raw: &str, is_owner: bool) -> std::result::Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("File path must not be empty".to_string());
    }
    if is_forbidden_path(trimmed) {
        return Err("Access to protected credential path is forbidden".to_string());
    }
    let candidate = if Path::new(trimmed).is_absolute() {
        PathBuf::from(trimmed)
    } else {
        workspace.join(trimmed)
    };
    let ws_canon = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    // Reject symlink final components (including dangling symlinks) for non-owner callers
    // using symlink_metadata (does not follow the link).
    if !is_owner {
        if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Symlink path '{}' is forbidden without root access",
                    candidate.display()
                ));
            }
        }
    }
    let resolved = canonicalize_or_nearest_parent(&candidate);
    if is_forbidden_path(&resolved.to_string_lossy()) {
        return Err("Access to protected credential path is forbidden".to_string());
    }
    if !is_owner {
        if let Ok(meta) = std::fs::symlink_metadata(&resolved) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Symlink path '{}' is forbidden without root access",
                    resolved.display()
                ));
            }
        }
        if !resolved.starts_with(&ws_canon) {
            return Err(format!(
                "Path '{}' is outside workspace confinement",
                candidate.display()
            ));
        }
        // Non-owner directory creation is performed via fd-anchored O_NOFOLLOW traversal
        // at write time (`write_confined_file_no_follow`) to prevent TOCTOU symlink swaps.
        return Ok(resolved);
    }
    if let Some(parent) = resolved.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    Ok(resolved)
}

#[cfg(unix)]
fn create_confined_parent_dir_no_follow(
    ws_canon: &Path,
    rel_parent: &Path,
) -> std::result::Result<std::os::fd::OwnedFd, String> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let c_ws = CString::new(ws_canon.as_os_str().as_bytes())
        .map_err(|_| "Invalid NUL byte in workspace path".to_string())?;
    let raw_root = unsafe {
        libc::open(
            c_ws.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_root < 0 {
        return Err(format!(
            "Failed to open workspace directory '{}': {}",
            ws_canon.display(),
            std::io::Error::last_os_error()
        ));
    }
    let mut dir_fd = unsafe { OwnedFd::from_raw_fd(raw_root) };

    for comp in rel_parent.components() {
        match comp {
            std::path::Component::CurDir => continue,
            std::path::Component::Normal(seg) => {
                let c_seg = CString::new(seg.as_bytes())
                    .map_err(|_| "Invalid NUL byte in directory segment".to_string())?;
                let mk_rc = unsafe { libc::mkdirat(dir_fd.as_raw_fd(), c_seg.as_ptr(), 0o755) };
                if mk_rc != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::EEXIST) {
                        return Err(format!(
                            "Failed to create confined directory segment '{}': {err}",
                            seg.to_string_lossy()
                        ));
                    }
                }
                let next_raw = unsafe {
                    libc::openat(
                        dir_fd.as_raw_fd(),
                        c_seg.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if next_raw < 0 {
                    return Err(format!(
                        "Refused confined directory traversal at '{}' (symlink/race blocked): {}",
                        seg.to_string_lossy(),
                        std::io::Error::last_os_error()
                    ));
                }
                dir_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
            }
            _ => {
                return Err("Invalid path component in confined workspace directory".to_string());
            }
        }
    }
    Ok(dir_fd)
}

#[cfg(unix)]
fn write_confined_file_no_follow(
    workspace: &Path,
    resolved: &Path,
    bytes: &[u8],
) -> std::result::Result<(), String> {
    use std::ffi::CString;
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let ws_canon = std::fs::canonicalize(workspace)
        .map_err(|e| format!("Failed to canonicalize workspace: {e}"))?;
    let rel = resolved.strip_prefix(&ws_canon).map_err(|_| {
        format!(
            "Path '{}' is outside workspace confinement",
            resolved.display()
        )
    })?;
    let file_name = rel
        .file_name()
        .ok_or_else(|| "Output path missing file name".to_string())?;
    let rel_parent = rel.parent().unwrap_or_else(|| Path::new(""));
    let parent_fd = create_confined_parent_dir_no_follow(&ws_canon, rel_parent)?;
    let c_name = CString::new(file_name.as_bytes())
        .map_err(|_| "Invalid NUL byte in output filename".to_string())?;
    let raw_file = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_WRONLY
                | libc::O_CREAT
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC,
            0o644,
        )
    };
    if raw_file < 0 {
        return Err(format!(
            "Refused confined file write (symlink/non-regular blocked): {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw_file) });
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to inspect destination file: {e}"))?;
    if !meta.is_file() {
        return Err("Refused confined file write: destination is not a regular file".to_string());
    }
    file.set_len(0)
        .map_err(|e| format!("Failed to truncate destination file: {e}"))?;
    file.write_all(bytes)
        .map_err(|e| format!("Failed to save screenshot: {e}"))
}

#[cfg(not(unix))]
fn write_confined_file_no_follow(
    _workspace: &Path,
    resolved: &Path,
    bytes: &[u8],
) -> std::result::Result<(), String> {
    if let Some(parent) = resolved.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create output directory: {e}"))?;
    }
    std::fs::write(resolved, bytes).map_err(|e| format!("Failed to save screenshot: {e}"))
}

const MAX_BROWSER_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_BROWSER_STDERR_BYTES: usize = 256 * 1024;

async fn read_pipe_capped<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    use tokio::io::AsyncReadExt;
    let mut out = Vec::new();
    let mut overflowed = false;
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if out.len() < max_bytes {
            let take = n.min(max_bytes - out.len());
            out.extend_from_slice(&chunk[..take]);
            if take < n {
                overflowed = true;
            }
        } else {
            overflowed = true;
        }
    }
    Ok((out, overflowed))
}

struct DrainAbortGuard(Vec<tokio::task::AbortHandle>);

impl Drop for DrainAbortGuard {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

async fn run_cmd_bounded(
    bin: &str,
    args: &[String],
    envs: &[(&str, String)],
    timeout_secs: u64,
) -> std::result::Result<Vec<u8>, String> {
    let mut cmd = Command::new(bin);
    agy_ext::exec_backend::scrub_command_env(&mut cmd);
    agy_ext::mcp_client::configure_new_session(&mut cmd);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn '{bin}': {e}"))?;
    let mut pg_guard = agy_ext::mcp_client::ProcessGroupGuard::new(child.id());
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let mut stdout_task = tokio::spawn(async move {
        match stdout_pipe {
            Some(r) => read_pipe_capped(r, MAX_BROWSER_STDOUT_BYTES).await,
            None => Ok((Vec::new(), false)),
        }
    });
    let mut stderr_task = tokio::spawn(async move {
        match stderr_pipe {
            Some(r) => read_pipe_capped(r, MAX_BROWSER_STDERR_BYTES).await,
            None => Ok((Vec::new(), false)),
        }
    });
    let _drain_guard = DrainAbortGuard(vec![
        stdout_task.abort_handle(),
        stderr_task.abort_handle(),
    ]);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let status = match tokio::time::timeout_at(deadline, child.wait()).await {
        Ok(res) => {
            // Disarm IMMEDIATELY after reaping so a reused PGID can never be signaled
            // while draining stdout/stderr pipes.
            pg_guard.disarm();
            res.map_err(|e| format!("Browser execution failed: {e}"))?
        }
        Err(_) => {
            drop(pg_guard);
            let _ = child.kill().await;
            let _ = child.wait().await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(format!("Browser command timed out after {timeout_secs}s"));
        }
    };

    let (stdout, stdout_overflowed) = match tokio::time::timeout_at(deadline, &mut stdout_task).await {
        Ok(res) => res
            .map_err(|e| format!("Browser stdout task failed: {e}"))?
            .map_err(|e| format!("Browser stdout read failed: {e}"))?,
        Err(_) => {
            stdout_task.abort();
            stderr_task.abort();
            return Err(format!("Browser stdout drain timed out after {timeout_secs}s"));
        }
    };
    let (stderr, _stderr_overflowed) = match tokio::time::timeout_at(deadline, &mut stderr_task).await {
        Ok(res) => res
            .map_err(|e| format!("Browser stderr task failed: {e}"))?
            .map_err(|e| format!("Browser stderr read failed: {e}"))?,
        Err(_) => {
            stderr_task.abort();
            return Err(format!("Browser stderr drain timed out after {timeout_secs}s"));
        }
    };

    if !status.success() {
        let stderr_s = String::from_utf8_lossy(&stderr);
        let stdout_s = String::from_utf8_lossy(&stdout);
        return Err(format!(
            "Command failed (exit {:?}): {} {}",
            status.code(),
            stderr_s.trim(),
            stdout_s.trim()
        ));
    }
    if stdout_overflowed {
        return Err(format!(
            "Browser output exceeded maximum allowed size ({MAX_BROWSER_STDOUT_BYTES} bytes)"
        ));
    }
    Ok(stdout)
}

fn moli_bin() -> String {
    std::env::var("MOLI_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_MOLI_BIN.to_string())
}

fn agent_browser_bin() -> String {
    std::env::var("AGENT_BROWSER_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_AGENT_BROWSER_BIN.to_string())
}

fn agent_browser_envs(state_dir: &Path) -> Vec<(&'static str, String)> {
    let sock_dir = state_dir.join("browser_sockets");
    let _ = std::fs::create_dir_all(&sock_dir);
    let mut envs = vec![
        ("HOME", "/root".to_string()),
        ("AGENT_BROWSER_SOCKET_DIR", sock_dir.to_string_lossy().into_owned()),
    ];
    if Path::new(DEFAULT_CHROME_BIN).exists() {
        envs.push((
            "AGENT_BROWSER_EXECUTABLE_PATH",
            DEFAULT_CHROME_BIN.to_string(),
        ));
    }
    if Path::new(DEFAULT_BROWSER_CFG).exists() {
        envs.push(("AGENT_BROWSER_CONFIG", DEFAULT_BROWSER_CFG.to_string()));
    }
    envs
}

pub async fn call_browser_tool(
    principal: &AuthenticatedPrincipal,
    state_dir: &Path,
    workspace: &Path,
    tool: &str,
    args: &Value,
) -> std::result::Result<Value, String> {
    let envs = agent_browser_envs(state_dir);
    let session = scoped_browser_ident(
        principal,
        args.get("session").and_then(Value::as_str).unwrap_or("default"),
        "default",
    );

    match tool {
        "browser_fast_read" => {
            let raw_url = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| "url is required".to_string())?;
            let (safe_url, _host, _pinned_ip) =
                validate_browser_url_resolved(raw_url, principal.is_owner).await?;
            let fmt = match args
                .get("format")
                .and_then(Value::as_str)
                .unwrap_or("semantic_tree_text")
            {
                "markdown" => "markdown",
                "html" => "html",
                _ => "semantic_tree_text",
            };
            let wait = args
                .get("wait")
                .and_then(Value::as_str)
                .unwrap_or("done");
            let wait_clean = match wait {
                "load" | "domcontentloaded" | "networkidle" | "done" => wait.to_string(),
                other if other.starts_with("ms:") => other.to_string(),
                _ => "done".to_string(),
            };
            let (ssrf_flags, moli_envs) = moli_ssrf_args_and_envs(principal.is_owner);
            let mut cmd_args = vec![
                "fetch".to_string(),
                "--dump".to_string(),
                fmt.to_string(),
                "--wait".to_string(),
                wait_clean,
            ];
            cmd_args.extend(ssrf_flags);
            cmd_args.push(safe_url.clone());
            let stdout = run_cmd_bounded(&moli_bin(), &cmd_args, &moli_envs, 35).await?;
            let text = String::from_utf8_lossy(&stdout).into_owned();
            Ok(json!({
                "engine": "moli",
                "url": safe_url,
                "format": fmt,
                "text": text
            }))
        }
        "browser_fast_screenshot" => {
            let raw_url = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| "url is required".to_string())?;
            let (safe_url, _host, _pinned_ip) =
                validate_browser_url_resolved(raw_url, principal.is_owner).await?;
            let out_raw = args
                .get("output_path")
                .and_then(Value::as_str)
                .ok_or_else(|| "output_path is required".to_string())?;
            let out_path = resolve_workspace_file(workspace, out_raw, principal.is_owner)?;
            let (ssrf_flags, moli_envs) = moli_ssrf_args_and_envs(principal.is_owner);
            let mut cmd_args = vec![
                "fetch".to_string(),
                "--layout".to_string(),
                "--dump".to_string(),
                "screenshot".to_string(),
            ];
            cmd_args.extend(ssrf_flags);
            cmd_args.push(safe_url.clone());
            let png_bytes = run_cmd_bounded(&moli_bin(), &cmd_args, &moli_envs, 40).await?;
            if principal.is_owner {
                std::fs::write(&out_path, &png_bytes)
                    .map_err(|e| format!("Failed to save screenshot: {e}"))?;
            } else {
                write_confined_file_no_follow(workspace, &out_path, &png_bytes)?;
            }
            Ok(json!({
                "engine": "moli",
                "url": safe_url,
                "saved_path": out_path.display().to_string(),
                "bytes": png_bytes.len()
            }))
        }
        "browser_open" => {
            let raw_url = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| "url is required".to_string())?;
            let (safe_url, host, pinned_ip) =
                validate_browser_url_resolved(raw_url, principal.is_owner).await?;
            // For non-owners, serialize open/close per scoped session so concurrent calls cannot
            // delete an active session's ephemeral profile or clear its newly recorded host pin.
            let _session_guard = if !principal.is_owner {
                let mtx = session_mutex_for(&session);
                Some(mtx.lock_owned().await)
            } else {
                None
            };
            // Only restart an existing non-owner session when the pinned `(host, ip)` changes
            // (so same-host navigation keeps full in-memory + cookie state). When no explicit
            // profile is passed, bind a session-scoped ephemeral profile directory under
            // `browser_ephemeral_profiles/` so cookies/storage also survive cross-host pin restarts
            // until `action="close"`.
            let pin_key = (host.clone(), pinned_ip);
            if !principal.is_owner {
                let needs_restart = match pinned_session_hosts().get(&session) {
                    Some(prev) => *prev != pin_key,
                    None => true,
                };
                if needs_restart {
                    let _ = run_cmd_bounded(
                        &agent_browser_bin(),
                        &["--session".into(), session.clone(), "close".into()],
                        &envs,
                        10,
                    )
                    .await;
                }
            }
            let mut cmd_args = vec!["--session".to_string(), session.clone()];
            cmd_args.push("--args".to_string());
            if host.parse::<IpAddr>().is_err() {
                if let Some(ip) = pinned_ip {
                    cmd_args.push(host_pin_chrome_args(&host, ip, principal.is_owner));
                } else {
                    cmd_args.push(base_chrome_hardening_args(principal.is_owner));
                }
            } else {
                cmd_args.push(base_chrome_hardening_args(principal.is_owner));
            }
            if let Some(prof) = args.get("profile").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                let p_name = scoped_browser_ident(principal, prof, "default");
                let p_dir = state_dir.join("browser_profiles").join(p_name);
                let _ = std::fs::create_dir_all(&p_dir);
                cmd_args.push("--profile".to_string());
                cmd_args.push(p_dir.to_string_lossy().into_owned());
            } else if !principal.is_owner {
                let ephem_dir = non_owner_ephemeral_profile_dir(state_dir, &session);
                let _ = std::fs::create_dir_all(&ephem_dir);
                cmd_args.push("--profile".to_string());
                cmd_args.push(ephem_dir.to_string_lossy().into_owned());
            }
            cmd_args.push("open".to_string());
            cmd_args.push(safe_url);
            let out = run_cmd_bounded(&agent_browser_bin(), &cmd_args, &envs, 45).await?;
            if !principal.is_owner {
                pinned_session_hosts().insert(session, pin_key);
            }
            Ok(json!({"text": String::from_utf8_lossy(&out).trim()}))
        }
        "browser_snapshot" => {
            let inter = args
                .get("interactive_only")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let mut cmd_args = vec!["--session".to_string(), session, "snapshot".to_string()];
            if inter {
                cmd_args.push("-i".to_string());
            }
            let out = run_cmd_bounded(&agent_browser_bin(), &cmd_args, &envs, 25).await?;
            Ok(json!({"text": String::from_utf8_lossy(&out).into_owned()}))
        }
        "browser_click" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .ok_or_else(|| "target is required".to_string())?;
            let cmd_args = vec![
                "--session".to_string(),
                session,
                "click".to_string(),
                target.to_string(),
            ];
            let out = run_cmd_bounded(&agent_browser_bin(), &cmd_args, &envs, 25).await?;
            Ok(json!({"text": String::from_utf8_lossy(&out).trim()}))
        }
        "browser_fill" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .ok_or_else(|| "target is required".to_string())?;
            let value = args
                .get("value")
                .and_then(Value::as_str)
                .ok_or_else(|| "value is required".to_string())?;
            let cmd_args = vec![
                "--session".to_string(),
                session,
                "fill".to_string(),
                target.to_string(),
                value.to_string(),
            ];
            let out = run_cmd_bounded(&agent_browser_bin(), &cmd_args, &envs, 25).await?;
            Ok(json!({"text": String::from_utf8_lossy(&out).trim()}))
        }
        "browser_press" => {
            let action = args.get("action").and_then(Value::as_str).unwrap_or("press");
            let kt = args
                .get("key_or_target")
                .and_then(Value::as_str)
                .ok_or_else(|| "key_or_target is required".to_string())?;
            let mut cmd_args = vec!["--session".to_string(), session];
            if action == "select" {
                let val = args
                    .get("value")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "value is required for action='select'".to_string())?;
                cmd_args.push("select".to_string());
                cmd_args.push(kt.to_string());
                cmd_args.push(val.to_string());
            } else {
                cmd_args.push("press".to_string());
                cmd_args.push(kt.to_string());
            }
            let out = run_cmd_bounded(&agent_browser_bin(), &cmd_args, &envs, 25).await?;
            Ok(json!({"text": String::from_utf8_lossy(&out).trim()}))
        }
        "browser_upload" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .ok_or_else(|| "target is required".to_string())?;
            let fraw = args
                .get("file_path")
                .and_then(Value::as_str)
                .ok_or_else(|| "file_path is required".to_string())?;
            let safe_file = resolve_workspace_file(workspace, fraw, principal.is_owner)?;
            if !safe_file.exists() {
                return Err(format!("Upload file not found: {}", safe_file.display()));
            }
            let cmd_args = vec![
                "--session".to_string(),
                session,
                "upload".to_string(),
                target.to_string(),
                safe_file.to_string_lossy().into_owned(),
            ];
            let out = run_cmd_bounded(&agent_browser_bin(), &cmd_args, &envs, 35).await?;
            Ok(json!({"text": String::from_utf8_lossy(&out).trim()}))
        }
        "browser_wait" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .ok_or_else(|| "target is required".to_string())?;
            let mut cmd_args = vec!["--session".to_string(), session, "wait".to_string()];
            if let Some(txt) = target.strip_prefix("--text ") {
                cmd_args.push("--text".to_string());
                cmd_args.push(txt.trim_matches('"').to_string());
            } else if let Some(load) = target.strip_prefix("--load ") {
                cmd_args.push("--load".to_string());
                cmd_args.push(load.trim().to_string());
            } else {
                cmd_args.push(target.to_string());
            }
            let out = run_cmd_bounded(&agent_browser_bin(), &cmd_args, &envs, 35).await?;
            Ok(json!({"text": String::from_utf8_lossy(&out).trim()}))
        }
        "browser_screenshot" => {
            let out_raw = args
                .get("output_path")
                .and_then(Value::as_str)
                .ok_or_else(|| "output_path is required".to_string())?;
            let full_page = args
                .get("full_page")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let out_path = resolve_workspace_file(workspace, out_raw, principal.is_owner)?;
            let mut cmd_args = vec!["--session".to_string(), session, "screenshot".to_string()];
            if full_page {
                cmd_args.push("--full".to_string());
            }
            if principal.is_owner {
                cmd_args.push(out_path.to_string_lossy().into_owned());
                let out = run_cmd_bounded(&agent_browser_bin(), &cmd_args, &envs, 30).await?;
                Ok(json!({
                    "saved_path": out_path.display().to_string(),
                    "output": String::from_utf8_lossy(&out).trim()
                }))
            } else {
                // Capture to a private per-request staging directory guarded by an RAII Drop
                // cleaner (survives cancellation), then commit via fd-anchored O_NOFOLLOW.
                struct StageDirGuard(PathBuf);
                impl Drop for StageDirGuard {
                    fn drop(&mut self) {
                        let _ = std::fs::remove_dir_all(&self.0);
                    }
                }
                let stage_dir = state_dir
                    .join("browser_tmp")
                    .join(format!("shot-{}", uuid::Uuid::new_v4()));
                std::fs::create_dir_all(&stage_dir)
                    .map_err(|e| format!("Failed to prepare browser_tmp dir: {e}"))?;
                let _stage_guard = StageDirGuard(stage_dir.clone());
                let tmp_file = stage_dir.join("shot.png");
                let tmp_file_str = tmp_file.display().to_string();
                cmd_args.push(tmp_file_str.clone());
                let out = run_cmd_bounded(&agent_browser_bin(), &cmd_args, &envs, 30).await?;
                let bytes = std::fs::read(&tmp_file)
                    .map_err(|e| format!("Failed to read temporary screenshot: {e}"))?;
                write_confined_file_no_follow(workspace, &out_path, &bytes)?;
                let out_str = out_path.display().to_string();
                let cleaned_out = String::from_utf8_lossy(&out)
                    .trim()
                    .replace(&tmp_file_str, &out_str);
                Ok(json!({
                    "saved_path": out_str,
                    "output": cleaned_out
                }))
            }
        }
        "browser_eval" => {
            let expr = args
                .get("expression")
                .and_then(Value::as_str)
                .ok_or_else(|| "expression is required".to_string())?;
            let cmd_args = vec![
                "--session".to_string(),
                session,
                "eval".to_string(),
                expr.to_string(),
            ];
            let out = run_cmd_bounded(&agent_browser_bin(), &cmd_args, &envs, 25).await?;
            Ok(json!({"text": String::from_utf8_lossy(&out).trim()}))
        }
        "browser_session" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .ok_or_else(|| "action is required".to_string())?;
            match action {
                "url" => {
                    let out = run_cmd_bounded(
                        &agent_browser_bin(),
                        &["--session".into(), session, "get".into(), "url".into()],
                        &envs,
                        15,
                    )
                    .await?;
                    Ok(json!({"url": String::from_utf8_lossy(&out).trim()}))
                }
                "title" => {
                    let out = run_cmd_bounded(
                        &agent_browser_bin(),
                        &["--session".into(), session, "get".into(), "title".into()],
                        &envs,
                        15,
                    )
                    .await?;
                    Ok(json!({"title": String::from_utf8_lossy(&out).trim()}))
                }
                "close" => {
                    let _session_guard = if !principal.is_owner {
                        let mtx = session_mutex_for(&session);
                        Some(mtx.lock_owned().await)
                    } else {
                        None
                    };
                    let out = run_cmd_bounded(
                        &agent_browser_bin(),
                        &["--session".into(), session.clone(), "close".into()],
                        &envs,
                        15,
                    )
                    .await?;
                    if !principal.is_owner {
                        pinned_session_hosts().remove(&session);
                        let _ = std::fs::remove_dir_all(non_owner_ephemeral_profile_dir(
                            state_dir, &session,
                        ));
                    }
                    drop(_session_guard);
                    if !principal.is_owner {
                        prune_session_mutex_if_idle(&session);
                    }
                    Ok(json!({"closed": true, "output": String::from_utf8_lossy(&out).trim()}))
                }
                "close_all" => {
                    if !principal.is_owner {
                        return Err(
                            "Permission denied: 'close_all' is restricted to Owner; use action='close' for your own session.".to_string(),
                        );
                    }
                    let out = run_cmd_bounded(
                        &agent_browser_bin(),
                        &["close".into(), "--all".into()],
                        &envs,
                        15,
                    )
                    .await?;
                    pinned_session_hosts().clear();
                    non_owner_session_locks().retain(|_, v| std::sync::Arc::strong_count(v) > 1);
                    Ok(json!({"closed_all": true, "output": String::from_utf8_lossy(&out).trim()}))
                }
                "list_profiles" => {
                    let dir = state_dir.join("browser_profiles");
                    let non_owner_prefix = if principal.is_owner {
                        None
                    } else {
                        Some(format!("{}-", principal_browser_prefix(principal)))
                    };
                    let mut profs = Vec::new();
                    if let Ok(rd) = std::fs::read_dir(&dir) {
                        for ent in rd.flatten() {
                            if ent.path().is_dir() {
                                let name = ent.file_name().to_string_lossy().into_owned();
                                if let Some(ref pfx) = non_owner_prefix {
                                    if let Some(stripped) = name.strip_prefix(pfx) {
                                        profs.push(stripped.to_string());
                                    }
                                } else {
                                    profs.push(name);
                                }
                            }
                        }
                    }
                    profs.sort();
                    Ok(json!({"profiles": profs}))
                }
                other => Err(format!("unknown browser_session action: {other}")),
            }
        }
        other => Err(format!("unknown browser tool: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_guard_blocks_metadata_and_private_ips_for_non_owners() {
        assert!(validate_browser_url("https://example.com/shop", false).is_ok());
        assert!(validate_browser_url("http://169.254.169.254/latest/meta-data/", false).is_err());
        assert!(validate_browser_url("http://169.254.169.254/latest/meta-data/", true).is_err());
        assert!(validate_browser_url("http://127.0.0.1:8787/healthz", false).is_err());
        assert!(validate_browser_url("http://192.168.1.1/admin", false).is_err());
        assert!(validate_browser_url("file:///etc/passwd", true).is_err());
        // H6 regression: IPv4-mapped IPv6, IPv6 metadata, ULA, CGNAT, and symlink escape MUST be blocked
        assert!(validate_browser_url("http://[::ffff:127.0.0.1]/admin", false).is_err());
        assert!(validate_browser_url("http://[::ffff:169.254.169.254]/latest", true).is_err());
        assert!(validate_browser_url("http://[fd00:ec2::254]/latest/meta-data/", true).is_err());
        assert!(is_cloud_metadata_ip("169.254.169.254".parse().unwrap()));
        assert!(is_cloud_metadata_ip("fd00:ec2::254".parse().unwrap()));
        assert!(is_cloud_metadata_ip("::ffff:169.254.169.254".parse().unwrap()));
        assert!(!is_cloud_metadata_ip("10.0.0.5".parse().unwrap()));
        assert!(validate_browser_url("http://[fd00::1]/internal", false).is_err());
        assert!(validate_browser_url("http://100.64.0.1/cgnat", false).is_err());
        let ws = tempfile::tempdir().unwrap();
        let out_dir = tempfile::tempdir().unwrap();
        let outside_new = out_dir.path().join("should_not_create").join("shot.png");
        assert!(resolve_workspace_file(ws.path(), &outside_new.to_string_lossy(), false).is_err());
        assert!(!out_dir.path().join("should_not_create").exists());
        // Preserve POSIX symlink semantics before applying `..`
        #[cfg(unix)]
        {
            let nested = ws.path().join("a").join("b");
            std::fs::create_dir_all(&nested).unwrap();
            let link_path = ws.path().join("link");
            std::os::unix::fs::symlink(&nested, &link_path).unwrap();
            let resolved = resolve_workspace_file(ws.path(), "link/../shot.png", false).unwrap();
            let ws_canon = std::fs::canonicalize(ws.path()).unwrap();
            assert_eq!(resolved, ws_canon.join("a").join("shot.png"));

            // Dangling final symlink must be rejected for non-owners
            let dangling = ws.path().join("dangling.png");
            let outside_target = out_dir.path().join("pwn_target.png");
            std::os::unix::fs::symlink(&outside_target, &dangling).unwrap();
            assert!(resolve_workspace_file(ws.path(), "dangling.png", false).is_err());

            // Confined no-follow write succeeds inside workspace (including overwrite) and refuses symlinks & FIFOs
            let safe_nested = resolve_workspace_file(ws.path(), "sub/ok.png", false).unwrap();
            write_confined_file_no_follow(ws.path(), &safe_nested, b"PNGDATA_LONG").unwrap();
            assert_eq!(std::fs::read(&safe_nested).unwrap(), b"PNGDATA_LONG");
            write_confined_file_no_follow(ws.path(), &safe_nested, b"PNG2").unwrap();
            assert_eq!(std::fs::read(&safe_nested).unwrap(), b"PNG2");
            assert!(write_confined_file_no_follow(ws.path(), &ws_canon.join("dangling.png"), b"BAD").is_err());
            assert!(!outside_target.exists());

            // Non-regular FIFO destination must fail immediately without blocking
            let fifo_path = ws_canon.join("pipe.png");
            let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
            assert!(write_confined_file_no_follow(ws.path(), &fifo_path, b"NO_BLOCK").is_err());
        }

        // Cross-principal browser session & profile isolation + metadata ~NOTFOUND pin
        let owner_p = AuthenticatedPrincipal {
            principal_id: "owner:1".into(),
            label: "owner".into(),
            auth_kind: crate::auth::AuthKind::ApiKey,
            is_owner: true,
            allow_write: true,
            allow_exec: true,
            allow_models_run: true,
            allow_root_access: true,
            sections: std::collections::BTreeSet::new(),
            daily_ai_cap: None,
            rpm_override: None,
        };
        let mut guest_p = owner_p.clone();
        guest_p.principal_id = "key:guest-a".into();
        guest_p.is_owner = false;
        assert_eq!(scoped_browser_ident(&owner_p, "default", "default"), "default");
        let guest_sess = scoped_browser_ident(&guest_p, "default", "default");
        assert_ne!(guest_sess, "default");
        assert!(guest_sess.ends_with("-default"));
        let pin_args = host_pin_chrome_args("example.com", "93.184.216.34".parse().unwrap(), false);
        assert!(pin_args.contains("MAP metadata.google.internal ~NOTFOUND"));
        assert!(pin_args.contains("MAP 169.254.169.254 ~NOTFOUND"));
        assert!(pin_args.contains("MAP localhost ~NOTFOUND"));
        assert!(pin_args.contains("MAP example.com 93.184.216.34"));
        let ip_args = base_chrome_hardening_args(false);
        assert!(ip_args.contains("MAP 169.254.169.254 ~NOTFOUND"));
        assert!(ip_args.contains("MAP localhost ~NOTFOUND"));

        // CodeRabbit Round 2 regression: ephemeral session profiles live in a separate directory tree
        // (`browser_ephemeral_profiles`) so explicit profiles ending in `-ephemeral` never collide.
        let state_tmp = tempfile::tempdir().unwrap();
        let ephem_dir = non_owner_ephemeral_profile_dir(state_tmp.path(), &guest_sess);
        assert!(ephem_dir.starts_with(state_tmp.path().join("browser_ephemeral_profiles")));
        assert!(!ephem_dir.starts_with(state_tmp.path().join("browser_profiles")));
        // Per-session mutex returns the same Arc for concurrent open/close serialization
        let m1 = session_mutex_for(&guest_sess);
        let m2 = session_mutex_for(&guest_sess);
        assert!(std::sync::Arc::ptr_eq(&m1, &m2));
    }
}
