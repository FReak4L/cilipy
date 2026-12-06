//! Extensions, async stdio JSON-RPC MCP client, SkillPort/catalog management,
//! secret-safe `mcp_config.json` CRUD, AI-Memory helpers, and multi-engine process runners.

pub mod agent_runtime;
pub mod code_exec;
pub mod code_to_md;
pub mod command_guard;
pub mod context_vault;
pub mod engines;
pub mod exec_backend;
pub mod fleet_updater;
pub mod gemini_web;
pub mod grok_bot;
pub mod grok_oauth;
pub mod login;
pub mod mcp_client;
pub mod mcp_config;
pub mod memory;
pub mod openhands;
pub mod openhands_mcp;
pub mod pty_manager;
pub mod quota_probe;
pub mod skill_hub;
pub mod skill_index;
pub mod skills;
pub mod uncensored;
pub mod update_guard;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Fast non-forking filesystem usage percentage (`0..=100`) via `libc::statvfs`,
/// replacing blocking `Command::new("stat")` subprocesses on Tokio worker threads.
pub fn statvfs_used_pct(path: &std::path::Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let target = if path.exists() {
        path
    } else {
        std::path::Path::new("/")
    };
    let c_path = CString::new(target.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 || stat.f_blocks == 0 {
        return None;
    }
    let total = stat.f_blocks as u128;
    let avail = (stat.f_bavail as u128).min(total);
    let used = total.saturating_sub(avail);
    let pct = ((used * 100 + total / 2) / total).min(100) as u64;
    Some(pct)
}
