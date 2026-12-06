---
name: photocraft
description: Use the headless Photocraft MCP server (`photocraft-cli mcp --headless --no-gpu`) for offline layered image editing (.psd, .pcraft), adjustment layers, masks, layer styles, vectors, type, batch automation, and PNG/JPEG/WebP export inside the workspace sandbox.
---

# Photocraft Headless MCP Skill

`photocraft` runs `storytold/photocraft`'s native Rust headless MCP server over stdio (`--headless --no-gpu`), providing offline Photoshop-grade layered image manipulation without GUI or GPU requirements.

## Core Tools & Resources

- `command_list`: Discover all available editing/filter/layer/type/export commands and their argument schemas before invoking unfamiliar commands.
- `command_run`: Execute a single Photocraft command against the active headless document.
- `command_batch`: Run an ordered sequence of commands in one turn to save tool round-trips. **Non-atomic:** earlier successful steps remain applied if a later step fails (there is no automatic rollback), so always call `doc_inspect` and check completed steps before retrying a failed batch.
- `doc_inspect`: Inspect canvas dimensions, color mode, layer tree, masks, effects, and active selection.
- `render_preview` / `doc_render_preview`: Render a fast preview of the current canvas or document.
- `doc_new`, `doc_open`, `doc_save`, `doc_export`: Create a new document (`doc_new`, required first in headless mode when not opening an existing file), open `.psd`/`.pcraft`/raster files, save layered projects, and export flattened PNG/JPEG/WebP outputs.
- Resources: `photocraft://document`, `photocraft://commands`.

## Security & Workspace Rules

1. **Sandboxed Roots Only:** `photocraft-mcp-launcher.sh` enforces `--automation-read-root` and `--automation-write-root` locked to `/root/agy-stack/data/workspace` (accessible also via `/root/agy-workspace`, including `outbox/`).
2. **Never Attempt Out-of-Root Paths:** Accessing `/etc`, `/root/agy-stack/config`, or `/var/lib/agy-telegram` is blocked by design. Always copy or stage inputs inside `/root/agy-stack/data/workspace` first.
3. **Headless CPU Mode:** Runs with `--no-gpu` on this VPS; avoid excessively huge canvases (e.g., > 8000x8000 px) to respect the server's RAM budget.
4. **Deliverables:** For Telegram responses, export final images directly into the current turn's `outbox/` directory so they are delivered automatically as photos/documents.
