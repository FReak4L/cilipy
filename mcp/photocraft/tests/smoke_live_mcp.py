#!/usr/bin/env python3
"""Live end-to-end smoke test for the headless Photocraft MCP server.

Verifies against the real `photocraft-cli` binary through `photocraft-mcp-launcher.sh`:
1. Clean JSON-RPC stdio handshake (`initialize` -> `notifications/initialized`).
2. `tools/list` exposes core Photocraft MCP tools (`command_list`, `command_run`, `doc_inspect`, `doc_export`).
3. `command_list` returns executable commands.
4. `doc_export` (or `render_preview`) produces a valid PNG inside the allowed write root.
5. Negative security test: reading/exporting outside the configured sandbox root is DENIED.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

MCP_DIR = Path(__file__).resolve().parent.parent
LAUNCHER_SH = MCP_DIR / "photocraft-mcp-launcher.sh"


class StdioMcpClient:
    def __init__(self, cmd: list[str], env: dict[str, str]) -> None:
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            text=True,
            bufsize=1,
        )
        self._req_id = 0

    def send(self, payload: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._req_id += 1
        req_id = self._req_id
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        assert self.proc.stdout is not None
        while True:
            line = self.proc.stdout.readline()
            if not line:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"MCP server closed stdout prematurely (rc={self.proc.poll()}). stderr:\n{err}")
            line = line.strip()
            if not line:
                continue
            resp = json.loads(line)
            if resp.get("id") == req_id:
                return resp

    def close(self) -> str:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=3)
        return self.proc.stderr.read() if self.proc.stderr else ""


def main() -> int:
    photocraft_bin = os.environ.get("PHOTOCRAFT_BIN", str(Path.home() / ".local/bin/photocraft-cli"))
    if not os.access(photocraft_bin, os.X_OK):
        print(f"FAIL: photocraft-cli not executable at {photocraft_bin}", file=sys.stderr)
        return 1

    # Use an isolated temporary workspace under /tmp (never touching system dirs)
    with tempfile.TemporaryDirectory(prefix="photocraft-live-smoke.") as td:
        ws = Path(td) / "ws"
        ws.mkdir()

        env = os.environ.copy()
        env["PHOTOCRAFT_BIN"] = photocraft_bin
        env["PHOTOCRAFT_READ_ROOT"] = str(ws)
        env["PHOTOCRAFT_WRITE_ROOT"] = str(ws)

        client = StdioMcpClient(["bash", str(LAUNCHER_SH)], env=env)
        try:
            init = client.request(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "cilipy-smoke", "version": "1.0.0"},
                },
            )
            if "error" in init or "result" not in init:
                raise RuntimeError(f"initialize failed: {init}")
            server_info = init["result"].get("serverInfo", {})
            print(f"[PASS] initialize: {server_info}")

            client.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

            tools_resp = client.request("tools/list", {})
            if "error" in tools_resp:
                raise RuntimeError(f"tools/list failed: {tools_resp}")
            tool_names = sorted(t["name"] for t in tools_resp["result"].get("tools", []))
            print(f"[PASS] tools/list ({len(tool_names)} tools): {tool_names}")

            for required in ("command_list", "command_run", "doc_new", "doc_inspect", "doc_export"):
                if required not in tool_names:
                    raise RuntimeError(f"Missing expected MCP tool: {required}")

            cmd_list_resp = client.request(
                "tools/call", {"name": "command_list", "arguments": {}}
            )
            if "error" in cmd_list_resp or cmd_list_resp.get("result", {}).get("isError"):
                raise RuntimeError(f"command_list failed: {cmd_list_resp}")
            print("[PASS] command_list call succeeded")

            # Create a small 64x64 document in headless mode, inspect it, and export PNG
            new_resp = client.request(
                "tools/call",
                {
                    "name": "doc_new",
                    "arguments": {
                        "name": "smoke",
                        "width": 64,
                        "height": 64,
                        "background": "#224466",
                        "mode": "rgb",
                        "depth": 8,
                    },
                },
            )
            if "error" in new_resp or new_resp.get("result", {}).get("isError"):
                raise RuntimeError(f"doc_new failed: {new_resp}")
            print("[PASS] doc_new created 64x64 RGB document")

            inspect_resp = client.request(
                "tools/call", {"name": "doc_inspect", "arguments": {}}
            )
            if "error" in inspect_resp or inspect_resp.get("result", {}).get("isError"):
                raise RuntimeError(f"doc_inspect failed: {inspect_resp}")
            print("[PASS] doc_inspect succeeded")

            out_png = ws / "smoke.png"
            export_resp = client.request(
                "tools/call",
                {"name": "doc_export", "arguments": {"path": str(out_png), "format": "png"}},
            )
            if "error" in export_resp or export_resp.get("result", {}).get("isError"):
                raise RuntimeError(f"doc_export inside sandbox failed: {export_resp}")
            if not out_png.is_file() or out_png.stat().st_size < 32:
                raise RuntimeError(f"Exported PNG missing or empty: {out_png}")
            magic = out_png.read_bytes()[:8]
            if magic != b"\x89PNG\r\n\x1a\n":
                raise RuntimeError(f"Exported file is not valid PNG (magic={magic!r})")
            print(f"[PASS] doc_export valid PNG ({out_png.stat().st_size} bytes)")

            # Negative sandbox security test: attempt export outside write root
            escape_path = Path(td) / "escaped.png"
            escape_resp = client.request(
                "tools/call",
                {"name": "doc_export", "arguments": {"path": str(escape_path), "format": "png"}},
            )
            escaped_blocked = (
                "error" in escape_resp
                or bool(escape_resp.get("result", {}).get("isError"))
            )
            if not escaped_blocked or escape_path.exists():
                raise RuntimeError(
                    f"SECURITY FAIL: out-of-root export was NOT blocked! resp={escape_resp}"
                )
            print("[PASS] negative sandbox test: out-of-root doc_export DENIED")

            # Negative sandbox security test: attempt read outside read root
            read_escape_resp = client.request(
                "tools/call",
                {"name": "doc_open", "arguments": {"path": "/etc/hostname"}},
            )
            read_blocked = (
                "error" in read_escape_resp
                or bool(read_escape_resp.get("result", {}).get("isError"))
            )
            if not read_blocked:
                raise RuntimeError(
                    f"SECURITY FAIL: out-of-root doc_open was NOT blocked! resp={read_escape_resp}"
                )
            print("[PASS] negative sandbox test: out-of-root doc_open DENIED")

        finally:
            stderr_out = client.close()
            if stderr_out.strip():
                print(f"[INFO] server stderr ({len(stderr_out.splitlines())} lines)")

    print("ALL LIVE PHOTOCRAFT MCP SMOKE TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
