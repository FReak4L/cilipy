#!/usr/bin/env python3
"""Live end-to-end smoke test for the headless Photocraft MCP server.

Verifies against the real `photocraft-cli` binary through `photocraft-mcp-launcher.sh`:
1. Clean JSON-RPC stdio handshake (`initialize` -> `notifications/initialized`) with bounded timeouts.
2. `tools/list` exposes core Photocraft MCP tools (`command_list`, `command_run`, `doc_new`, `doc_inspect`, `doc_export`).
3. `command_list`, `doc_new`, `doc_inspect`, and `doc_export` produce a valid PNG inside the allowed write root.
4. Inside-root `doc_open` positive control opens the valid PNG successfully.
5. Negative security tests: out-of-root `doc_export` and out-of-root `doc_open` (on a valid PNG)
   both return Photocraft's explicit `automation path rejected` sandbox denial error.
"""

from __future__ import annotations

import json
import os
import selectors
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

MCP_DIR = Path(__file__).resolve().parent.parent
LAUNCHER_SH = MCP_DIR / "photocraft-mcp-launcher.sh"
DEFAULT_TIMEOUT_SEC = float(os.environ.get("PHOTOCRAFT_SMOKE_TIMEOUT", "30"))


class StdioMcpClient:
    def __init__(self, cmd: list[str], env: dict[str, str], timeout_sec: float = DEFAULT_TIMEOUT_SEC) -> None:
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        self.timeout_sec = timeout_sec
        self._req_id = 0
        self._buf = bytearray()

    def send(self, payload: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        raw = (json.dumps(payload) + "\n").encode("utf-8")
        self.proc.stdin.write(raw)
        self.proc.stdin.flush()

    def _read_line_with_deadline(self, deadline: float) -> str:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        sel = selectors.DefaultSelector()
        sel.register(fd, selectors.EVENT_READ)
        try:
            while True:
                nl = self._buf.find(b"\n")
                if nl != -1:
                    line = bytes(self._buf[:nl])
                    del self._buf[: nl + 1]
                    return line.decode("utf-8")

                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(
                        f"Timed out after {self.timeout_sec:.1f}s waiting for MCP response"
                    )

                events = sel.select(timeout=remaining)
                if not events:
                    raise TimeoutError(
                        f"Timed out after {self.timeout_sec:.1f}s waiting for MCP response"
                    )

                chunk = os.read(fd, 4096)
                if not chunk:
                    err = self.proc.stderr.read().decode("utf-8", errors="replace") if self.proc.stderr else ""
                    raise RuntimeError(
                        f"MCP server closed stdout prematurely (rc={self.proc.poll()}). stderr:\n{err}"
                    )
                self._buf.extend(chunk)
        finally:
            sel.close()

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._req_id += 1
        req_id = self._req_id
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        deadline = time.monotonic() + self.timeout_sec
        while True:
            line = self._read_line_with_deadline(deadline).strip()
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
        if self.proc.stderr:
            return self.proc.stderr.read().decode("utf-8", errors="replace")
        return ""


def _extract_tool_text(resp: dict[str, Any]) -> str:
    content = resp.get("result", {}).get("content", [])
    return "\n".join(
        item.get("text", "") for item in content if isinstance(item, dict)
    )


def main() -> int:
    photocraft_bin = os.environ.get("PHOTOCRAFT_BIN", str(Path.home() / ".local/bin/photocraft-cli"))
    if not os.access(photocraft_bin, os.X_OK):
        print(f"FAIL: photocraft-cli not executable at {photocraft_bin}", file=sys.stderr)
        return 1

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

            for required in ("command_list", "command_run", "doc_new", "doc_inspect", "doc_open", "doc_export"):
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

            # Positive read-root control: open the valid PNG inside the allowed read root
            open_inside_resp = client.request(
                "tools/call",
                {"name": "doc_open", "arguments": {"path": str(out_png)}},
            )
            if "error" in open_inside_resp or open_inside_resp.get("result", {}).get("isError"):
                raise RuntimeError(f"Inside-root doc_open control failed: {open_inside_resp}")
            print("[PASS] positive control: inside-root doc_open succeeded on valid PNG")

            # Negative write-root sandbox test: assert explicit sandbox rejection error
            escape_path = Path(td) / "escaped.png"
            escape_resp = client.request(
                "tools/call",
                {"name": "doc_export", "arguments": {"path": str(escape_path), "format": "png"}},
            )
            escape_text = _extract_tool_text(escape_resp).lower()
            if (
                not escape_resp.get("result", {}).get("isError")
                or "automation path rejected" not in escape_text
                or escape_path.exists()
            ):
                raise RuntimeError(
                    f"SECURITY FAIL: out-of-root export was not rejected by sandbox! resp={escape_resp}"
                )
            print("[PASS] negative sandbox test: out-of-root doc_export rejected with explicit sandbox error")

            # Negative read-root sandbox test: copy identical valid PNG outside read root
            outside_png = Path(td) / "outside-valid.png"
            shutil.copy2(out_png, outside_png)
            read_escape_resp = client.request(
                "tools/call",
                {"name": "doc_open", "arguments": {"path": str(outside_png)}},
            )
            read_escape_text = _extract_tool_text(read_escape_resp).lower()
            if (
                not read_escape_resp.get("result", {}).get("isError")
                or "automation path rejected" not in read_escape_text
                or "read root" not in read_escape_text
            ):
                raise RuntimeError(
                    f"SECURITY FAIL: out-of-root doc_open on valid PNG was not rejected by read-root sandbox! resp={read_escape_resp}"
                )
            print("[PASS] negative sandbox test: out-of-root doc_open on valid PNG rejected with read-root error")

        finally:
            stderr_out = client.close()
            if stderr_out.strip():
                print(f"[INFO] server stderr ({len(stderr_out.splitlines())} lines)")

    print("ALL LIVE PHOTOCRAFT MCP SMOKE TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
