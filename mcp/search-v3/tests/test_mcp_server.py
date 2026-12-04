"""Unit and subprocess JSON-RPC 2.0 protocol tests for the `search-v3` MCP server."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

from core.models import (
    AllEnginesMatrixOutput,
    EngineMetrics,
    EngineQueryOutcome,
    PipelineOutput,
    QueryAllEnginesRecord,
    SearchResult,
)
from mcp_server.fetcher import FetchError, html_to_markdown_and_meta, validate_public_url
from mcp_server.server import SearchV3MCPServer
from mcp_server.tools import TOOL_DEFINITIONS, ToolExecutionError, dispatch_tool


class TestFetcherAndSSRFGuard(unittest.TestCase):
    def test_ssrf_blocks_private_loopback_metadata_and_bad_schemes(self) -> None:
        forbidden = [
            "http://127.0.0.1:8888/search",
            "http://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://[::1]:8080/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "file:///etc/passwd",
            "ftp://example.com/file",
        ]
        for bad_url in forbidden:
            with self.assertRaises(FetchError, msg=f"Should have blocked {bad_url}"):
                asyncio.run(validate_public_url(bad_url))

    def test_ssrf_blocks_redirect_to_loopback_h3(self) -> None:
        from mcp_server.fetcher import _curl_get

        class _FakeRedirectResp:
            status_code = 302
            headers = {"Location": "http://127.0.0.1:8787/internal"}
            url = "https://example.com/start"

            async def aclose(self) -> None:
                return None

        class _FakeSession:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            async def get(self, url, **kwargs):
                return _FakeRedirectResp()

        with patch("mcp_server.fetcher.AsyncSession", return_value=_FakeSession()):
            with self.assertRaises(FetchError):
                asyncio.run(
                    _curl_get(
                        "https://example.com/start",
                        timeout=5.0,
                        resolve_entries=["example.com:443:93.184.216.34"],
                    )
                )

    def test_curl_get_pins_validated_dns_on_initial_and_redirect_hops(self) -> None:
        from mcp_server.fetcher import CurlOpt, _curl_get

        seen_session_kwargs: list[dict[str, Any]] = []

        class _Hop1Resp:
            status_code = 302
            headers = {"Location": "https://hop2.example/final"}
            url = "https://hop1.example/start"

            async def aclose(self) -> None:
                return None

        class _Hop2Resp:
            status_code = 200
            headers = {"content-type": "text/plain"}
            url = "https://hop2.example/final"

            async def aiter_content(self):
                yield b"PINNED_OK"

        def _fake_session_ctor(**kwargs):
            seen_session_kwargs.append(kwargs)
            hop = len(seen_session_kwargs)

            class _Sess:
                async def __aenter__(self):
                    return self

                async def __aexit__(self, *args):
                    return None

                async def get(self, url, **gkwargs):
                    return _Hop1Resp() if hop == 1 else _Hop2Resp()

            return _Sess()

        def _fake_getaddrinfo(host, port, *args, **kwargs):
            ip = "93.184.216.34" if host == "hop1.example" else "93.184.216.35"
            return [(2, 1, 6, "", (ip, port))]

        with (
            patch("mcp_server.fetcher.socket.getaddrinfo", side_effect=_fake_getaddrinfo),
            patch("mcp_server.fetcher.AsyncSession", side_effect=_fake_session_ctor),
        ):
            out = asyncio.run(_curl_get("https://hop1.example/start", timeout=5.0))

        self.assertEqual(out.content, b"PINNED_OK")
        self.assertEqual(len(seen_session_kwargs), 2)
        self.assertIsNotNone(seen_session_kwargs[0].get("cookies"))
        self.assertIs(seen_session_kwargs[0]["cookies"], seen_session_kwargs[1]["cookies"])
        if CurlOpt is not None:
            self.assertEqual(
                seen_session_kwargs[0]["curl_options"],
                {
                    CurlOpt.PROXY: "",
                    CurlOpt.NOPROXY: "",
                    CurlOpt.RESOLVE: ["hop1.example:443:93.184.216.34"],
                },
            )
            self.assertEqual(
                seen_session_kwargs[1]["curl_options"],
                {
                    CurlOpt.PROXY: "",
                    CurlOpt.NOPROXY: "",
                    CurlOpt.RESOLVE: ["hop2.example:443:93.184.216.35"],
                },
            )

        # Exact byte-cap chunk must stop immediately without requesting another chunk
        async def _check_exact_cap() -> None:
            from mcp_server.fetcher import _read_bounded_body

            class _ExactCapStallResp:
                async def aiter_content(self):
                    yield b"X" * 32
                    raise AssertionError("Should not request another chunk after hitting exact max_bytes")

            got = await _read_bounded_body(_ExactCapStallResp(), max_bytes=32)
            self.assertEqual(got, b"X" * 32)

        asyncio.run(_check_exact_cap())

        # Unicode IDN hostnames must normalize to ASCII punycode for both URL and CURLOPT_RESOLVE
        from mcp_server.fetcher import validate_public_url_resolved

        idn_queries: list[str] = []

        def _fake_idn_getaddrinfo(host, port, *args, **kwargs):
            idn_queries.append(host)
            return [(2, 1, 6, "", ("93.184.216.34", port))]

        with patch("mcp_server.fetcher.socket.getaddrinfo", side_effect=_fake_idn_getaddrinfo):
            norm_url, res_entries = asyncio.run(
                validate_public_url_resolved("https://bücher.example/test")
            )
        self.assertEqual(idn_queries, ["xn--bcher-kva.example"])
        self.assertEqual(norm_url, "https://xn--bcher-kva.example/test")
        self.assertEqual(res_entries, ["xn--bcher-kva.example:443:93.184.216.34"])

    def test_bounded_body_aborts_producer_and_preserves_charset_and_h2_fallback(self) -> None:
        from mcp_server.fetcher import _curl_get, _read_bounded_body, decode_bounded_html

        # 1. Charset preservation (#6)
        self.assertEqual(
            decode_bounded_html(b"caf\xe9", "text/html; charset=windows-1252"),
            "café",
        )
        self.assertEqual(
            decode_bounded_html(b"hello", "text/html; charset=nonexistent-999"),
            "hello",
        )

        # 2. Early abort sets quit_now & cancels astream_task (#7)
        async def _check_abort() -> None:
            quit_ev = asyncio.Event()
            producer_cancelled = False

            async def _forever() -> None:
                nonlocal producer_cancelled
                try:
                    await asyncio.sleep(60)
                except asyncio.CancelledError:
                    producer_cancelled = True
                    raise

            task = asyncio.create_task(_forever())
            await asyncio.sleep(0)

            class _OversizedResp:
                def __init__(self) -> None:
                    self.quit_now = quit_ev
                    self.astream_task = task

                async def aiter_content(self):
                    yield b"A" * 50
                    yield b"B" * 50

            data = await _read_bounded_body(_OversizedResp(), max_bytes=32)
            self.assertEqual(data, b"A" * 32)
            self.assertTrue(quit_ev.is_set())
            self.assertTrue(producer_cancelled)

        asyncio.run(_check_abort())

        # 3. Mid-body HTTP/2 error falls back cleanly to HTTP/1.1 (#8)
        calls: list[Any] = []

        class _H2BodyFailResp:
            status_code = 200
            headers = {"content-type": "text/plain"}
            url = "https://example.com/page"

            async def aiter_content(self):
                yield b"partial"
                raise RuntimeError("http/2 stream error: rst_stream")

        class _H1OkResp:
            status_code = 200
            headers = {"content-type": "text/plain"}
            url = "https://example.com/page"

            async def aiter_content(self):
                yield b"CLEAN_H1_BODY"

        class _FallbackSession:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            async def get(self, url, **kwargs):
                calls.append(kwargs.get("http_version"))
                return _H2BodyFailResp() if len(calls) == 1 else _H1OkResp()

        with patch("mcp_server.fetcher.AsyncSession", return_value=_FallbackSession()):
            out = asyncio.run(
                _curl_get(
                    "https://example.com/page",
                    timeout=5.0,
                    resolve_entries=["example.com:443:93.184.216.34"],
                )
            )
        self.assertEqual(len(calls), 2)
        self.assertEqual(out.content, b"CLEAN_H1_BODY")

    def test_html_to_markdown_headings_and_links(self) -> None:
        sample_html = """
        <html>
          <head><title>Asyncio Docs</title><script>alert(1)</script></head>
          <body>
            <nav><a href="/nav">Menu</a></nav>
            <main>
              <h1>Asyncio Guide</h1>
              <p>Read the <a href="/tasks">Tasks API</a> for coroutines.</p>
              <h2>Event Loop</h2>
              <pre><code>asyncio.run(main())</code></pre>
            </main>
          </body>
        </html>
        """
        title, md, headings, links = html_to_markdown_and_meta(
            sample_html, "https://docs.python.org/3/library/asyncio.html", include_links=True
        )
        self.assertEqual(title, "Asyncio Docs")
        self.assertNotIn("alert(1)", md)
        self.assertIn("# Asyncio Guide", md)
        self.assertIn("## Event Loop", md)
        self.assertIn("asyncio.run(main())", md)
        self.assertEqual(
            headings,
            [{"level": 1, "text": "Asyncio Guide"}, {"level": 2, "text": "Event Loop"}],
        )
        self.assertIn("https://docs.python.org/tasks", links)


class TestMCPProtocolAndTools(unittest.TestCase):
    def test_subprocess_stdio_jsonrpc_handshake_and_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            env = dict(os.environ)
            env["SEARCH_V3_WORKSPACE"] = str(Path(tmpdir) / "ws")

            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "parse_dork_ast",
                        "arguments": {
                            "query": 'site:docs.python.org inurl:library "asyncio"',
                            "test_document": {
                                "title": "asyncio — Asynchronous I/O",
                                "url": "https://docs.python.org/3/library/asyncio.html",
                                "snippet": "High-level asyncio APIs",
                            },
                        },
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "fetch_url",
                        "arguments": {"url": "http://127.0.0.1:8888/"},
                    },
                },
                {"jsonrpc": "2.0", "id": 6, "method": "unknown/method"},
            ]
            stdin_payload = "\n\n" + "\n".join(json.dumps(r) for r in requests) + "\n"
            proc = subprocess.run(
                [sys.executable, "-m", "mcp_server.server"],
                input=stdin_payload,
                capture_output=True,
                text=True,
                env=env,
                timeout=15.0,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")

            # Every single line on stdout MUST be strict JSON-RPC 2.0 (zero stray logs)
            lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
            self.assertEqual(len(lines), 6, msg=f"Expected 6 responses (notification skipped), got: {lines}")
            by_id = {json.loads(ln)["id"]: json.loads(ln) for ln in lines}

            # 1. initialize
            self.assertEqual(by_id[1]["result"]["protocolVersion"], "2025-03-26")
            self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "search-v3")
            # 2. ping
            self.assertEqual(by_id[2]["result"], {})
            # 3. tools/list
            tool_names = {t["name"] for t in by_id[3]["result"]["tools"]}
            self.assertEqual(tool_names, {t["name"] for t in TOOL_DEFINITIONS})
            self.assertGreaterEqual(len(tool_names), 8)
            # 4. parse_dork_ast
            self.assertFalse(by_id[4]["result"]["isError"])
            ast_data = json.loads(by_id[4]["result"]["content"][0]["text"])
            self.assertTrue(ast_data["valid"])
            self.assertTrue(ast_data["test_evaluation"]["admitted"])
            # 5. fetch_url SSRF blocked -> isError=True
            self.assertTrue(by_id[5]["result"]["isError"])
            self.assertIn("Blocked", by_id[5]["result"]["content"][0]["text"])
            # 6. unknown method -> -32601
            self.assertEqual(by_id[6]["error"]["code"], -32601)

    def test_search_tools_mocked_and_export_links_path_traversal_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws_dir = Path(tmpdir) / "ws"
            with patch.dict(os.environ, {"SEARCH_V3_WORKSPACE": str(ws_dir)}):
                fake_res = SearchResult(
                    rank=1,
                    title="Asyncio Docs",
                    url="https://docs.python.org/3/library/asyncio.html",
                    snippet="Asyncio reference",
                    engine="yahoo_direct",
                    query="asyncio",
                )
                fake_out = PipelineOutput(
                    total_results=1,
                    unique_domains=1,
                    elapsed_seconds=0.42,
                    results=[fake_res],
                    engine_metrics=[
                        EngineMetrics(
                            engine="yahoo_direct",
                            requests=1,
                            successes=1,
                            total_results_yielded=1,
                        )
                    ],
                )
                with patch(
                    "mcp_server.tools.SearchOrchestrator.execute_stream",
                    new=AsyncMock(return_value=fake_out),
                ):
                    text_out = asyncio.run(
                        dispatch_tool(
                            "search_web_v3",
                            {"query": "site:docs.python.org asyncio", "save_links_txt": True},
                        )
                    )
                self.assertIn("https://docs.python.org/3/library/asyncio.html", text_out)
                self.assertIn("Exported links-only", text_out)

                fake_matrix = AllEnginesMatrixOutput(
                    total_queries=1,
                    engines=["yahoo_direct"],
                    elapsed_seconds=0.5,
                    total_verified_links=1,
                    records=[
                        QueryAllEnginesRecord(
                            query_id=1,
                            difficulty=10,
                            query="site:docs.python.org asyncio",
                            unique_verified_count=1,
                            per_engine={
                                "yahoo_direct": EngineQueryOutcome(
                                    engine="yahoo_direct",
                                    status="ok",
                                    raw_count=1,
                                    ast_admitted_count=1,
                                    links=[fake_res],
                                )
                            },
                            merged_links=[fake_res],
                        )
                    ],
                )
                with patch(
                    "mcp_server.tools.SearchOrchestrator.execute_all_engines_matrix",
                    new=AsyncMock(return_value=fake_matrix),
                ):
                    mat_json_str = asyncio.run(
                        dispatch_tool(
                            "search_all_engines",
                            {
                                "queries": ["site:docs.python.org asyncio"],
                                "profile": "direct",
                                "save_json": True,
                                "save_links_txt": True,
                                "response_format": "json",
                            },
                        )
                    )
                mat_data = json.loads(mat_json_str)
                self.assertEqual(mat_data["total_verified_links"], 1)
                saved_json_name = Path(mat_data["exports"]["json"]).name

                # Re-export links from saved JSON via export_links_txt tool
                exp_res = json.loads(
                    asyncio.run(dispatch_tool("export_links_txt", {"run_file": saved_json_name}))
                )
                self.assertEqual(exp_res["unique_links_count"], 1)
                self.assertTrue(Path(exp_res["links_txt_path"]).is_file())

                # Path traversal must be rejected
                with self.assertRaises(ToolExecutionError):
                    asyncio.run(dispatch_tool("export_links_txt", {"run_file": "../../etc/passwd"}))

                # Invalid engine name must be rejected
                with self.assertRaises(ToolExecutionError):
                    asyncio.run(
                        dispatch_tool(
                            "search_web_v3",
                            {"query": "test", "engines": ["nonexistent_engine"]},
                        )
                    )

                # search_status works cleanly
                with patch("mcp_server.tools.discover_local_searxng", new=AsyncMock(return_value=None)):
                    status_data = json.loads(asyncio.run(dispatch_tool("search_status", {})))
                self.assertEqual(status_data["server"], "search-v3")
                self.assertIn("direct", status_data["profiles"])

    def test_server_direct_handle_invalid_json_type(self) -> None:
        srv = SearchV3MCPServer()
        resp = asyncio.run(srv.handle_message("not-a-dict"))  # type: ignore[arg-type]
        assert resp is not None
        self.assertEqual(resp["error"]["code"], -32600)

    def test_auto_strict_ast_and_persistent_engine_health(self) -> None:
        from core.models import PipelineSettings
        from engine.orchestrator import SearchOrchestrator
        from mcp_server import tools as mcp_tools

        # Broad research queries default to relaxed recall; strict dorks auto-enable strict AST
        self.assertFalse(mcp_tools._auto_strict_ast("site:github.com claude-code skill routing", None))
        self.assertTrue(mcp_tools._auto_strict_ast("site:github.com inurl:admin filetype:sql", None))
        self.assertTrue(mcp_tools._auto_strict_ast("plain query", True))
        self.assertFalse(mcp_tools._auto_strict_ast("inurl:admin", False))

        # Informed priors + persistent health survive across fresh SearchOrchestrator instances
        mcp_tools._PERSISTENT_ENGINE_HEALTH.clear()
        settings = PipelineSettings.load(
            cli_overrides={
                "enabled_engines": ["yahoo_direct", "ddg_html"],
                "enable_tui": False,
                "enable_crawl": False,
                "enable_cache": False,
            }
        )
        orch1 = SearchOrchestrator(settings)
        mcp_tools._hydrate_registry_health(orch1.registry)
        self.assertGreater(
            orch1.registry.bandit.get_arm("ddg_html").alpha,
            orch1.registry.bandit.get_arm("yahoo_direct").alpha,
        )
        asyncio.run(orch1.registry.record_success("ddg_html", latency_ms=120.0, result_count=5))
        asyncio.run(
            orch1.registry.record_failure(
                "yahoo_direct",
                RuntimeError("boom"),
                latency_ms=500.0,
            )
        )
        mcp_tools._persist_registry_health(orch1.registry)

        orch2 = SearchOrchestrator(settings)
        mcp_tools._hydrate_registry_health(orch2.registry)
        self.assertGreater(
            orch2.registry.bandit.get_arm("ddg_html").alpha,
            orch2.registry.bandit.get_arm("yahoo_direct").alpha,
        )
        self.assertGreater(
            orch2.registry.bandit.get_arm("yahoo_direct").beta,
            orch2.registry.bandit.get_arm("ddg_html").beta,
        )
        mcp_tools._PERSISTENT_ENGINE_HEALTH.clear()

    def test_wave5_katana_scope_dot_strip_proxy_guard_and_trust_env_false(self) -> None:
        from engine.crawler import KatanaPipeline
        from mcp_server import fetcher as fetcher_mod

        # 1. allowed_domains=['.'] strips cleanly to empty instead of {''}
        pipe_dot = KatanaPipeline(binary_path=None, allowed_domains=[".", "  ..  ", ".Example.COM."])
        self.assertEqual(pipe_dot.allowed_domains, {"example.com"})

        # 2. Leading '-' flag injection raises ValueError; unsupported pool proxy scheme (socks4)
        # falls back cleanly to direct DNS-pinned schema extraction without aborting search.
        pipe_proxy = KatanaPipeline(binary_path="/bin/true", allowed_domains=["example.com"])
        with self.assertRaises(ValueError):
            asyncio.run(pipe_proxy.crawl(["https://example.com/"], proxy_url="-flag-injection"))
        pipe_pool = KatanaPipeline(
            binary_path="/bin/true",
            allowed_domains=["example.com"],
            enrich_metadata=False,
        )
        res_socks4 = asyncio.run(
            pipe_pool.crawl(["https://example.com/"], proxy_url="socks4://127.0.0.1:1080")
        )
        self.assertEqual(len(res_socks4), 1)
        self.assertEqual(res_socks4[0].source, "direct_schema")

        # 3. _curl_get must pass trust_env=False to AsyncSession so proxy env vars cannot bypass CURLOPT_RESOLVE
        captured_kwargs: dict = {}

        class _FakeResp:
            status_code = 200
            headers = {"content-type": "text/plain"}
            url = "https://example.com/"
            encoding = "utf-8"

            async def aiter_content(self):
                yield b"ok"

            async def aclose(self):
                return None

        class _FakeSession:
            def __init__(self, **kwargs):
                captured_kwargs.update(kwargs)
                self.cookies = None

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def get(self, *a, **kw):
                return _FakeResp()

        with patch.object(fetcher_mod, "AsyncSession", _FakeSession):
            resp = asyncio.run(
                fetcher_mod._curl_get(
                    "https://example.com/",
                    timeout=5.0,
                    resolve_entries=["example.com:443:93.184.216.34"],
                )
            )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.content, b"ok")
        self.assertIs(captured_kwargs.get("trust_env"), False)
        curl_opts = captured_kwargs.get("curl_options") or {}
        if fetcher_mod.CurlOpt is not None:
            self.assertEqual(curl_opts.get(fetcher_mod.CurlOpt.PROXY), "")
            self.assertEqual(curl_opts.get(fetcher_mod.CurlOpt.NOPROXY), "")

    def test_wave5_katana_preserves_ipv6_brackets_in_scope_regex(self):
        from engine.crawler import KatanaPipeline
        import mcp_server.fetcher as fetcher_mod

        captured_cmd: list[str] = []

        class _FakeProc:
            returncode = 0
            stdin = None
            stdout = None

            async def wait(self):
                return 0

        async def _fake_exec(*cmd, **kwargs):
            captured_cmd.extend(str(c) for c in cmd)
            return _FakeProc()

        async def _fake_validate(url: str):
            return url, ["2606:4700:4700::1111"]

        crawler = KatanaPipeline(
            allowed_domains=["2606:4700:4700::1111"],
            binary_path="/usr/bin/true",
            enrich_metadata=False,
        )
        with (
            patch.dict(os.environ, {"SEARCH_V3_ALLOW_KATANA_BINARY": "1"}),
            patch.object(fetcher_mod, "validate_public_url_resolved", _fake_validate),
            patch("asyncio.create_subprocess_exec", _fake_exec),
        ):
            asyncio.run(crawler.crawl(["https://[2606:4700:4700::1111]/"]))

        cs_values = [
            captured_cmd[i + 1]
            for i in range(len(captured_cmd) - 1)
            if captured_cmd[i] == "-cs"
        ]
        self.assertEqual(len(cs_values), 1)
        self.assertIn(r"\[2606:4700:4700::1111\]", cs_values[0])

    def test_wave5_katana_early_stdin_broken_pipe_does_not_abort(self):
        from engine.crawler import KatanaPipeline
        import mcp_server.fetcher as fetcher_mod

        class _BrokenStdin:
            closed = False

            def write(self, data):
                return None

            async def drain(self):
                raise BrokenPipeError("katana exited early")

            def close(self):
                self.closed = True

        fake_stdin = _BrokenStdin()

        class _FakeProc:
            returncode = 1
            stdin = fake_stdin
            stdout = None

            async def wait(self):
                return 1

        async def _fake_exec(*cmd, **kwargs):
            return _FakeProc()

        async def _fake_validate(url: str):
            return url, ["93.184.216.34"]

        crawler = KatanaPipeline(
            allowed_domains=["example.com"],
            binary_path="/usr/bin/true",
            enrich_metadata=False,
        )
        with (
            patch.dict(os.environ, {"SEARCH_V3_ALLOW_KATANA_BINARY": "1"}),
            patch.object(fetcher_mod, "validate_public_url_resolved", _fake_validate),
            patch("asyncio.create_subprocess_exec", _fake_exec),
        ):
            out = asyncio.run(crawler.crawl(["https://example.com/"]))
        self.assertEqual(out, [])
        self.assertTrue(fake_stdin.closed)


if __name__ == "__main__":
    unittest.main()
