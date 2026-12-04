"""Tier 4 Katana deep crawler and HTML structural schema extractor."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from curl_cffi.requests import AsyncSession
from lxml import html as lxml_html

from core.constants import AUTH_FIELD_HINTS
from core.models import CrawlResult, FormInputField, FormMetadata, PageMetadata

logger = logging.getLogger("hybrid_search.v3.crawler")


class StructuralSchemaExtractor:
    """
    Extracts structured web page schemas from raw HTML:
      - Forms: action endpoints, HTTP methods (GET/POST), input tags, and auth field flags.
      - Metadata: OpenGraph (`og:*`) properties, canonical links, and static asset endpoints.
    """

    @staticmethod
    def extract_from_html(
        base_url: str,
        raw_html: str,
    ) -> tuple[list[FormMetadata], PageMetadata]:
        if not raw_html.strip():
            return [], PageMetadata()

        try:
            tree = lxml_html.fromstring(raw_html)
        except Exception:
            return [], PageMetadata()

        forms: list[FormMetadata] = []
        for form_el in tree.cssselect("form"):
            raw_action = str(form_el.get("action") or "").strip()
            resolved_action = urljoin(base_url, raw_action) if raw_action else base_url
            method = str(form_el.get("method") or "GET").strip().upper()
            if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                method = "GET"

            inputs: list[FormInputField] = []
            has_auth = False
            for control in form_el.cssselect("input, select, textarea"):
                name = str(control.get("name") or control.get("id") or "").strip()
                input_type = str(
                    control.get("type")
                    or (control.tag if isinstance(control.tag, str) else "text")
                ).strip().lower()
                required = control.get("required") is not None

                if input_type == "password" or any(
                    hint in name.lower() for hint in AUTH_FIELD_HINTS
                ):
                    has_auth = True

                inputs.append(
                    FormInputField(
                        name=name,
                        input_type=input_type,
                        required=required,
                    )
                )

            forms.append(
                FormMetadata(
                    action=resolved_action,
                    method=method,
                    inputs=inputs,
                    has_auth_fields=has_auth,
                )
            )

        canonical_url: str | None = None
        canonical_nodes = tree.cssselect('link[rel="canonical"][href]')
        if canonical_nodes:
            href = str(canonical_nodes[0].get("href") or "").strip()
            if href:
                canonical_url = urljoin(base_url, href)

        open_graph: dict[str, str] = {}
        for meta_el in tree.cssselect('meta[property^="og:"], meta[name^="og:"]'):
            prop = str(meta_el.get("property") or meta_el.get("name") or "").strip()
            content = str(meta_el.get("content") or "").strip()
            if prop and content:
                open_graph[prop] = content

        assets_seen: set[str] = set()
        asset_endpoints: list[str] = []
        for css_sel, attr in (
            ("script[src]", "src"),
            ('link[rel="stylesheet"][href]', "href"),
            ("img[src]", "src"),
        ):
            for el in tree.cssselect(css_sel):
                raw_ref = str(el.get(attr) or "").strip()
                if not raw_ref or raw_ref.startswith("data:"):
                    continue
                resolved = urljoin(base_url, raw_ref)
                if resolved not in assets_seen:
                    assets_seen.add(resolved)
                    asset_endpoints.append(resolved)

        metadata = PageMetadata(
            canonical_url=canonical_url,
            open_graph=open_graph,
            asset_endpoints=asset_endpoints,
        )
        return forms, metadata

    @staticmethod
    def parse_katana_forms(
        base_url: str,
        raw_forms: Sequence[Any],
    ) -> list[FormMetadata]:
        parsed_forms: list[FormMetadata] = []
        for item in raw_forms:
            if not isinstance(item, dict):
                continue
            action_raw = str(item.get("action") or "")
            action = urljoin(base_url, action_raw) if action_raw else base_url
            method = str(item.get("method") or "GET").upper()

            inputs: list[FormInputField] = []
            has_auth = False
            raw_params = item.get("parameters") or item.get("inputs") or []
            if isinstance(raw_params, list):
                for param in raw_params:
                    if isinstance(param, dict):
                        name = str(param.get("name") or "")
                        input_type = str(param.get("type") or "text").lower()
                    else:
                        name = str(param)
                        input_type = "text"
                    if input_type == "password" or any(
                        hint in name.lower() for hint in AUTH_FIELD_HINTS
                    ):
                        has_auth = True
                    inputs.append(FormInputField(name=name, input_type=input_type))

            parsed_forms.append(
                FormMetadata(
                    action=action,
                    method=method,
                    inputs=inputs,
                    has_auth_fields=has_auth,
                )
            )
        return parsed_forms


class KatanaPipeline:
    """
    Tier 4 Site-Mapping & Structural Schema Pipeline:
      - Executes ProjectDiscovery's `katana` safely via `create_subprocess_exec`
      - Falls back cleanly to direct HTML schema extraction when `katana` is absent.
    """

    def __init__(
        self,
        binary_path: str | None = None,
        depth: int = 2,
        rate_limit_rps: int = 10,
        concurrency: int = 5,
        timeout_seconds: int = 90,
        allowed_domains: Sequence[str] | None = None,
        enrich_metadata: bool = True,
    ) -> None:
        self.binary_path = binary_path or shutil.which("katana")
        self.depth = depth
        self.rate_limit_rps = rate_limit_rps
        self.concurrency = concurrency
        self.timeout_seconds = timeout_seconds
        self.enrich_metadata = enrich_metadata
        self.allowed_domains = {
            cleaned
            for d in (allowed_domains or [])
            if (cleaned := d.strip().lower().strip("."))
        }

    def _filter_in_scope(self, urls: Iterable[str]) -> list[str]:
        seen: set[str] = set()
        scoped: list[str] = []
        for url in urls:
            parsed = urlparse(url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                continue
            host = parsed.hostname.lower()
            if self.allowed_domains and not any(
                host == allowed or host.endswith(f".{allowed}")
                for allowed in self.allowed_domains
            ):
                continue
            if url not in seen:
                seen.add(url)
                scoped.append(url)
        return scoped

    async def _enrich_page_schema(
        self,
        record: CrawlResult,
        proxy_url: str | None,
        sem: asyncio.Semaphore,
    ) -> None:
        if record.metadata.canonical_url or record.metadata.open_graph or record.forms:
            return
        from mcp_server.fetcher import (  # noqa: PLC0415
            CurlOpt,
            MAX_DOWNLOAD_BYTES,
            _abort_response,
            _read_bounded_body,
            decode_bounded_html,
            validate_public_url_resolved,
        )

        async with sem:
            deadline = asyncio.get_running_loop().time() + 10.0
            try:
                rem_dns = max(0.2, deadline - asyncio.get_running_loop().time())
                safe_url, resolve_entries = await asyncio.wait_for(
                    validate_public_url_resolved(record.endpoint),
                    timeout=rem_dns,
                )
                effective_proxy = proxy_url
                if effective_proxy:
                    p_scheme = urlparse(effective_proxy).scheme.lower()
                    if p_scheme == "socks5h":
                        # Force client-side resolution so CURLOPT_RESOLVE pins the IP sent to the SOCKS proxy.
                        effective_proxy = "socks5://" + effective_proxy[len("socks5h://") :]
                    elif p_scheme == "socks4a":
                        effective_proxy = "socks4://" + effective_proxy[len("socks4a://") :]
                    elif p_scheme not in ("socks5", "socks4") and resolve_entries:
                        # HTTP/HTTPS proxies resolve hostnames remotely on CONNECT; fail closed on
                        # hostname targets unless the operator explicitly attests an SSRF-safe proxy.
                        if os.environ.get("SEARCH_V3_TRUSTED_SSRF_SAFE_PROXY") != "1":
                            logger.warning(
                                "[tier-4:katana] Skipping proxied schema enrichment for %s: "
                                "hostname-resolving proxy cannot enforce pinned DNS.",
                                safe_url,
                            )
                            return

                proxies = (
                    {"http": effective_proxy, "https": effective_proxy}
                    if effective_proxy
                    else None
                )
                session_kwargs: dict[str, Any] = {
                    "impersonate": "chrome",
                    "proxies": proxies,
                    "timeout": 10.0,
                    "allow_redirects": False,
                    "trust_env": False,
                }
                curl_opts: dict[Any, Any] = {}
                if not effective_proxy:
                    if CurlOpt is None:
                        return
                    # Explicit empty CURLOPT_PROXY + CURLOPT_NOPROXY disables libcurl env proxies
                    # even on curl-cffi versions predating upstream PR #867 where trust_env=False was ignored.
                    curl_opts[CurlOpt.PROXY] = ""
                    curl_opts[CurlOpt.NOPROXY] = ""
                if resolve_entries:
                    if CurlOpt is None:
                        return
                    curl_opts[CurlOpt.RESOLVE] = resolve_entries
                if curl_opts:
                    session_kwargs["curl_options"] = curl_opts
                async with AsyncSession(**session_kwargs) as session:
                    rem = max(0.2, deadline - asyncio.get_running_loop().time())
                    resp = await asyncio.wait_for(session.get(safe_url, stream=True), timeout=rem)
                    if resp.status_code != 200:
                        await _abort_response(resp)
                        return
                    raw_ct = str(resp.headers.get("content-type", ""))
                    if "html" not in raw_ct.lower():
                        await _abort_response(resp)
                        return
                    raw_bytes = await _read_bounded_body(resp, MAX_DOWNLOAD_BYTES, deadline=deadline)
                    html_text = decode_bounded_html(
                        raw_bytes,
                        raw_ct,
                        getattr(resp, "encoding", None),
                    )
                    forms, metadata = StructuralSchemaExtractor.extract_from_html(
                        str(resp.url or safe_url), html_text
                    )
                    if forms:
                        record.forms = forms
                    record.metadata = metadata
                    if record.status_code is None:
                        record.status_code = resp.status_code
            except Exception:
                return

    async def crawl(
        self,
        seed_urls: Sequence[str],
        proxy_url: str | None = None,
    ) -> list[CrawlResult]:
        scoped_urls = self._filter_in_scope(seed_urls)
        if not scoped_urls:
            return []

        records: list[CrawlResult] = []
        # External Katana binary is disabled by default because it performs its own outbound DNS/HTTP.
        # Operators enabling SEARCH_V3_ALLOW_KATANA_BINARY=1 MUST enforce network-level egress controls
        # (firewall, dedicated netns, or public-IP-pinning proxy) blocking private/loopback/link-local ranges.
        allow_katana_bin = os.environ.get("SEARCH_V3_ALLOW_KATANA_BINARY") == "1"
        use_katana = bool(self.binary_path and allow_katana_bin)
        clean_proxy: str | None = None
        if proxy_url:
            cand_proxy = proxy_url.strip()
            p_parsed = urlparse(cand_proxy)
            if cand_proxy.startswith("-"):
                raise ValueError(f"Unsafe proxy_url starting with '-': {proxy_url!r}")
            if p_parsed.scheme.lower() in ("http", "https", "socks5", "socks5h"):
                clean_proxy = cand_proxy
            elif use_katana:
                # Pool may supply socks4/socks4a which Katana cannot safely consume; fall back
                # to direct DNS-pinned schema extraction without aborting search results.
                logger.warning(
                    "[tier-4:katana] Unsupported proxy scheme '%s' for Katana; falling back to direct DNS-pinned schema extraction.",
                    p_parsed.scheme,
                )
                use_katana = False

        if use_katana and self.binary_path:
            from mcp_server.fetcher import (  # noqa: PLC0415
                FetchError,
                validate_public_url_resolved,
            )

            # Pre-validate every seed URL against public IPs before invoking external katana,
            # and restrict Katana strictly to validated exact hostnames (no wildcard subdomains).
            verified_seeds: list[str] = []
            exact_hosts: set[str] = set()
            for seed in scoped_urls:
                try:
                    safe_seed, _ = await asyncio.wait_for(
                        validate_public_url_resolved(seed),
                        timeout=3.0,
                    )
                    verified_seeds.append(safe_seed)
                    sh = (urlparse(safe_seed).hostname or "").strip().lower().strip(".")
                    if sh:
                        exact_hosts.add(sh)
                except (FetchError, asyncio.TimeoutError) as exc:
                    logger.debug("[tier-4:katana] Skipping unverified seed %s: %s", seed, exc)

            if not verified_seeds:
                return []

            cmd: list[str] = [
                self.binary_path,
                "-silent",
                "-jsonl",
                "-tlsi",
                "-jc",
                "-fx",
                "-dr",
                "-d",
                str(self.depth),
                "-rl",
                str(self.rate_limit_rps),
                "-c",
                str(self.concurrency),
            ]
            for host_exact in sorted(exact_hosts):
                bracketed = f"[{host_exact}]" if ":" in host_exact else host_exact
                escaped = re.escape(bracketed)
                cmd.extend(["-cs", rf"^https?://{escaped}(:[0-9]+)?(/|$)"])
            if clean_proxy:
                cmd.extend(["-proxy", clean_proxy])

            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdin_payload = ("\n".join(verified_seeds) + "\n").encode("utf-8")
            max_stdout_bytes = 10 * 1024 * 1024
            chunks: list[bytes] = []
            total_out = 0

            async def _run_bounded() -> bytes:
                nonlocal total_out
                if proc.stdin is not None:
                    try:
                        proc.stdin.write(stdin_payload)
                        await proc.stdin.drain()
                    except (BrokenPipeError, ConnectionResetError):
                        logger.debug("[tier-4:katana] subprocess closed stdin before drain completed.")
                    finally:
                        proc.stdin.close()
                if proc.stdout is not None:
                    while True:
                        chunk = await proc.stdout.read(65536)
                        if not chunk:
                            break
                        if total_out + len(chunk) > max_stdout_bytes:
                            rem = max_stdout_bytes - total_out
                            if rem > 0:
                                chunks.append(chunk[:rem])
                            proc.kill()
                            break
                        chunks.append(chunk)
                        total_out += len(chunk)
                await proc.wait()
                return b"".join(chunks)

            try:
                stdout_bytes = await asyncio.wait_for(
                    _run_bounded(),
                    timeout=self.timeout_seconds,
                )
            except asyncio.TimeoutError:
                stdout_bytes = b""
            finally:
                if proc.returncode is None:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                    await proc.wait()

            max_validated_records = 200
            host_validation_cache: dict[tuple[str, str, int], bool] = {}
            val_deadline = asyncio.get_running_loop().time() + min(15.0, float(self.timeout_seconds))

            for raw_line in stdout_bytes.decode("utf-8", errors="replace").splitlines():
                if len(records) >= max_validated_records:
                    break
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(obj, dict):
                    continue

                req_obj = obj.get("request") if isinstance(obj.get("request"), dict) else {}
                resp_obj = (
                    obj.get("response") if isinstance(obj.get("response"), dict) else {}
                )
                endpoint = str(req_obj.get("endpoint") or obj.get("endpoint") or "")
                if not endpoint:
                    continue
                if not self._filter_in_scope([endpoint]):
                    continue
                ep_parsed = urlparse(endpoint)
                ep_host = (ep_parsed.hostname or "").strip().lower().strip(".")
                if ep_host not in exact_hosts:
                    continue
                ep_port = ep_parsed.port or (443 if ep_parsed.scheme == "https" else 80)
                cache_key = (ep_parsed.scheme.lower(), ep_host, ep_port)
                allowed = host_validation_cache.get(cache_key)
                if allowed is None:
                    rem_val = val_deadline - asyncio.get_running_loop().time()
                    if rem_val <= 0:
                        break
                    try:
                        await asyncio.wait_for(
                            validate_public_url_resolved(endpoint),
                            timeout=min(3.0, rem_val),
                        )
                        allowed = True
                    except (FetchError, asyncio.TimeoutError) as exc:
                        logger.debug("[tier-4:katana] Dropping blocked endpoint %s: %s", endpoint, exc)
                        allowed = False
                    host_validation_cache[cache_key] = allowed
                if not allowed:
                    continue

                raw_body = str(resp_obj.get("body") or "")
                raw_forms = resp_obj.get("forms") or obj.get("forms") or []
                forms = (
                    StructuralSchemaExtractor.parse_katana_forms(endpoint, raw_forms)
                    if isinstance(raw_forms, list)
                    else []
                )
                metadata = PageMetadata()
                if raw_body:
                    html_forms, metadata = StructuralSchemaExtractor.extract_from_html(
                        endpoint, raw_body
                    )
                    if not forms:
                        forms = html_forms

                status_raw = resp_obj.get("status_code")
                status_code = int(status_raw) if isinstance(status_raw, int) else None

                records.append(
                    CrawlResult(
                        endpoint=endpoint,
                        source=str(req_obj.get("source") or "katana"),
                        method=str(req_obj.get("method") or "GET").upper(),
                        status_code=status_code,
                        forms=forms,
                        metadata=metadata,
                    )
                )
        else:
            logger.warning(
                "[tier-4:katana] Binary not in PATH; performing direct schema extraction on seeds."
            )
            for seed in scoped_urls:
                records.append(CrawlResult(endpoint=seed, source="direct_schema"))

        if self.enrich_metadata and records:
            sem = asyncio.Semaphore(max(1, self.concurrency))
            await asyncio.gather(
                *(self._enrich_page_schema(rec, proxy_url, sem) for rec in records[:50])
            )

        return records

    @staticmethod
    def export_results(results: Sequence[CrawlResult], output_path: Path) -> None:
        if output_path.suffix.lower() == ".jsonl":
            lines = [item.model_dump_json() for item in results]
            output_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        else:
            payload = [item.model_dump() for item in results]
            output_path.write_text(
                json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
