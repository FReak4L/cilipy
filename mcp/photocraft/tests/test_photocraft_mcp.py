"""Deterministic unit tests for the Photocraft MCP integration layer.

Runs with Python's stdlib `unittest` (zero external dependencies) so both local
hosts and GitHub Actions CI can verify launcher security, config sync atomicity,
and installer dry-run behavior without downloading the 190 MB release archive.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

MCP_DIR = Path(__file__).resolve().parent.parent
INSTALL_SH = MCP_DIR / "install.sh"
LAUNCHER_SH = MCP_DIR / "photocraft-mcp-launcher.sh"
EXAMPLE_JSON = MCP_DIR / "mcp_entry.example.json"

sys.path.insert(0, str(MCP_DIR))
import sync_mcp_config  # noqa: E402


class TestBashSyntaxAndInstaller(unittest.TestCase):
    def test_bash_syntax_valid(self) -> None:
        for script in (INSTALL_SH, LAUNCHER_SH):
            res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"{script} syntax error: {res.stderr}")

    def test_install_dry_run_x86_64(self) -> None:
        env = os.environ.copy()
        env["PHOTOCRAFT_ARCH"] = "x86_64"
        res = subprocess.run(
            ["bash", str(INSTALL_SH), "--dry-run", "--version", "0.24.1", "--install-dir", "/tmp/test-bin"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        kv = dict(line.split("=", 1) for line in res.stdout.strip().splitlines() if "=" in line)
        self.assertEqual(kv["version"], "0.24.1")
        self.assertEqual(kv["arch"], "x86_64")
        self.assertEqual(kv["asset"], "photocraft-0.24.1-linux-x86_64.tar.gz")
        self.assertEqual(kv["signing_fpr"], "2B76741B414AAD6CD33E631213A005C0B9D7C3ED")
        self.assertEqual(kv["target_bin"], "/tmp/test-bin/photocraft-cli")

    def test_install_rejects_bad_version_and_format(self) -> None:
        res_ver = subprocess.run(
            ["bash", str(INSTALL_SH), "--dry-run", "--version", "0.24.1;rm -rf /"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_ver.returncode, 2)

        res_fmt = subprocess.run(
            ["bash", str(INSTALL_SH), "--dry-run", "--format", "rpm"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_fmt.returncode, 2)


class TestLauncherSandbox(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="photocraft-launcher-test.")
        self.tmp_path = Path(self.tmp.name)
        self.workspace = self.tmp_path / "workspace"
        self.extra = self.tmp_path / "extra-read"
        self.workspace.mkdir()
        self.extra.mkdir()

        # Stub binary that prints its argv as JSON (mimicking clean stdio handoff).
        self.stub_bin = self.tmp_path / "photocraft-cli"
        self.stub_bin.write_text(
            "#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps(sys.argv[1:]))\n",
            encoding="utf-8",
        )
        self.stub_bin.chmod(0o755)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run_launcher(self, extra_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.update(
            {
                "PHOTOCRAFT_BIN": str(self.stub_bin),
                "PHOTOCRAFT_READ_ROOT": str(self.workspace),
                "PHOTOCRAFT_WRITE_ROOT": str(self.workspace),
                "PHOTOCRAFT_EXTRA_READ_ROOTS": "",
            }
        )
        env.update(extra_env)
        return subprocess.run(["bash", str(LAUNCHER_SH)], env=env, capture_output=True, text=True, check=False)

    def test_happy_path_flags_and_clean_stdout(self) -> None:
        res = self._run_launcher({})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stderr, "")
        argv = json.loads(res.stdout)
        ws_real = str(self.workspace.resolve())
        self.assertEqual(
            argv,
            [
                "mcp",
                "--headless",
                "--no-gpu",
                "--automation-read-root",
                ws_real,
                "--automation-write-root",
                ws_real,
            ],
        )

    def test_extra_read_roots_deduplicated_and_single_write_root(self) -> None:
        res = self._run_launcher(
            {"PHOTOCRAFT_EXTRA_READ_ROOTS": f"{self.workspace}:{self.extra}"}
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        argv = json.loads(res.stdout)
        self.assertEqual(argv.count("--automation-write-root"), 1)
        self.assertEqual(argv.count("--automation-read-root"), 2)
        self.assertIn(str(self.extra.resolve()), argv)

    def test_rejects_unsafe_roots(self) -> None:
        unsafe_dirs = ["/", "/etc", "/var"]
        cred_dir = self.tmp_path / ".ssh"
        cred_dir.mkdir()
        unsafe_dirs.append(str(cred_dir))

        for bad in unsafe_dirs:
            res = self._run_launcher({"PHOTOCRAFT_READ_ROOT": bad})
            self.assertEqual(res.returncode, 2, f"Expected exit 2 for READ_ROOT={bad}")
            self.assertEqual(res.stdout, "", "Errors must never pollute stdout")

            res_w = self._run_launcher({"PHOTOCRAFT_WRITE_ROOT": bad})
            self.assertEqual(res_w.returncode, 2, f"Expected exit 2 for WRITE_ROOT={bad}")
            self.assertEqual(res_w.stdout, "")

    def test_rejects_symlink_escape_to_etc(self) -> None:
        escape = self.tmp_path / "innocent-link"
        escape.symlink_to("/etc")
        res = self._run_launcher({"PHOTOCRAFT_READ_ROOT": str(escape)})
        self.assertEqual(res.returncode, 2)
        self.assertEqual(res.stdout, "")

    def test_rejects_missing_binary_and_missing_dir(self) -> None:
        res_bin = self._run_launcher({"PHOTOCRAFT_BIN": str(self.tmp_path / "does-not-exist")})
        self.assertEqual(res_bin.returncode, 127)
        self.assertEqual(res_bin.stdout, "")

        res_dir = self._run_launcher({"PHOTOCRAFT_WRITE_ROOT": str(self.tmp_path / "missing-dir")})
        self.assertEqual(res_dir.returncode, 2)
        self.assertEqual(res_dir.stdout, "")


class TestSyncMcpConfig(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="photocraft-sync-test.")
        self.tmp_path = Path(self.tmp.name)
        self.cfg_path = self.tmp_path / "mcp_config.json"
        self.backup_dir = self.tmp_path / "backups"
        self.cfg_path.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "existing-server": {"command": "/usr/bin/true"},
                    }
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        self.cfg_path.chmod(0o600)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_add_idempotent_preserve_mode_and_remove(self) -> None:
        entry = sync_mcp_config.build_server_entry(
            launcher="/opt/launcher.sh",
            binary="/opt/photocraft-cli",
            read_root="/tmp/ws",
            write_root="/tmp/ws",
        )
        # First update
        status1 = sync_mcp_config.update_config_file(
            self.cfg_path, entry, backup_dir=self.backup_dir
        )
        self.assertEqual(status1, "updated")
        self.assertEqual(stat.S_IMODE(self.cfg_path.stat().st_mode), 0o600)

        backups = list(self.backup_dir.glob("*.bak"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(stat.S_IMODE(backups[0].stat().st_mode), 0o600)

        data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        self.assertIn("existing-server", data["mcpServers"])
        self.assertEqual(data["mcpServers"]["photocraft"], entry)

        # Second update is idempotent
        status2 = sync_mcp_config.update_config_file(self.cfg_path, entry)
        self.assertEqual(status2, "unchanged")

        # Removal restores exact server set
        status3 = sync_mcp_config.update_config_file(self.cfg_path, None, remove=True)
        self.assertEqual(status3, "removed")
        data_after = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        self.assertNotIn("photocraft", data_after["mcpServers"])
        self.assertIn("existing-server", data_after["mcpServers"])

    def test_explicit_config_symlink_updates_target_not_link(self) -> None:
        link_path = self.tmp_path / "mcp_link.json"
        link_path.symlink_to(self.cfg_path)
        entry = sync_mcp_config.build_server_entry(
            launcher="/opt/launcher.sh",
            binary="/opt/photocraft-cli",
            read_root="/tmp/ws",
            write_root="/tmp/ws",
        )
        status = sync_mcp_config.update_config_file(link_path, entry)
        self.assertEqual(status, "updated")
        self.assertTrue(link_path.is_symlink(), "Symlink must not be replaced by a regular file")
        self.assertEqual(link_path.resolve(), self.cfg_path.resolve())
        target_data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        self.assertEqual(target_data["mcpServers"]["photocraft"], entry)

    def test_two_phase_validation_aborts_before_writing_any_file(self) -> None:
        bad_cfg = self.tmp_path / "broken.json"
        bad_cfg.write_text("{invalid json", encoding="utf-8")
        before = self.cfg_path.read_text(encoding="utf-8")
        with self.assertRaises(json.JSONDecodeError):
            sync_mcp_config.main(
                [
                    "--config",
                    str(self.cfg_path),
                    "--config",
                    str(bad_cfg),
                    "--launcher",
                    "/opt/launcher.sh",
                ]
            )
        self.assertEqual(self.cfg_path.read_text(encoding="utf-8"), before)

    def test_gpg_validsig_awk_binding_in_installer(self) -> None:
        install_src = INSTALL_SH.read_text(encoding="utf-8")
        self.assertIn("--status-fd 3", install_src)
        self.assertIn("VALIDSIG", install_src)
        awk_prog = '$1=="[GNUPG:]" && $2=="VALIDSIG" { print (NF >= 12 && $12 != "" ? $12 : $3); exit }'
        pinned = "2B76741B414AAD6CD33E631213A005C0B9D7C3ED"
        subkey_line = (
            f"[GNUPG:] VALIDSIG 568DC1F68F8FAECC797F3C7B006DAF6BB0EF334E "
            f"2026-12-06 1764984151 0 4 0 22 8 00 {pinned}\n"
        )
        rogue_line = (
            "[GNUPG:] VALIDSIG AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "
            "2026-12-06 1764984151 0 4 0 22 8 00 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n"
        )
        res_ok = subprocess.run(["awk", awk_prog], input=subkey_line, capture_output=True, text=True, check=True)
        self.assertEqual(res_ok.stdout.strip(), pinned)
        res_rogue = subprocess.run(["awk", awk_prog], input=rogue_line, capture_output=True, text=True, check=True)
        self.assertNotEqual(res_rogue.stdout.strip(), pinned)

    def test_example_json_schema(self) -> None:
        payload = json.loads(EXAMPLE_JSON.read_text(encoding="utf-8"))
        self.assertIn("mcpServers", payload)
        pc = payload["mcpServers"]["photocraft"]
        self.assertIn("command", pc)
        self.assertIn("PHOTOCRAFT_BIN", pc["env"])
        self.assertIn("PHOTOCRAFT_READ_ROOT", pc["env"])
        self.assertIn("PHOTOCRAFT_WRITE_ROOT", pc["env"])


if __name__ == "__main__":
    unittest.main()
