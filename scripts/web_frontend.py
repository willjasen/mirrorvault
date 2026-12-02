#!/usr/bin/env python3
"""Loopback-only browser interface for the KeePass/Vaultwarden CLI."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import hmac
import http.client
import json
import os
import secrets
import subprocess
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


MAX_REQUEST_BYTES = 64 * 1024
REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
CLI_PATH = Path(
    os.environ.get(
        "MIRRORVAULT_CLI",
        str(REPOSITORY_ROOT / "scripts" / "mirror_keepass_to_vaultwarden"),
    )
)
SUMMARY_FIELDS = {
    "count": "Items",
    "with_attachments": "Items with attachments",
    "with_history": "Items with history",
    "with_otp": "Items with OTP",
    "with_passkeys": "Items with passkeys",
    "folders": "Folders",
    "collections": "Collections",
    "items": "Items",
    "items_with_attachments": "Items with attachments",
    "attachments": "Attachments",
    "logins": "Logins",
    "secure_notes": "Secure notes",
    "cards": "Cards",
    "identities": "Identities",
    "other": "Other items",
}

PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Mirrorvault local interface</title>
  <style>
    :root { color-scheme: light dark; font: 16px system-ui, sans-serif; }
    body { max-width: 760px; margin: 2rem auto; padding: 0 1rem; }
    h1 { font-size: 1.7rem; }
    form { display: grid; gap: .85rem; }
    label { display: grid; gap: .3rem; }
    input, select, button { box-sizing: border-box; font: inherit; padding: .55rem; }
    input[type=checkbox] { width: auto; }
    .notice { border-left: 4px solid #d29922; padding: .6rem 1rem; }
    .url-status { display: block; min-height: 1.2em; }
    .url-status[data-state="connected"] { color: #1a7f37; }
    .url-status[data-state="error"] { color: #cf222e; }
    @media (prefers-color-scheme: dark) {
      .url-status[data-state="connected"] { color: #3fb950; }
      .url-status[data-state="error"] { color: #ff7b72; }
    }
    #result { white-space: pre-wrap; overflow-wrap: anywhere; }
    button { justify-self: start; }
    [role=tablist] { display: flex; gap: .25rem; border-bottom: 1px solid; margin: 1rem 0; }
    [role=tab] { border: 0; border-bottom: 3px solid transparent; background: transparent; color: inherit; cursor: pointer; }
    [role=tab][aria-selected=true] { border-bottom-color: #0969da; font-weight: bold; }
    [role=tab]:focus-visible { outline: 2px solid #0969da; outline-offset: -2px; }
    [hidden] { display: none !important; }
  </style>
</head>
<body>
  <h1>Mirrorvault</h1>
  <p class="notice">This interface is local to this computer. Values entered here are held in memory for the run and are not saved as a config file or in browser storage.</p>
  <div role="tablist" aria-label="Mirrorvault sections">
    <button type="button" role="tab" id="workflow-tab" aria-controls="workflow-panel" aria-selected="true">Workflow</button>
    <button type="button" role="tab" id="technical-tab" aria-controls="technical-panel" aria-selected="false" tabindex="-1">Technical details</button>
  </div>
  <section id="workflow-panel" role="tabpanel" aria-labelledby="workflow-tab">
  <form id="run-form">
    <label>Workflow
      <select name="mode" id="mode">
        <option value="keepass_to_vaultwarden">KeePass to Vaultwarden</option>
        <option value="vaultwarden_to_keepass">Vaultwarden to KeePass backup</option>
      </select>
    </label>
    <label>Operation
      <select name="operation" id="operation"></select>
    </label>
    <label id="source-field">KeePass database path
      <input name="keepass_path" autocomplete="off" spellcheck="false">
    </label>
    <label id="backup-field" hidden>Backup KeePass database path (optional)
      <input name="keepass_backup_path" autocomplete="off" spellcheck="false">
    </label>
    <label>KeePass database password
      <input name="keepass_password" type="password" autocomplete="new-password">
    </label>
    <label id="key-field">KeePass key file path (optional)
      <input name="keepass_key_file" autocomplete="off" spellcheck="false">
    </label>
    <label>Vaultwarden HTTPS URL
      <input
        name="vaultwarden_url"
        id="vaultwarden-url"
        type="url"
        autocomplete="url"
        spellcheck="false"
        placeholder="https://vault.example.com">
    </label>
    <output
      id="vaultwarden-url-status"
      class="url-status"
      role="status"
      aria-live="polite"
      aria-atomic="true"></output>
    <label>Organization name (optional)
      <input name="vaultwarden_organization_name" autocomplete="off">
    </label>
    <label>Organization ID (optional)
      <input name="vaultwarden_organization_id" autocomplete="off" spellcheck="false">
    </label>
    <label>Vaultwarden master password (optional; otherwise use an unlocked Bitwarden CLI session)
      <input name="vaultwarden_master_password" type="password" autocomplete="new-password">
    </label>
    <button type="submit">Run</button>
  </form>
  <h2>Run status</h2>
  <p id="result" aria-live="polite">No run started.</p>
  </section>
  <section id="technical-panel" role="tabpanel" aria-labelledby="technical-tab" tabindex="0" hidden>
    <h2>Technical details</h2>
    <h3>Architecture</h3>
    <p>A local Python web server runs the Rust mirrorvault CLI. The interface passes run configuration to the CLI over standard input; passwords are not passed as command-line arguments. Vaultwarden operations use the Bitwarden CLI and a per-run or existing session.</p>
    <h3>Workflows and limitations</h3>
    <p>KeePass inspection runs locally without contacting Vaultwarden. Imports and attachment/history uploads are separate operations. KeePass history is preserved as an attachment, not as native Vaultwarden history. Live KeePass imports refuse passkeys because the import route cannot preserve them as usable passkeys.</p>
    <p>Vaultwarden-to-KeePass dry runs query the vault; backups create an encrypted KDBX. The Rust reverse-backup workflow is experimental and needs further security and reliability work before production use.</p>
    <h3>Security and storage</h3>
    <p>Live operations require confirmation. Sensitive temporary artifacts are age-encrypted and signed, verified before decryption, and cleaned up after each run. Where a CLI needs a plaintext path, data is passed through a named pipe. Vaultwarden connections require trusted HTTPS, and the CLI checks the configured server.</p>
    <p>The web interface keeps submitted values and run status in memory and shows only aggregate counts. It does not save browser settings, configuration, or run logs.</p>
    <h3>Docker Compose</h3>
    <p>Compose publishes the web interface on host loopback, mounts KeePass input read-only at <code>/data</code>, and persists backups at <code>/exports</code>. Bitwarden CLI state and temporary staging use container tmpfs and are lost when the container stops.</p>
  </section>
  <script nonce="__NONCE__">
    const requestToken = __TOKEN__;
    const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
    function selectTab(selected, focus = false) {
      for (const tab of tabs) {
        const active = tab === selected;
        tab.setAttribute("aria-selected", String(active));
        tab.tabIndex = active ? 0 : -1;
        document.getElementById(tab.getAttribute("aria-controls")).hidden = !active;
      }
      if (focus) selected.focus();
    }
    for (const tab of tabs) {
      tab.addEventListener("click", () => selectTab(tab));
      tab.addEventListener("keydown", event => {
        const index = tabs.indexOf(tab);
        let next;
        if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
        else if (event.key === "ArrowLeft") next = (index + tabs.length - 1) % tabs.length;
        else if (event.key === "Home") next = 0;
        else if (event.key === "End") next = tabs.length - 1;
        else return;
        event.preventDefault();
        selectTab(tabs[next], true);
      });
    }
    const form = document.querySelector("#run-form");
    const mode = document.querySelector("#mode");
    const operation = document.querySelector("#operation");
    const result = document.querySelector("#result");
    const vaultwardenUrl = document.querySelector("#vaultwarden-url");
    const vaultwardenUrlStatus = document.querySelector("#vaultwarden-url-status");
    let activeJob = null;
    let urlCheckTimer = null;
    let urlCheckController = null;
    let urlCheckId = 0;
    const options = {
      keepass_to_vaultwarden: [
        ["dry_run", "Dry run / inspect database"],
        ["import", "Import with Bitwarden CLI"],
        ["attachments", "Upload attachments and history"]
      ],
      vaultwarden_to_keepass: [
        ["dry_run", "Dry run / inspect vault"],
        ["backup", "Create KeePass backup"]
      ]
    };
    function updateMode() {
      operation.replaceChildren(...options[mode.value].map(([value, label]) => {
        const option = document.createElement("option");
        option.value = value;
        option.textContent = label;
        return option;
      }));
      const reverse = mode.value === "vaultwarden_to_keepass";
      document.querySelector("#source-field").hidden = reverse;
      document.querySelector("#backup-field").hidden = !reverse;
      document.querySelector("#key-field").firstChild.textContent = reverse
        ? "KeePass backup key file path (optional)"
        : "KeePass key file path (optional)";
    }
    mode.addEventListener("change", updateMode);
    updateMode();
    function setVaultwardenUrlStatus(state, message) {
      vaultwardenUrlStatus.dataset.state = state;
      vaultwardenUrlStatus.textContent = message;
    }
    function checkVaultwardenUrl() {
      const checkId = ++urlCheckId;
      clearTimeout(urlCheckTimer);
      if (urlCheckController) urlCheckController.abort();
      urlCheckController = null;

      const value = vaultwardenUrl.value.trim();
      if (!value) {
        vaultwardenUrlStatus.removeAttribute("data-state");
        vaultwardenUrlStatus.textContent = "";
        return;
      }

      let parsed;
      try {
        parsed = new URL(value);
      } catch {
        setVaultwardenUrlStatus("error", "Enter a valid HTTPS URL.");
        return;
      }
      if (parsed.protocol !== "https:" || !parsed.hostname) {
        setVaultwardenUrlStatus("error", "Use an HTTPS URL.");
        return;
      }

      setVaultwardenUrlStatus("checking", "Checking HTTPS connection…");
      urlCheckTimer = setTimeout(async () => {
        const controller = new AbortController();
        urlCheckController = controller;
        let timeout = setTimeout(() => controller.abort(), 8000);
        try {
          await fetch(`${parsed.origin}/`, {
            method: "GET",
            mode: "no-cors",
            credentials: "omit",
            cache: "no-store",
            redirect: "error",
            signal: controller.signal
          });
          if (checkId === urlCheckId) {
            setVaultwardenUrlStatus("connected", "✓ HTTPS connection available.");
          }
        } catch {
          if (checkId !== urlCheckId) return;
          clearTimeout(timeout);
          const fallback = new AbortController();
          urlCheckController = fallback;
          timeout = setTimeout(() => fallback.abort(), 8000);
          try {
            const response = await fetch("/api/check-vaultwarden", {
              method: "POST",
              headers: { "Content-Type": "application/json", "X-Request-Token": requestToken },
              body: JSON.stringify({ origin: parsed.origin }),
              signal: fallback.signal
            });
            if (response.status === 502) {
              if (checkId === urlCheckId) {
                setVaultwardenUrlStatus(
                  "error",
                  "Browser check was blocked or unavailable, and Mirrorvault could not connect over HTTPS."
                );
              }
              return;
            }
            if (!response.ok) throw new Error("Connection check failed.");
            if (checkId === urlCheckId) {
              setVaultwardenUrlStatus(
                "connected",
                "✓ HTTPS reachable from Mirrorvault; browser check was blocked or unavailable."
              );
            }
          } catch {
            if (checkId !== urlCheckId) return;
            setVaultwardenUrlStatus(
              "error",
              "Could not run the Mirrorvault connection check. Make sure the interface is running and reload this page."
            );
          }
        } finally {
          clearTimeout(timeout);
          if (checkId === urlCheckId) urlCheckController = null;
        }
      }, 400);
    }
    vaultwardenUrl.addEventListener("input", checkVaultwardenUrl);
    form.addEventListener("submit", async event => {
      event.preventDefault();
      if (activeJob) return;
      const values = Object.fromEntries(new FormData(form));
      const live = values.operation !== "dry_run";
      if (live && !window.confirm("This operation will change Vaultwarden or create a KeePass backup. Continue?")) return;
      const payload = {
        ...values,
        confirmed: live
      };
      form.querySelectorAll('input[type="password"]').forEach(input => { input.value = ""; });
      result.textContent = "Starting workflow...";
      try {
        const response = await fetch("/api/run", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Request-Token": requestToken },
          body: JSON.stringify(payload)
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Could not start the workflow.");
        activeJob = data.job_id;
        await pollStatus();
      } catch (error) {
        result.textContent = error.message;
      }
    });
    async function pollStatus() {
      while (activeJob) {
        const response = await fetch("/api/status", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Request-Token": requestToken },
          body: JSON.stringify({ job_id: activeJob })
        });
        const data = await response.json();
        if (!response.ok) {
          result.textContent = data.error || "Could not read run status.";
          activeJob = null;
          return;
        }
        let text = data.message;
        if (data.summary && data.summary.length) {
          text += "\\n\\nSummary";
          for (const entry of data.summary) {
            text += `\\n${entry.database}`;
            for (const [label, count] of Object.entries(entry.counts)) text += `\\n  ${label}: ${count}`;
          }
        }
        result.textContent = text;
        if (data.status !== "running") {
          activeJob = null;
          return;
        }
        await new Promise(resolve => setTimeout(resolve, 1000));
      }
    }
  </script>
</body>
</html>
"""


def check_vaultwarden_origin(origin: Any) -> None:
    if not isinstance(origin, str) or origin != origin.strip():
        raise ValueError("Provide a valid HTTPS origin.")
    try:
        parsed = urlsplit(origin)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Provide a valid HTTPS origin.") from exc
    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or port == 0
    ):
        raise ValueError("Provide a valid HTTPS origin.")
    connection = http.client.HTTPSConnection(hostname, port=port, timeout=5)
    try:
        connection.request("GET", "/")
        connection.getresponse()
    finally:
        connection.close()


def build_request(payload: Any) -> tuple[dict[str, Any], list[str], str]:
    if not isinstance(payload, dict):
        raise ValueError("Request must be a JSON object.")

    mode = payload.get("mode")
    operation = payload.get("operation")
    if mode not in ("keepass_to_vaultwarden", "vaultwarden_to_keepass"):
        raise ValueError("Choose a supported workflow.")
    valid_operations = (
        ("dry_run", "import", "attachments")
        if mode == "keepass_to_vaultwarden"
        else ("dry_run", "backup")
    )
    if operation not in valid_operations:
        raise ValueError("Choose an operation supported by the selected workflow.")
    if operation != "dry_run" and payload.get("confirmed") is not True:
        raise ValueError("Confirm the live operation before starting it.")

    def text(name: str, *, preserve: bool = False) -> str:
        value = payload.get(name, "")
        if not isinstance(value, str):
            raise ValueError("All text fields must be strings.")
        return value if preserve else value.strip()

    db_path = text("keepass_path")
    keepass_password = text("keepass_password", preserve=True)
    key_file = text("keepass_key_file")
    vaultwarden_url = text("vaultwarden_url")
    organization_name = text("vaultwarden_organization_name")
    organization_id = text("vaultwarden_organization_id")
    backup_path = text("keepass_backup_path")
    master_password = text("vaultwarden_master_password", preserve=True)

    reverse = mode == "vaultwarden_to_keepass"
    if not reverse and not db_path:
        raise ValueError("Enter a KeePass database path.")
    if not keepass_password:
        raise ValueError("Enter the KeePass database password.")
    if operation in ("import", "attachments", "backup") and not vaultwarden_url:
        raise ValueError("Enter the Vaultwarden HTTPS URL.")
    if operation == "attachments" and not organization_id:
        raise ValueError("Enter the Vaultwarden organization ID for attachment uploads.")
    if not (
        mode == "vaultwarden_to_keepass" or operation in ("import", "attachments")
    ):
        master_password = ""
    global_config: dict[str, Any] = {"mode": mode}
    if vaultwarden_url:
        global_config["vaultwarden_url"] = vaultwarden_url
    for config_key, env_key in (
        ("output_dir", "MIRRORVAULT_OUTPUT_DIR"),
        ("temp_dir", "MIRRORVAULT_TEMP_DIR"),
        ("key_dir", "MIRRORVAULT_KEY_DIR"),
        ("bw_cli", "MIRRORVAULT_BW_CLI"),
    ):
        value = os.environ.get(env_key)
        if value:
            global_config[config_key] = value
    database: dict[str, Any] = {"keepass_password": keepass_password}
    if db_path:
        database["keepass_path"] = db_path
    if key_file:
        database["keepass_key_file"] = key_file
    if organization_name:
        database["vaultwarden_organization_name"] = organization_name
    if organization_id:
        database["vaultwarden_organization_id"] = organization_id
    if backup_path:
        database["keepass_backup_path"] = backup_path
    config = {"global": global_config, "keepass_databases": [database]}

    command_args = ["--config-file", "-"]
    if operation == "dry_run":
        command_args.append("--dry-run")
    elif operation == "import":
        command_args.append("--bw-cli")
    elif operation == "attachments":
        command_args.append("--bw-attachments")
    elif operation == "backup":
        command_args.append("--vaultwarden-to-keepass")
    return config, command_args, master_password


def extract_public_summary(output: str) -> list[dict[str, Any]]:
    decoder = json.JSONDecoder()
    parsed: list[dict[str, Any]] = []
    offset = 0
    while offset < len(output):
        start = output.find("{", offset)
        if start < 0:
            break
        try:
            value, end = decoder.raw_decode(output, start)
        except json.JSONDecodeError:
            offset = start + 1
            continue
        if isinstance(value, dict):
            parsed.append(value)
        offset = end

    records: list[dict[str, Any]] = []
    for value in reversed(parsed):
        databases = value.get("databases")
        if isinstance(databases, list):
            records = [entry for entry in databases if isinstance(entry, dict)]
            break

    public_summary: list[dict[str, Any]] = []
    for index, record in enumerate(records, start=1):
        summary = record.get("summary")
        if not isinstance(summary, dict) and isinstance(record.get("backup"), dict):
            summary = record["backup"].get("summary")
        if not isinstance(summary, dict):
            continue
        counts = {
            SUMMARY_FIELDS[key]: value
            for key, value in summary.items()
            if key in SUMMARY_FIELDS and isinstance(value, int) and not isinstance(value, bool)
        }
        nested_counts = summary.get("counts")
        if isinstance(nested_counts, dict):
            counts.update(
                {
                    SUMMARY_FIELDS[key]: value
                    for key, value in nested_counts.items()
                    if key in SUMMARY_FIELDS and isinstance(value, int) and not isinstance(value, bool)
                }
            )
        if counts:
            public_summary.append({"database": f"Database {index}", "counts": counts})
    return public_summary


class BitwardenUnlockError(RuntimeError):
    pass


class EncryptedStorageError(RuntimeError):
    pass


def generate_storage_identity() -> str:
    try:
        result = subprocess.run(
            [str(CLI_PATH), "--generate-age-identity"], capture_output=True, text=True, check=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise EncryptedStorageError("Could not generate the in-memory storage identity using the Rust CLI.") from exc
    identity = result.stdout
    result.stdout = ""
    result.stderr = ""
    if not any(line.startswith("AGE-SECRET-KEY-PQ-1") for line in identity.splitlines()):
        raise EncryptedStorageError("The Rust CLI did not return a post-quantum storage identity.")
    return identity


def prepare_child_environment(command_args: list[str], master_password: str) -> dict[str, str]:
    child_env = os.environ.copy()
    if not child_env.get("BW_SESSION"):
        child_env.pop("BW_SESSION", None)
    needs_session = any(
        option in command_args
        for option in ("--bw-cli", "--bw-attachments", "--vaultwarden-to-keepass")
    )
    if not needs_session or not master_password or child_env.get("BW_SESSION"):
        return child_env

    password_env_name = "MIRRORVAULT_WEB_MASTER_PASSWORD"
    unlock_env = child_env.copy()
    unlock_env[password_env_name] = master_password
    bw_cli = os.environ.get("MIRRORVAULT_BW_CLI", "bw")
    try:
        completed = subprocess.run(
            [bw_cli, "unlock", "--passwordenv", password_env_name, "--raw"],
            capture_output=True,
            text=True,
            check=False,
            env=unlock_env,
        )
    except OSError as exc:
        raise BitwardenUnlockError(
            "Could not start Bitwarden CLI to unlock the Vaultwarden session."
        ) from exc
    finally:
        unlock_env.pop(password_env_name, None)

    session_key = completed.stdout.strip()
    completed.stdout = ""
    completed.stderr = ""
    if completed.returncode != 0 or not session_key:
        raise BitwardenUnlockError(
            "Bitwarden CLI could not be unlocked. Confirm it is logged in to the intended "
            "Vaultwarden server and the master password is correct."
        )
    child_env["BW_SESSION"] = session_key
    return child_env


class RunManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._job: dict[str, Any] | None = None

    def start(
        self, config: dict[str, Any], command_args: list[str], master_password: str = ""
    ) -> str:
        with self._lock:
            if self._job and self._job["status"] == "running":
                raise RuntimeError("A workflow is already running.")
            job_id = uuid.uuid4().hex
            self._job = {
                "job_id": job_id,
                "status": "running",
                "message": "Workflow is running.",
                "summary": [],
            }
        worker = threading.Thread(
            target=self._run,
            args=(job_id, config, command_args, master_password),
            daemon=True,
        )
        worker.start()
        return job_id

    def status(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            if not self._job or self._job["job_id"] != job_id:
                return None
            return dict(self._job)

    def _run(
        self,
        job_id: str,
        config: dict[str, Any],
        command_args: list[str],
        master_password: str = "",
    ) -> None:
        completed: subprocess.CompletedProcess[str] | None = None
        child_env: dict[str, str] | None = None
        serialized_config = ""
        try:
            child_env = prepare_child_environment(command_args, master_password)
            with ExitStack() as storage:
                if any(option in command_args for option in ("--bw-cli", "--bw-attachments", "--vaultwarden-to-keepass")):
                    if not child_env.get("MIRRORVAULT_CONFIG_IDENTITY"):
                        child_env["MIRRORVAULT_CONFIG_IDENTITY"] = generate_storage_identity()
                    config["global"]["key_dir"] = storage.enter_context(
                        tempfile.TemporaryDirectory(prefix="mirrorvault-web-keys-"),
                    )
                serialized_config = json.dumps(config)
                completed = subprocess.run(
                    [str(CLI_PATH), *command_args],
                    cwd=REPOSITORY_ROOT,
                    input=serialized_config,
                    text=True,
                    capture_output=True,
                    check=False,
                    env=child_env,
                )
            if completed.returncode == 0:
                update = {
                    "status": "completed",
                    "message": "Workflow completed.",
                    "summary": extract_public_summary(completed.stdout),
                }
            else:
                update = {
                    "status": "failed",
                    "message": (
                        f"Workflow exited with code {completed.returncode}. "
                        "Check the database path and password, required CLI tools, "
                        "Vaultwarden URL, and Bitwarden CLI session."
                    ),
                    "summary": [],
                }
        except (BitwardenUnlockError, EncryptedStorageError) as exc:
            update = {
                "status": "failed",
                "message": str(exc),
                "summary": [],
            }
        except OSError:
            update = {
                "status": "failed",
                "message": "Could not start the local workflow process.",
                "summary": [],
            }
        finally:
            config.clear()
            master_password = ""
            serialized_config = ""
            if child_env is not None:
                child_env.pop("BW_SESSION", None)
                child_env.pop("MIRRORVAULT_CONFIG_IDENTITY", None)
            if completed is not None:
                completed.stdout = ""
                completed.stderr = ""
        with self._lock:
            if self._job and self._job["job_id"] == job_id:
                self._job.update(update)


class FrontendHandler(BaseHTTPRequestHandler):
    server: "FrontendServer"

    def _send(self, status: int, content_type: str, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if headers:
            for name, value in headers.items():
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, value: dict[str, Any]) -> None:
        self._send(status, "application/json; charset=utf-8", json.dumps(value).encode("utf-8"))

    def _valid_host(self) -> bool:
        ports = {self.server.server_port, self.server.public_port}
        allowed_hosts = {
            f"{hostname}:{port}"
            for hostname in ("127.0.0.1", "localhost")
            for port in ports
        }
        return self.headers.get("Host", "") in allowed_hosts

    def _authorized(self) -> bool:
        expected_origin = f"http://127.0.0.1:{self.server.public_port}"
        token = self.headers.get("X-Request-Token", "")
        return (
            self._valid_host()
            and self.headers.get("Origin") == expected_origin
            and hmac.compare_digest(token, self.server.request_token)
        )

    def _read_json(self) -> Any:
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            raise ValueError("Send a JSON request.")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("Invalid request length.") from exc
        if length < 1 or length > MAX_REQUEST_BYTES:
            raise ValueError("Request must be between 1 byte and 64 KiB.")
        try:
            return json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError("Request must contain valid JSON.") from exc

    def do_GET(self) -> None:
        if not self._valid_host():
            self._send_json(403, {"error": "Invalid local host."})
            return
        if self.path != "/":
            self._send_json(404, {"error": "Not found."})
            return
        nonce = secrets.token_urlsafe(18)
        page = PAGE.replace("__NONCE__", nonce).replace(
            "__TOKEN__", json.dumps(self.server.request_token)
        )
        headers = {
            "Content-Security-Policy": (
                f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
                    "connect-src 'self' https:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
            ),
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        }
        self._send(200, "text/html; charset=utf-8", page.encode("utf-8"), headers)

    def do_POST(self) -> None:
        if not self._authorized():
            self._send_json(403, {"error": "Request did not originate from this local interface."})
            return
        try:
            payload = self._read_json()
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return

        if self.path == "/api/check-vaultwarden":
            origin = payload.get("origin") if isinstance(payload, dict) else None
            try:
                check_vaultwarden_origin(origin)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            except (OSError, http.client.HTTPException):
                self._send_json(502, {"error": "Could not connect to the HTTPS origin."})
                return
            self._send_json(200, {"connected": True})
            return

        if self.path == "/api/run":
            try:
                config, command_args, master_password = build_request(payload)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            try:
                job_id = self.server.run_manager.start(config, command_args, master_password)
            except RuntimeError as exc:
                config.clear()
                master_password = ""
                self._send_json(409, {"error": str(exc)})
                return
            master_password = ""
            self._send_json(202, {"job_id": job_id})
            return

        if self.path == "/api/status":
            job_id = payload.get("job_id") if isinstance(payload, dict) else None
            if not isinstance(job_id, str):
                self._send_json(400, {"error": "Provide a valid run ID."})
                return
            status = self.server.run_manager.status(job_id)
            if status is None:
                self._send_json(404, {"error": "Run not found."})
                return
            self._send_json(200, status)
            return

        self._send_json(404, {"error": "Not found."})

    def log_message(self, format: str, *args: Any) -> None:
        return


class FrontendServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, host: str, port: int, public_port: int | None = None) -> None:
        super().__init__((host, port), FrontendHandler)
        self.public_port = public_port or self.server_port
        self.request_token = secrets.token_urlsafe(32)
        self.run_manager = RunManager()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the local mirrorvault web interface")
    parser.add_argument(
        "--host",
        choices=("127.0.0.1", "0.0.0.0"),
        default="127.0.0.1",
        help="Bind address (use 0.0.0.0 only inside a loopback-published container)",
    )
    parser.add_argument("--port", type=int, default=8765, help="Loopback port (default: 8765)")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    public_port_value = os.environ.get("MIRRORVAULT_PUBLIC_PORT")
    try:
        public_port = int(public_port_value) if public_port_value else None
    except ValueError:
        parser.error("MIRRORVAULT_PUBLIC_PORT must be a valid port.")
    if public_port is not None and not 1 <= public_port <= 65535:
        parser.error("MIRRORVAULT_PUBLIC_PORT must be between 1 and 65535.")
    server = FrontendServer(args.host, args.port, public_port)
    print(f"Open http://127.0.0.1:{server.server_port}/ in a browser. Press Ctrl-C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
