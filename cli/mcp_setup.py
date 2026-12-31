"""MCP client detection and configuration for zidonghua-shentou."""

import json
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()

MCP_CLIENTS: dict[str, dict[str, Any]] = {
    "claude_desktop": {
        "name": "Claude Desktop",
        "config_paths": {
            "linux": Path.home() / ".config" / "Claude" / "claude_desktop_config.json",
            "darwin": Path.home() / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
            "windows": Path.home() / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
        },
    },
    "cursor": {
        "name": "Cursor",
        "config_paths": {
            "linux": Path.home() / ".cursor" / "mcp.json",
            "darwin": Path.home() / ".cursor" / "mcp.json",
            "windows": Path.home() / ".cursor" / "mcp.json",
        },
    },
    "vscode": {
        "name": "VS Code (Copilot)",
        "servers_key": "servers",
        "config_paths": {
            "linux": Path.home() / ".config" / "Code" / "User" / "mcp.json",
            "darwin": Path.home() / "Library" / "Application Support" / "Code" / "User" / "mcp.json",
            "windows": Path.home() / "AppData" / "Roaming" / "Code" / "User" / "mcp.json",
        },
    },
}


def _get_platform() -> str:
    system = platform.system().lower()
    if system == "darwin":
        return "darwin"
    if system == "windows":
        return "windows"
    # WSL2 reports Linux as system but has "microsoft" in the kernel.
    # Filesystem paths are Linux-style, so treat as Linux.
    return "linux"


def _get_pentest_ai_command() -> str:
    return shutil.which("ptai") or shutil.which("zidonghua-shentou") or "ptai"


def _mcp_server_entry() -> dict[str, Any]:
    return {
        # An app started from the desktop has a shorter PATH than a shell, except on Windows.
        "command": "zidonghua-shentou" if _get_platform() == "windows" else _get_pentest_ai_command(),
        "args": ["mcp"],
        "env": {},
    }


def detect_installed_clients() -> list[dict[str, Any]]:
    plat = _get_platform()
    detected = []
    for key, client in MCP_CLIENTS.items():
        config_path = client["config_paths"].get(plat)
        if not config_path:
            continue
        if config_path.parent.exists():
            detected.append({
                "key": key,
                "name": client["name"],
                "config_path": config_path,
                "config_exists": config_path.exists(),
                "servers_key": client.get("servers_key", "mcpServers"),
            })
    for key, name in (("codex", "Codex"), ("claude", "Claude Code")):
        executable = shutil.which(key)
        if executable:
            detected.append({
                "key": key, "name": name, "executable": executable,
                "config_path": f"{name} user configuration (managed by its CLI)",
                "config_exists": False,
            })
    return detected


def configure_client(client: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    """Use native client commands so unrelated settings and credentials stay intact."""
    if "executable" not in client:
        return inject_config(client["config_path"], dry_run=dry_run, servers_key=client.get("servers_key", "mcpServers"))
    executable = client["executable"]
    key = client["key"]
    command = [executable, "mcp", "add"]
    if key == "claude":
        command += ["--scope", "user", "--transport", "stdio"]
    command += ["zidonghua-shentou", "--", _get_pentest_ai_command(), "mcp"]
    result: dict[str, Any] = {"changed": True, "path": client["config_path"]}
    if dry_run:
        return {**result, "dry_run": True, "command": command}

    def run(args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(args, capture_output=True, text=True, timeout=30, check=False)

    # Codex add replaces a named entry: inspect first and preserve custom entries,
    # including disabled servers and their tool approval settings.
    if key == "codex":
        listed = run([executable, "mcp", "list", "--json"])
        if listed.returncode:
            raise RuntimeError("Could not read Codex MCP settings; no changes made.")
        servers = json.loads(listed.stdout)
        if not isinstance(servers, list) or any(not isinstance(s, dict) for s in servers):
            raise ValueError("Unexpected Codex MCP settings; no changes made.")
        configured = any(s.get("name") == "zidonghua-shentou" for s in servers)
    else:
        # Claude's add command also refuses to replace an existing named server.
        configured = run([executable, "mcp", "get", "zidonghua-shentou"]).returncode == 0
    if configured:
        return {**result, "changed": False, "reason": "existing configuration preserved"}
    added = run(command)
    if added.returncode:
        # Do not echo CLI output: it can contain private configuration values.
        raise RuntimeError(f"{client['name']} MCP registration failed (exit {added.returncode}). Check the client's MCP settings.")
    return result


def generate_config_snippet() -> dict[str, Any]:
    return {"mcpServers": {"zidonghua-shentou": _mcp_server_entry()}}


def inject_config(config_path: Path, dry_run: bool = False, servers_key: str = "mcpServers") -> dict[str, Any]:
    # JSON is UTF-8. Read in a Windows code page, another server's accented path was written back broken.
    existing = json.loads(config_path.read_text(encoding="utf-8-sig")) if config_path.exists() else {}

    if not isinstance(existing, dict) or not isinstance(existing.get(servers_key, {}), dict):
        raise ValueError(f"Unexpected settings in {config_path}; no changes made.")
    servers = existing.setdefault(servers_key, {})

    if "zidonghua-shentou" in servers:
        return {"changed": False, "path": str(config_path), "reason": "existing configuration preserved"}

    servers["zidonghua-shentou"] = _mcp_server_entry()

    if dry_run:
        return {"changed": True, "path": str(config_path), "dry_run": True, "config": existing}

    config_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", dir=config_path.parent, suffix=".tmp", delete=False
    ) as tmp:
        json.dump(existing, tmp, indent=2)
    try:
        Path(tmp.name).replace(config_path)
    except Exception:
        Path(tmp.name).unlink(missing_ok=True)
        raise

    return {"changed": True, "path": str(config_path)}


def run_mcp_setup(auto_inject: bool = False, dry_run: bool = False) -> None:
    clients = detect_installed_clients()

    if not clients:
        console.print("[yellow]No supported MCP clients detected.[/yellow]")
        console.print("Supported clients: Codex CLI, Claude Code, Claude Desktop, Cursor, VS Code (Copilot)")
        console.print("Install Codex CLI or Claude Code and make its command available on PATH, then rerun setup.")
        console.print("\nManual config snippet (VS Code calls the outer key servers):")
        console.print_json(data=generate_config_snippet())
        return

    table = Table(title="Detected MCP Clients")
    table.add_column("#", style="dim")
    table.add_column("Client")
    table.add_column("Config Path")
    table.add_column("Status")

    for i, c in enumerate(clients, 1):
        status = "[dim]CLI detected[/dim]" if "executable" in c else (
            "[green]Config exists[/green]" if c["config_exists"] else "[dim]No config yet[/dim]"
        )
        table.add_row(str(i), c["name"], str(c["config_path"]), status)

    console.print(table)
    console.print()
    console.print("[bold]Config entry to add:[/bold]")
    console.print_json(data={"zidonghua-shentou": _mcp_server_entry()})
    console.print()

    if dry_run:
        console.print("[yellow]Dry run mode, showing what would change:[/yellow]")
        unreadable = False
        for c in clients:
            try:
                result = configure_client(c, dry_run=True)
            except (OSError, ValueError):
                console.print(f"  [red]Cannot read the settings of {c['name']}:[/red] {c['config_path']}")
                unreadable = True
                continue
            if result["changed"]:
                console.print(f"  Would update: {result['path']}")
            else:
                console.print(f"  Already configured: {result['path']}")
        if unreadable:
            raise SystemExit(1)
        return

    if not auto_inject:
        try:
            answer = console.input("[bold]Write config to detected clients? [y/N]: [/bold]")
            if answer.strip().lower() not in ("y", "yes"):
                console.print("[dim]Skipped. Copy the snippet above into your client config manually.[/dim]")
                return
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Cancelled.[/dim]")
            return

    failed = False
    for c in clients:
        try:
            result = configure_client(c)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            console.print(f"  [red]Could not configure {c['name']}.[/red] Check its MCP settings and rerun setup.")
            failed = True
            continue
        if result["changed"]:
            console.print(f"  [green]Wrote:[/green] {result['path']}")
        else:
            console.print(f"  [dim]Existing configuration preserved:[/dim] {result['path']}")

    console.print(
        Panel.fit(
            "Restart your MCP client to apply changes.\n"
            "Then ask your AI: [cyan]start an engagement against <target>[/cyan]",
            title="Setup needs attention" if failed else "Setup Complete",
        )
    )
    if failed:
        raise SystemExit(1)
