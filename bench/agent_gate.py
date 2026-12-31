#!/usr/bin/env python3
"""Phase 5 gate: an "agent" that only speaks MCP to `usdk mcp` adds, upgrades and rolls back a
dependency with no human steps (JS and Python), on a scratch copy of test-projects/project-a. It also
gets a blocked project going, and can't get blocked packages installed.

    python3 bench/agent_gate.py [--keep]

Set USDK_BIN to test another binary than target/release/usdk.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
USDK = os.environ.get("USDK_BIN") or REPO / "target" / "release" / "usdk"
PIN_LODASH = "node -e \"process.exit(require('lodash/package.json').version === '4.17.21' ? 0 : 1)\""
PIN_NUMPY = ".venv/bin/python -c \"import numpy, sys; sys.exit(0 if numpy.__version__ == '2.5.5' else 1)\""


class Agent:
    """A minimal MCP client: newline-delimited JSON-RPC over the server's stdin/stdout."""

    def __init__(self, cwd):
        self.proc = subprocess.Popen([str(USDK), "mcp"], cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.next_id = 0

    def request(self, method, params=None):
        self.next_id += 1
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}}) + "\n")
        self.proc.stdin.flush()
        reply = json.loads(self.proc.stdout.readline())
        assert reply["id"] == self.next_id, reply
        if "error" in reply:
            raise RuntimeError(reply["error"])
        return reply["result"]

    def notify(self, method):
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method}) + "\n")
        self.proc.stdin.flush()

    def tool(self, name, **arguments):
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        text = result["content"][0]["text"]
        try:
            return json.loads(text), result["isError"]
        except json.JSONDecodeError:
            return {"ok": False, "error": text}, result["isError"]

    def close(self):
        self.proc.stdin.close()
        self.proc.wait(timeout=10)


def blocked_project(folder):
    """An app whose lock has a cross-spawn with a critical advisory, brought in by cross-env."""
    folder.mkdir()
    (folder / "package.json").write_text('{"name": "blocked", "version": "1.0.0", "dependencies": {"cross-env": "7.0.3"}}')
    npm = ["npm", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error"]
    for step in (["install", "cross-spawn@7.0.6"], ["uninstall", "cross-spawn"]):  # the lock keeps 7.0.6
        subprocess.run([*npm, *step], cwd=folder, check=True, stdout=subprocess.DEVNULL)


def main():
    keep = "--keep" in sys.argv
    work = Path(tempfile.mkdtemp(prefix="usdk-agent-gate-"))
    app = work / "app"
    shutil.copytree(REPO / "test-projects" / "project-a", app, ignore=shutil.ignore_patterns("node_modules", ".venv", "dist"))
    results = []

    def check(step, ok, detail=""):
        results.append((step, bool(ok), detail))
        print(f"{'PASS' if ok else 'FAIL'}  {step}  {detail}")

    agent = Agent(app)
    try:
        init = agent.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "agent-gate", "version": "1"}})
        agent.notify("notifications/initialized")
        tools = [t["name"] for t in agent.request("tools/list")["tools"]]
        check("handshake and tool list", init["serverInfo"]["name"] == "usdk" and {"install", "add", "upgrade", "why", "audit"} <= set(tools), ", ".join(tools))

        out, err = agent.tool("install")
        check("install", out.get("ok") and not err, f"{out.get('js', {}).get('packages')} JS packages, {out.get('python', {}).get('wheels')} wheels")

        out, err = agent.tool("add", packages=["lodash@4.17.20"])
        warnings = [f["id"] for f in out.get("audit", {}).get("findings", []) if f["name"] == "lodash"]
        check("add lodash@4.17.20", out.get("ok") and (app / "node_modules/lodash").exists(), f"OSV warnings passed to the agent: {len(warnings)}")

        out, _ = agent.tool("why", package="lodash")
        found = out.get("found", [{}])[0]
        check("why lodash", found.get("direct") is True, " -> ".join(found.get("chain", [])))

        out, _ = agent.tool("upgrade", package="lodash@4.17.21", test=PIN_LODASH)
        check("upgrade lodash to 4.17.21, tests pass", out.get("ok") and out.get("to") == "4.17.21", f"{out.get('from')} -> {out.get('to')}")

        out, _ = agent.tool("upgrade", package="lodash", test=PIN_LODASH)
        on_disk = json.loads((app / "node_modules/lodash/package.json").read_text())["version"]
        spec = json.loads((app / "package.json").read_text())["dependencies"]["lodash"]
        check(
            "upgrade lodash to latest, tests fail, rolled back",
            out.get("ok") is False and out.get("rolled_back") and on_disk == "4.17.21" and "4.17.21" in spec,
            f"tried {out.get('to')}; back on {on_disk} (package.json: {spec})",
        )

        out, _ = agent.tool("upgrade", package="numpy==2.5.4", test=PIN_NUMPY)
        venv_numpy = subprocess.run([str(app / ".venv/bin/python"), "-c", "import numpy; print(numpy.__version__)"], capture_output=True, text=True).stdout.strip()
        pins = (app / "requirements.txt").read_text()
        check(
            "Python: change numpy, tests fail, rolled back",
            out.get("ok") is False and out.get("rolled_back") and venv_numpy == "2.5.5" and "numpy==2.5.5" in pins,
            f"tried {out.get('to')}; .venv back on {venv_numpy}",
        )

        blocked = work / "blocked"
        blocked_project(blocked)
        manifest = (blocked / "package.json").read_text()
        out, err = agent.tool("install", project=str(blocked))
        fix = (out.get("fix") or [{}])[0]
        check("a blocked project says what to upgrade", err and not (blocked / "node_modules").exists(), fix.get("command", ""))
        out, _ = agent.tool("upgrade", packages=fix.get("packages"), ecosystem=fix.get("ecosystem"), project=str(blocked))
        check(
            "that upgrade unblocks it, package.json unchanged",
            out.get("ok") and (blocked / "node_modules/cross-spawn").exists() and (blocked / "package.json").read_text() == manifest,
            f"{out.get('from')} -> {out.get('to')}",
        )

        bad = work / "bad"
        shutil.copytree(REPO / "test-projects" / "bad-app", bad, ignore=shutil.ignore_patterns("node_modules", ".venv", ".usdk"))
        out, _ = agent.tool("upgrade", package="lodash", project=str(bad))
        check(
            "a failed upgrade of a blocked project installs nothing",
            out.get("ok") is False and out.get("rolled_back") and not (bad / "node_modules").exists(),
            (out.get("fix") or [{}])[0].get("command", ""),
        )

        out, _ = agent.tool("add", packages=["--allow-vulnerable"])
        check("a flag can't be smuggled in as a package name", out.get("ok") is False, out.get("error", "")[:60])
    finally:
        agent.close()
        if not keep:
            shutil.rmtree(work, ignore_errors=True)

    passed = sum(ok for _, ok, _ in results)
    print(f"\n{passed}/{len(results)} steps passed" + ("" if keep else " (scratch copy deleted)"))
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
