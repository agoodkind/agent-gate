"""Update a real installation of an earlier release to the builds of this commit.

Run this script only on a disposable computer. It installs a public release for
the current user, starts the real service, and replaces the installed programs.

The updater of the earlier release downloads the signed and attested archives of
this commit from a local server. Hook calls run during every step.

Example:

    python3 scripts/verify_upgrade.py --archives dist --tag 202612272200-fff-1a2b3c4 \
        --from-version 202612270816-131-361c39a
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPOSITORY = "agoodkind/agent-gate"
LABEL = "io.goodkind.agent-gate"
UNIT = "agent-gate.service"
HOME = Path.home()
GATE = HOME / ".local/bin/agent-gate"
FULL = HOME / ".local/bin/agent-gate-full"
STATE = HOME / ".local/state/agent-gate"
CONFIG = HOME / ".config/agent-gate/config.toml"
IS_MAC = sys.platform == "darwin"
CLIENT_NAME = "agent-gate-hook"
WAIT_SECONDS = 420
SETTLE_SECONDS = 5
HOOK_TIMEOUT_SECONDS = 30
LATEST = "latest"
MARKER = "upgrade-test-block"
FIRST_RESTART = "restart into the update"
RULE = f"""
[[rules]]
name = "{MARKER}"
description = "Block the marker of the upgrade test"
events = ["PreToolUse"]
field_paths = ["tool_input.command"]
pattern = '''{MARKER}'''
action = "block"
violation_message = "The upgrade test blocks this command."
"""


def run(*command: str, check: bool = True) -> str:
    """Run a command, print it, and return its output."""
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    print("$", " ".join(command), "->", done.returncode, flush=True)
    if check and done.returncode != 0:
        raise SystemExit(f"{done.stdout}\n{done.stderr}")
    return done.stdout + done.stderr


class ReleaseServer:
    """Serve one release in the layout of the GitHub website and its API."""

    def __init__(self, archives: Path, tag: str) -> None:
        self.files = {path.name: path for path in archives.iterdir() if path.is_file()}
        self.tag = tag
        # The workflow starts each release tag with the build time in UTC.
        release_time = time.strptime(tag.partition("-")[0], "%Y%m%d%H%M")
        self.updated = time.strftime("%Y-%m-%dT%H:%M:%SZ", release_time)
        self.hide_client = True
        self.requests: list[str] = []
        lines = [
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n"
            for name, path in sorted(self.files.items())
            if name.endswith(".tar.gz")
        ]
        self.checksums = "".join(lines).encode()
        server = self

        class Handler(BaseHTTPRequestHandler):
            """Answer the requests of the updater."""

            def do_GET(self) -> None:
                """Send one file or a list of releases."""
                body = server.body(self.path)
                server.requests.append(f"{404 if body is None else 200} {self.path}")
                self.send_response(404 if body is None else 200)
                self.send_header("Content-Length", str(len(body or b"")))
                self.end_headers()
                self.wfile.write(body or b"")

            def log_message(self, *_: str) -> None:
                """Keep the output of the test short."""

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.address = f"http://127.0.0.1:{self.http.server_address[1]}"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def body(self, path: str) -> bytes | None:
        """Return the answer to a request, or None when it does not exist."""
        name = path.rsplit("/", 1)[-1]
        if path == f"/{REPOSITORY}/releases.atom":
            entry = (
                f"<entry><id>tag:github.com,2008:Repository/1/{self.tag}</id>"
                f"<updated>{self.updated}</updated></entry>"
            )
            feed = f'<feed xmlns="http://www.w3.org/2005/Atom">{entry}</feed>'
            return feed.encode()
        if path.startswith(f"/repos/{REPOSITORY}/releases"):
            assets = [
                {"name": file, "browser_download_url": f"{self.address}{self.folder()}{file}"}
                for file in [*self.files, "checksums.txt"]
            ]
            release = {"tag_name": self.tag, "draft": False, "prerelease": False, "assets": assets}
            one = path.endswith((f"/tags/{self.tag}", "/latest"))
            return json.dumps(release if one else [release]).encode()
        if not path.startswith(self.folder()):
            return None
        if name == "checksums.txt":
            return self.checksums
        if name not in self.files or (self.hide_client and name.startswith("agent-gate-hook")):
            return None
        return self.files[name].read_bytes()

    def folder(self) -> str:
        """Return the path of the release files."""
        return f"/{REPOSITORY}/releases/download/{self.tag}/"


class Hooks:
    """Run the hook command that setup wrote for Claude Code, without a pause."""

    def __init__(self) -> None:
        settings = json.loads((HOME / ".claude/settings.json").read_text())
        self.command = str(settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"])
        self.phase = "earlier release"
        self.counts: Counter[tuple[str, str]] = Counter()
        self.samples: dict[str, str] = {}
        self.waits: dict[str, list[float]] = {}
        self.ended = threading.Event()
        self.thread = threading.Thread(target=self.repeat, daemon=True)

    def ask(self, command: str) -> tuple[str, str]:
        """Send one event, and return the result and the text of the answer."""
        event = {
            "session_id": "upgrade-test",
            "transcript_path": "",
            "cwd": str(HOME),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": command},
        }
        done = subprocess.run(
            ["/bin/sh", "-c", self.command],
            input=json.dumps(event),
            capture_output=True,
            text=True,
            timeout=HOOK_TIMEOUT_SECONDS,
            check=False,
        )
        answer = f"exit {done.returncode}: {done.stdout}{done.stderr}"
        if "The upgrade test blocks this command." in answer:
            return "blocked", answer
        if "could not check this call" in answer:
            return "retry message", answer
        if "did not evaluate this call" in answer:
            return "not checked", answer
        if done.returncode == 0:
            return "allowed", answer
        return "unexpected", answer

    def repeat(self) -> None:
        """Alternate between an allowed and a blocked command."""
        while not self.ended.is_set():
            for command, wanted in (("echo one", "allowed"), (f"echo {MARKER}", "blocked")):
                phase = self.phase
                began = time.monotonic()
                got, answer = self.ask(command)
                # A call can start before a restart and end during it.
                if self.phase.startswith("restart"):
                    phase = self.phase
                self.waits.setdefault(phase, []).append((time.monotonic() - began) * 1000)
                result = "right" if got == wanted else f"{wanted} expected, {got}"
                self.counts[phase, result] += 1
                self.samples.setdefault(result, answer[:600])

    def finish(self) -> int:
        """Print the counts, and return the number of wrong answers.

        Two differences are correct while the service restarts:

        - The release of December 27 returns a retry message.
        - Other releases allow the call with a warning.
        """
        self.ended.set()
        self.thread.join()
        wrong = 0
        for (phase, result), number in self.counts.items():
            print(f"  {phase:32} {number:5}  {result}")
            unanswered = result.endswith(("retry message", "not checked"))
            restarting = phase.startswith("restart") and unanswered
            if result != "right" and not restarting:
                wrong += number
                print("     ", self.samples[result])
        for phase, waits in self.waits.items():
            middle = sorted(waits)[len(waits) // 2]
            print(f"  {phase:32} median {middle:.1f} ms, slowest {max(waits):.0f} ms")
        return wrong


def start_service_manager() -> None:
    """Start the systemd manager of this user.

    Linux starts it only for a user with a session. macOS runners have a session.
    """
    if IS_MAC:
        return
    folder = Path(f"/run/user/{os.getuid()}")
    os.environ["XDG_RUNTIME_DIR"] = str(folder)
    os.environ["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={folder}/bus"
    run("sudo", "loginctl", "enable-linger", str(os.getuid()))
    wait_for("the user service manager", (folder / "bus").exists)


def service_restart() -> None:
    """Restart the service with its own manager."""
    if IS_MAC:
        run("launchctl", "kickstart", "-k", f"gui/{os.getuid()}/{LABEL}")
    else:
        run("systemctl", "--user", "restart", UNIT)


def service_environment(name: str, value: str) -> None:
    """Set a variable for later starts of the service."""
    if IS_MAC:
        run("launchctl", "setenv", name, value)
    else:
        run("systemctl", "--user", "set-environment", f"{name}={value}")


def version(path: Path) -> str:
    """Return the version that a program prints."""
    done = subprocess.run([str(path), "--version"], capture_output=True, text=True, check=False)
    for line in done.stdout.splitlines():
        if line.startswith("version:"):
            return line.removeprefix("version:").strip()
    return ""


def service_version() -> str:
    """Return the version of the daemon that answers."""
    done = subprocess.run(
        [str(GATE), "daemon", "status"], capture_output=True, text=True, check=False
    )
    for line in done.stdout.splitlines():
        if line.strip().startswith("version:"):
            return line.split(":", 1)[1].strip()
    return ""


def wait_for(what: str, check: Callable[[], bool]) -> None:
    """Wait until a check returns true."""
    ended = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < ended:
        if check():
            print("ready:", what, flush=True)
            return
        time.sleep(1)
    print(run("tail", "-n", "80", str(STATE / "agent-gate.jsonl"), check=False))
    raise SystemExit(f"timed out: {what}")


def has_client() -> bool:
    """Return whether the installed path is a link to the small client."""
    return GATE.is_symlink() and GATE.resolve().name == CLIENT_NAME and FULL.exists()


def team(path: Path) -> str:
    """Verify a signature, and return its team."""
    run("codesign", "--verify", "--strict", str(path))
    for line in run("codesign", "--display", "--verbose=2", str(path)).splitlines():
        if line.startswith("TeamIdentifier="):
            return line
    return ""


def make_update_due() -> None:
    """Move the next automatic check into the past, as after one day."""
    path = STATE / "update.json"
    state = json.loads(path.read_text()) if path.exists() else {}
    state["next_check_at"] = "2020-01-01T00:00:00Z"
    path.write_text(json.dumps(state))


def install(from_version: str) -> None:
    """Install the earlier release with the public installer of that release."""
    script = Path("public-install.sh").resolve()
    source = from_version
    arguments = ["--version", from_version]
    if from_version == LATEST:
        source = "main"
        arguments = []
    address = f"https://raw.githubusercontent.com/{REPOSITORY}/{source}/install.sh"
    run("curl", "-fsSL", "-o", str(script), address)
    with open(os.devnull) as empty:
        done = subprocess.run(["bash", str(script), *arguments], stdin=empty, check=False)
    if done.returncode != 0:
        raise SystemExit("the public installer failed")
    with CONFIG.open("a") as config:
        config.write(RULE)
    run(str(GATE), "config", "check")
    time.sleep(SETTLE_SECONDS)


def main() -> None:
    """Upgrade, repair a failed client download, and restart."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--archives", type=Path, required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--from-version", default=LATEST)
    options = parser.parse_args()

    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("run this test only on a disposable GitHub runner")

    server = ReleaseServer(options.archives, options.tag)
    start_service_manager()
    install(options.from_version)
    print("installed:", version(GATE), "| service:", service_version(), "|", platform.platform())
    hooks = Hooks()
    print("hook command:", hooks.command)
    had_client = has_client()
    print("client in the earlier release:", had_client)
    hooks.thread.start()
    time.sleep(SETTLE_SECONDS)

    # The old updater replaces the program. The new client is not available yet.
    hooks.phase = FIRST_RESTART
    service_environment("AGENT_GATE_UPDATE_WEB_BASE_URL", server.address)
    service_environment("AGENT_GATE_UPDATE_API_BASE_URL", server.address)
    make_update_due()
    service_restart()
    wait_for(
        "the automatic update",
        lambda: version(GATE) == options.tag and service_version() == options.tag,
    )
    wait_for(
        "the failed client download",
        lambda: any("404" in line and "agent-gate-hook" in line for line in server.requests),
    )
    time.sleep(SETTLE_SECONDS)
    hooks.phase = "updated, without the new client"
    time.sleep(SETTLE_SECONDS)
    if has_client() != had_client:
        raise SystemExit("the failed download changed the installed client")

    # A later start of the service installs the client.
    server.hide_client = False
    hooks.phase = "restart to install the client"
    service_restart()
    wait_for(
        "the client download",
        lambda: any(
            line.startswith("200") and "agent-gate-hook" in line for line in server.requests
        ),
    )
    wait_for("the client", has_client)
    wait_for("the service", lambda: service_version() == options.tag)
    hooks.phase = "client"
    time.sleep(SETTLE_SECONDS)

    # The service manager now starts the client, which starts the full program.
    hooks.phase = "restart with the client"
    service_restart()
    wait_for("the service with the client", lambda: service_version() == options.tag)
    time.sleep(SETTLE_SECONDS)
    hooks.phase = "client after a restart"
    time.sleep(SETTLE_SECONDS)

    print("programs:", GATE.stat().st_size, FULL.stat().st_size, version(GATE), version(FULL))
    print(run(str(GATE), "daemon", "status"))
    failed = hooks.finish()
    if IS_MAC and team(GATE) != team(FULL):
        raise SystemExit("the programs have different signing teams")
    if version(GATE) != options.tag or not has_client():
        raise SystemExit("the installation is not complete")
    if failed:
        raise SystemExit(f"{failed} hook calls had a wrong answer")
    print("upgrade test passed")


main()
