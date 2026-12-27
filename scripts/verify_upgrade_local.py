"""Update earlier public releases to this checkout in separate folders.

This test is safe on a computer with a running Agent Gate. It does not use the
installed programs, the user service, or the configuration of the user.

Each test starts an earlier release, replaces its program, installs the Rust
client, updates again, and returns to the earlier release. Hook calls run during
every step. The test does not cover the public installer, the download checks of
the updater, or the service manager. verify_upgrade.py covers them on a disposable
computer.

Example:

    make verify-upgrade-local
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NEW = ROOT / "dist/agent-gate"
CLIENT = ROOT / "hookclient/target/release/agent-gate-hookclient"
RELEASES = "https://github.com/agoodkind/agent-gate/releases"
LATEST = "latest"
VERSIONS = (LATEST, "202612240349-123-808b820", "202611212346-108-eb44535")
IS_MAC = sys.platform == "darwin"
MARKER = "upgrade-test-block"
START_SECONDS = 20
SETTLE_SECONDS = 2
CALL_TIMEOUT_SECONDS = 30
CONFIG = f"""[update]
enabled = false

[[rules]]
name = "{MARKER}"
description = "Block the marker of the upgrade test"
events = ["PreToolUse"]
field_paths = ["tool_input.command"]
pattern = '''{MARKER}'''
action = "block"
violation_message = "The upgrade test blocks this command."
"""
# Each entry has an agent, its command, and the expected result.
CALLS = (
    ("claude", "echo one", "allowed"),
    ("claude", f"echo {MARKER}", "blocked"),
    ("codex", "ls $HOME", "allowed"),
    ("codex", f"echo {MARKER}", "blocked"),
)


def output(*command: str) -> str:
    """Run a command, and return its output."""
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise SystemExit(f"{' '.join(command)} failed\n{done.stdout}{done.stderr}")
    return done.stdout + done.stderr


def download(version: str, folder: Path) -> Path:
    """Download the program of a public release."""
    machine = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine(), platform.machine())
    name = f"agent-gate_{sys.platform}_{machine}.tar.gz"
    address = f"{RELEASES}/download/{version}/{name}"
    if version == LATEST:
        address = f"{RELEASES}/latest/download/{name}"
    archive = folder / name
    with urllib.request.urlopen(address) as response, archive.open("wb") as file:
        shutil.copyfileobj(response, file)
    with tarfile.open(archive) as content:
        content.extract("agent-gate", folder, filter="data")
    return folder / "agent-gate"


def signed_client(folder: Path) -> Path:
    """Copy the client, and sign it with the identity of the full program."""
    client = folder / "client"
    shutil.copy2(CLIENT, client)
    if not IS_MAC:
        return client
    for line in output("codesign", "--display", "--verbose=2", str(NEW)).splitlines():
        if line.startswith("Authority=Developer ID Application"):
            identity = line.removeprefix("Authority=")
            output("codesign", "--force", "--options", "runtime", "--sign", identity, str(client))
            return client
    raise SystemExit("dist/agent-gate does not have a Developer ID signature")


class Upgrade:
    """One earlier release in its own folder."""

    def __init__(self, version: str, folder: Path, client: Path, installer: Path) -> None:
        self.version = version
        self.folder = folder
        self.client = client
        self.installer = installer
        self.gate = folder / "bin/agent-gate"
        self.phase = "earlier release"
        self.counts: Counter[tuple[str, str]] = Counter()
        self.waits: dict[str, list[float]] = {}
        self.samples: dict[str, str] = {}
        self.ended = threading.Event()
        self.service: subprocess.Popen[bytes] | None = None
        self.environment = {
            name: value
            for name, value in os.environ.items()
            if name != "AGENT_GATE_RECOVERY_TOKEN"
        }
        for name in ("CONFIG_HOME", "STATE_HOME", "CACHE_HOME", "RUNTIME_DIR"):
            place = folder / name.split("_")[0].lower()
            (place / "agent-gate").mkdir(mode=0o700, parents=True)
            self.environment[f"XDG_{name}"] = str(place)
        (folder / "config/agent-gate/config.toml").write_text(CONFIG)
        (folder / "bin").mkdir()

    def replace(self, source: Path, name: str) -> None:
        """Replace a program with one rename, as the updater does."""
        staged = self.folder / "bin/.candidate"
        shutil.copy2(source, staged)
        os.replace(staged, self.folder / "bin" / name)

    def status(self) -> subprocess.CompletedProcess[str]:
        """Ask the service for its status."""
        return subprocess.run(
            [str(self.gate), "daemon", "status"],
            env=self.environment,
            capture_output=True,
            text=True,
            check=False,
        )

    def restart(self) -> None:
        """Start the service through the installed path."""
        self.stop()
        log = self.folder / "service.txt"
        with log.open("ab") as file:
            self.service = subprocess.Popen(
                [str(self.gate), "daemon"], env=self.environment, stdout=file, stderr=file
            )
        ended = time.monotonic() + START_SECONDS
        while time.monotonic() < ended:
            if self.status().returncode == 0:
                return
            time.sleep(0.1)
        raise RuntimeError(f"the service did not start\n{log.read_text()[-2000:]}")

    def stop(self) -> None:
        """Stop only the service that this test started."""
        if self.service is not None:
            self.service.terminate()
            self.service.wait(timeout=CALL_TIMEOUT_SECONDS)
            self.service = None

    def ask(self, agent: str, command: str) -> tuple[str, str]:
        """Send one event, and return the result and the text of the answer."""
        event = {
            "session_id": "upgrade-test",
            "transcript_path": "",
            "cwd": str(self.folder),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": command},
        }
        done = subprocess.run(
            [str(self.gate), "managed-hook", agent],
            input=json.dumps(event),
            env=self.environment,
            capture_output=True,
            text=True,
            timeout=CALL_TIMEOUT_SECONDS,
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
        """Send every call again until the test ends."""
        while not self.ended.is_set():
            for agent, command, wanted in CALLS:
                phase = self.phase
                began = time.monotonic()
                got, answer = self.ask(agent, command)
                # A call can start before a restart and end during it.
                if self.phase.startswith("restart"):
                    phase = self.phase
                self.waits.setdefault(phase, []).append((time.monotonic() - began) * 1000)
                result = "right" if got == wanted else f"{wanted} expected, {got}"
                self.counts[phase, result] += 1
                self.samples.setdefault(result, answer[:600])

    def restart_into(self, name: str) -> None:
        """Restart during hook calls, and then let more calls run."""
        self.phase = f"restart into the {name}"
        self.restart()
        self.phase = name
        time.sleep(SETTLE_SECONDS)

    def install_client(self) -> None:
        """Run the installer of the daemon with the local client."""
        shutil.copy2(self.client, self.folder / "bin/local-client")
        done = subprocess.run(
            [str(self.installer), "-test.run", "^TestInstallLocalClient$"],
            cwd=self.folder / "bin",
            capture_output=True,
            text=True,
            check=False,
        )
        if done.returncode != 0 or not self.gate.is_symlink():
            raise RuntimeError(f"the client was not installed\n{done.stdout}{done.stderr}")

    def run(self) -> str:
        """Run every step, and return the report."""
        earlier = download(self.version, self.folder)
        self.replace(earlier, "agent-gate")
        self.restart()
        thread = threading.Thread(target=self.repeat)
        thread.start()
        try:
            time.sleep(SETTLE_SECONDS)
            self.replace(NEW, "agent-gate")
            self.restart_into("new full program")
            self.install_client()
            self.phase = "client"
            time.sleep(SETTLE_SECONDS)
            self.restart_into("service with the client")
            self.replace(NEW, "agent-gate-full")
            self.restart_into("next update")
            self.replace(earlier, "agent-gate")
            self.restart_into("earlier release again")
        finally:
            self.ended.set()
            thread.join()
            self.stop()
        return self.report()

    def report(self) -> str:
        """Return the counts. A restart can leave calls without an answer."""
        lines = [f"from {self.version}:"]
        wrong = 0
        for (phase, result), number in self.counts.items():
            lines.append(f"  {phase:38} {number:5}  {result}")
            unanswered = result.endswith(("retry message", "not checked"))
            if result != "right" and not (phase.startswith("restart") and unanswered):
                wrong += number
                lines.append(f"      {self.samples[result]}")
        for phase, waits in self.waits.items():
            middle = sorted(waits)[len(waits) // 2]
            lines.append(f"  {phase:38} median {middle:.0f} ms, slowest {max(waits):.0f} ms")
        if wrong:
            raise RuntimeError("\n".join([*lines, f"{wrong} hook calls had a wrong answer"]))
        return "\n".join(lines)


def main() -> None:
    """Test every release at the same time."""
    # A socket path has a length limit on macOS.
    with tempfile.TemporaryDirectory(prefix="ag-", dir="/tmp") as name:
        base = Path(name).resolve()
        client = signed_client(base)
        installer = base / "installer"
        output("go", "-C", str(ROOT), "test", "-c", "-o", str(installer), "./internal/launcher")
        upgrades = []
        for index, version in enumerate(VERSIONS):
            folder = base / str(index)
            folder.mkdir(mode=0o700)
            upgrades.append(Upgrade(version, folder, client, installer))
        failed = False
        with ThreadPoolExecutor() as pool:
            for upgrade, running in [(item, pool.submit(item.run)) for item in upgrades]:
                try:
                    print(running.result(), flush=True)
                except Exception as error:
                    failed = True
                    print(f"from {upgrade.version} failed: {error}", flush=True)
    if failed:
        raise SystemExit(1)
    print("local upgrade test passed")


main()
