#!/usr/bin/env python3
"""Управление доступом по SSH и обновление через HTTP после перезапуска панели."""

import argparse
import hashlib
import json
import os
import pty
import re
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path


ARCH = "x86_64-musl"
BASE = "r2o-panel-restart-base"
NEXT = "r2o-panel-restart-next"

SERVICE = """#!/bin/sh
set -eu
case "$1" in
    update-install|update-rollback)
        action=$1
        shift
        printf '%s\\n' "$action" >> "$WORK/launches"
        exec "$MANAGER" "$action" --root "$ROOT" --service "$0" "$@"
        ;;
    update-stop)
        printf '%s\\n' "$PPID" > "$WORK/at-stop"
        for attempt in $(seq 1 300); do
            if [ -e "$WORK/continue" ]; then exit 0; fi
            sleep .1
        done
        exit 1
        ;;
    update-start|update-health) exit 0 ;;
    *) exit 2 ;;
esac
"""


def wait_for(action, matches, timeout=12):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            value = action()
            if matches(value):
                return value
        except (FileNotFoundError, urllib.error.URLError, ConnectionError, TimeoutError):
            pass
        time.sleep(.02)
    raise AssertionError("Стенд не достиг ожидаемого состояния")


def check_panel_access(root, request):
    """Настоящий терминал, активный слот и уже работающая панель."""
    path = root / "state/panel-access.json"
    shim = Path(__file__).resolve().parents[1] / "router/S99r2o.shim"
    command = ["sh", shim, "panel-access"]
    env = {**os.environ, "R2O_DIR": str(root)}
    confirm = "ПОДТВЕРЖДАЮ\n"

    def terminal(answers, *args, ok=True):
        master, slave = pty.openpty()
        try:
            with subprocess.Popen([*command, *args], env=env, stdin=slave,
                                  stdout=slave, stderr=slave) as child:
                os.write(master, answers.encode())
                try:
                    assert (child.wait(timeout=5) == 0) == ok
                finally:
                    if child.poll() is None:
                        child.kill()
                os.set_blocking(master, False)
                return os.read(master, 4096).decode()
        finally:
            os.close(slave)
            os.close(master)

    def remote(path):
        return request(path, proxied=True)

    def keyed(answers, *args):
        output = terminal(answers, *args)
        assert output.index("Для подтверждения") < output.index("Нужен ключ")
        key, = re.findall(r"Новый ключ R2O — ([0-9a-f]{48})", output)
        digest = hashlib.sha256(key.encode()).hexdigest()
        assert path.stat().st_mode & 0o777 == 0o600
        assert json.loads(path.read_bytes()) == {"any_network": True, "digest": digest}
        status = subprocess.check_output([*command, "status"], env=env, text=True)
        assert "Требуется ключ" in status and key not in status and digest not in status
        assert remote("/api/panel/access")[0] == 401
        return key

    assert remote("/api/status")[1]["snapshot"]["monitor_only"]
    assert subprocess.run(command, input=(confirm + "нет\n").encode(), env=env,
                          capture_output=True, timeout=5).returncode != 0
    terminal("отмена\n", ok=False)
    terminal(confirm + "ошибка\n", ok=False)
    terminal(confirm + "\x04", ok=False)
    assert not path.exists()
    key = keyed(confirm + "\n")
    assert request("/api/panel/login", "POST", {"password": key}, proxied=True)[0] == 200
    assert remote("/api/panel/access")[1]["any_network"]
    keyed(confirm + "да\n", "on")  # Предыдущий сеанс больше не подходит.
    saved = path.read_bytes()
    terminal(confirm + "опечатка\n", ok=False)
    assert path.read_bytes() == saved
    terminal(confirm + "нет\n")
    assert json.loads(path.read_bytes()) == {"any_network": True, "without_key": True}
    assert remote("/api/panel/access")[1]["without_key"]
    terminal(confirm, "off")
    assert json.loads(path.read_bytes()) is None
    assert remote("/api/status")[1]["snapshot"]["monitor_only"]
    assert remote("/api/panel/access")[0] == 403
    vpn = b'{"networks":"10.8.0.2","without_key":true}'
    path.write_bytes(vpn)
    terminal(confirm, "off")
    assert path.read_bytes() == vpn
    path.unlink()
    path.symlink_to(root / "config")
    terminal(confirm + "нет\n", ok=False)
    assert path.is_symlink()
    path.unlink()
    print("SSH проверен с ключом, без ключа и с возвратом к мониторингу")


def run(work, manager, panel, public, *, keyed=False):
    root = work / "root"
    bundle = work / "bundle"
    builds = bundle / "builds"
    builds.mkdir(parents=True)
    (bundle / "router").mkdir()
    (bundle / "router/update-schema").write_text("R2O-STATE-1\n")
    (bundle / "router/update-sequence").write_text("1\n")
    adapter_path = bundle / "router/S99r2o"
    shutil.copyfile(Path(__file__).resolve().parents[1] / "router/S99r2o", adapter_path)
    adapter_path.chmod(0o755)
    for component in ("datapath", "controller", "panel", "telegram", "manager", "fetch"):
        name = builds / f"r2o-{component}-linux-{ARCH}"
        shutil.copyfile(panel if component == "panel" else manager, name)
        name.chmod(0o755)
    for tag in [NEXT] if public else [BASE, NEXT]:
        subprocess.run([manager, "install-local", "--root", root, "--bundle", bundle,
                        "--release-id", tag, "--architecture", ARCH], check=True, stdout=subprocess.DEVNULL)
    state = root / "state"
    state.mkdir(exist_ok=True)
    config = root / "config"
    catalog = state / "catalog.json"
    settings = b"MODE=observe\nKEENETIC_POLICY_MODE=exclude\nKEENETIC_POLICY=Office,@default\n"
    config.write_bytes(settings)
    catalog.write_bytes(b'{"schema":1,"boxes":[],"note":"panel-restart-fixture"}\n')
    adapter = work / "adapter"
    assignments = {"MANAGER": manager, "ROOT": root, "WORK": work}
    adapter.write_text(SERVICE.replace("set -eu\n", "set -eu\n" + "".join(
        f"{name}={shlex.quote(str(path))}\n" for name, path in assignments.items()), 1))
    adapter.chmod(0o700)
    action = "update-rollback"
    expected = BASE
    if public:
        archive, manifest = public
        release = json.loads(manifest.read_text())
        expected = release["release_id"]
        digest = release["assets"][ARCH]["sha256"]
        with archive.open("rb") as handle:
            assert hashlib.file_digest(handle, "sha256").hexdigest() == digest
        downloads = state / "update-download"
        downloads.mkdir()
        shutil.copyfile(archive, downloads / digest)
        action = f"update-select/{expected}/github"

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        authority = f"127.0.0.1:{listener.getsockname()[1]}"
    origin = f"http://{authority}"
    args = [panel, "serve", "--listen", authority, "--config", config,
            "--state-dir", state, "--manager", root / "r2o-manager", "--manager-root", root,
            "--service", adapter]

    client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())

    def request(path, method="GET", body=None, *, proxied=False):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(origin + path, method=method, data=data,
                                     headers={"Origin": origin, "Content-Type": "application/json"})
        if proxied:
            req.add_header("X-Forwarded-For", "10.8.0.2")
            req.add_header("X-R2O-Origin", origin)
        try:
            with client.open(req, timeout=1) as reply:
                return reply.status, json.load(reply)
        except urllib.error.HTTPError as reply:
            return reply.code, json.load(reply)

    def start(log):
        with (work / log).open("w") as output:
            return subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=output, stderr=output)

    def update():
        return request("/api/update")[1]

    first = start("panel-initial.log")
    second = None
    updating = False
    try:
        wait_for(lambda: request("/api/status"), lambda reply: reply[0] == 200)
        if not public and not keyed:
            check_panel_access(root, request)
        access_path = state / "panel-access.json"
        params = ({"any_network": True, "confirm": "ПОДТВЕРЖДАЮ"} if keyed else {"networks": "10.8.0.2"})
        code, access = request("/api/panel/access", "POST", {**params, "accept_risk": True})
        assert code == 200 and access["enabled"]
        saved_access = access_path.read_bytes()
        assert access["key"].encode() not in saved_access

        def check_panel_login():
            # S99r2o runs this probe without browser credentials during activation.
            ping = [manager, "update-ping-panel", authority]
            subprocess.run(ping, check=True, timeout=5)
            if keyed:
                assert request("/api/update")[0] == 401
                assert request("/api/panel/login", "POST", {"password": access["key"]})[0] == 200

        check_panel_login()
        assert request(f"/api/control/{action}", "POST")[0] == 202
        updating = True
        manager_pid = wait_for(lambda: int((work / "at-stop").read_text()), bool, 40)
        assert update()["phase"] == "activate"
        first.kill()
        assert first.wait(timeout=5) == -9
        second = start("panel-restarted.log")
        wait_for(lambda: request("/api/status"), lambda reply: reply[0] == (401 if keyed else 200))
        check_panel_login()
        visible = wait_for(update, lambda value: value.get("phase") == "activate")
        assert visible["busy"] == "activating", visible
        assert request("/api/status")[0] == 200
        assert manager_pid > 1 and Path(f"/proc/{manager_pid}/cmdline").exists()
        code, reply = request(f"/api/control/{action}", "POST")
        (work / "continue").touch()
        installed = wait_for(update, lambda value: value.get("phase") == "commit", 20)
        assert installed["current"] == expected and installed["previous"] is None, installed
        wait_for(lambda: list((root / "releases").iterdir()), lambda slots: [slot.name for slot in slots] == [expected])
        assert installed["last_ok"] and installed["history"][-1]["healthy"], installed
        assert config.read_bytes() == settings
        assert access_path.read_bytes() == saved_access
        code_access, active = request("/api/panel/access")
        assert code_access == 200 and active["enabled"] and active["any_network"] == keyed
        assert active["networks"] == (None if keyed else "10.8.0.2")
        assert "key" not in active and "digest" not in active
        assert catalog.read_bytes() == b'{"schema":1,"boxes":[],"note":"panel-restart-fixture"}\n'
        assert code == 409, (code, reply)
        assert len((work / "launches").read_text().splitlines()) == 1
        if keyed:
            access_path.write_text('{"any_network":true,"without_key":false}')
            assert request("/api/update")[0] == 403
            assert subprocess.run([manager, "update-ping-panel", authority], timeout=5,
                                  stderr=subprocess.PIPE).returncode == 1
        print(f"Панель пережила SIGKILL, HTTP {code} на повторный запуск, активен {expected}, any_network={keyed}")
    finally:
        (work / "continue").touch()
        if updating:
            subprocess.run(["flock", "-w", "8", state / "update-router.lock", "true"])
        for child in (first, second):
            if child is not None and child.poll() is None:
                child.kill()
                child.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("manager", type=Path)
    parser.add_argument("panel", type=Path)
    parser.add_argument("--public-release", nargs=2, type=Path, metavar=("ARCHIVE", "MANIFEST"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="r2o-panel-restart-") as directory:
        run(Path(directory), args.manager.resolve(), args.panel.resolve(), args.public_release)
    if not args.public_release:
        with tempfile.TemporaryDirectory(prefix="r2o-panel-key-restart-") as directory:
            run(Path(directory), args.manager.resolve(), args.panel.resolve(), None, keyed=True)
