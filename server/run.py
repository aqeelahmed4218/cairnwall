"""Supervisor: start the demo app, the Cairnwall control plane and the Caddy+Coraza edge together.

    python -m server.run              # local (looks for bin/caddy[.exe] or caddy on PATH)
    CAIRNWALL_ADMIN_PASSWORD=... python -m server.run   # set the console password

If any process exits, the others are stopped and the supervisor exits non-zero (so a container
platform restarts the whole unit).
"""

import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def find_caddy():
    for c in (os.environ.get("CAIRNWALL_CADDY"), ROOT / "bin" / "caddy.exe", ROOT / "bin" / "caddy", shutil.which("caddy")):
        if c and Path(c).is_file():
            return str(c)
    return None


def wait_port(port, timeout=180):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.3)
    return False


def main():
    env = dict(os.environ)
    env.setdefault("PORT", "8080")
    env.setdefault("CAIRNWALL_API_PORT", "9000")
    env.setdefault("CAIRNWALL_WAF_DIR", str((ROOT / "engine" / "waf").resolve()).replace("\\", "/"))
    env.setdefault("CAIRNWALL_UPSTREAM", "127.0.0.1:" + env.get("DEMO_APP_PORT", "9100"))
    env["PYTHONUNBUFFERED"] = "1"
    caddy = find_caddy()
    if caddy:
        env.setdefault("CAIRNWALL_CADDY", caddy)
    procs = []

    def start(name, args):
        print(f"[run] starting {name}", flush=True)
        p = subprocess.Popen(args, cwd=ROOT, env=env)
        procs.append((name, p))
        return p

    start("demo-app", [sys.executable, "-m", "server.demo_app"])
    start("control-plane", [sys.executable, "-m", "server.cairnwall"])
    if not wait_port(int(env["CAIRNWALL_API_PORT"])):
        print("[run] control plane did not start", flush=True)
        return stop(procs, 1)
    if caddy:
        pw = env.get("CAIRNWALL_ADMIN_PASSWORD")
        if not pw and env.get("CAIRNWALL_REQUIRE_PASSWORD"):
            print("[run] CAIRNWALL_ADMIN_PASSWORD must be set in this environment.", flush=True)
            return stop(procs, 2)
        if not pw:
            pw = secrets.token_urlsafe(12)
            print(f"[run] CAIRNWALL_ADMIN_PASSWORD not set; generated one for this session: {pw}", flush=True)
        env["CAIRNWALL_ADMIN_HASH"] = subprocess.check_output([caddy, "hash-password", "--plaintext", pw], text=True).strip()
        start("edge (caddy+coraza)", [caddy, "run", "--config", str(ROOT / "engine" / "Caddyfile"), "--adapter", "caddyfile"])
        print(f"\n[run] Protected site : http://localhost:{env['PORT']}/\n"
              f"[run] Console        : http://localhost:{env['PORT']}/cairnwall/  (user: {env.get('CAIRNWALL_ADMIN_USER', 'admin')})\n", flush=True)
    else:
        print("[run] Caddy with the Coraza plugin was not found (bin/caddy[.exe] or CAIRNWALL_CADDY).\n"
              f"[run] Running WITHOUT the WAF edge. Console (no auth, local only): http://127.0.0.1:{env['CAIRNWALL_API_PORT']}/", flush=True)

    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        while True:
            for name, p in procs:
                if p.poll() is not None:
                    print(f"[run] {name} exited with code {p.returncode}; stopping.", flush=True)
                    return stop(procs, 1)
            time.sleep(1)
    except KeyboardInterrupt:
        return stop(procs, 0)


def stop(procs, code):
    for _, p in procs:
        if p.poll() is None:
            p.terminate()
    for _, p in procs:
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
    return code


if __name__ == "__main__":
    sys.exit(main())
