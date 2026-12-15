"""Step 1 environment check.  Run from the project root:  python scripts/verify_env.py"""
from __future__ import annotations

import importlib
import shutil
import socket
import sys
from pathlib import Path

# Make "import app" work when the script is run directly.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

OK, WARN, FAIL = "[ OK ]", "[WARN]", "[FAIL]"
failures = 0


def report(status: str, message: str) -> None:
    global failures
    if status == FAIL:
        failures += 1
    print(f"{status} {message}")


# 1. Python version -----------------------------------------------------------
if sys.version_info >= (3, 10):
    report(OK, f"Python {sys.version.split()[0]}")
else:
    report(FAIL, f"Python 3.10+ required, found {sys.version.split()[0]}")

# 2. Required packages --------------------------------------------------------
required = {
    "dnslib": "dnslib", "dns": "dnspython", "flask": "Flask",
    "flask_login": "Flask-Login", "sqlalchemy": "SQLAlchemy", "requests": "requests",
    "apscheduler": "APScheduler", "dotenv": "python-dotenv", "pytest": "pytest",
    "psutil": "psutil", "pandas": "pandas", "matplotlib": "matplotlib",
}
from importlib import metadata  # noqa: E402

for module, dist in required.items():
    try:
        importlib.import_module(module)
        report(OK, f"{dist} {metadata.version(dist)}")
    except Exception as exc:  # missing or broken install
        report(FAIL, f"{dist} not importable ({exc}). Run: pip install -r requirements.txt")

try:
    importlib.import_module("sklearn")
    report(OK, f"scikit-learn {metadata.version('scikit-learn')} (optional ML module available)")
except ImportError:
    report(WARN, "scikit-learn not installed (optional; only needed for the ML classifier)")

# 3. Configuration ------------------------------------------------------------
try:
    from app.config import BASE_DIR, load_settings

    cfg = load_settings()
    report(OK, f"Config loaded (env={cfg.env}, dns={cfg.dns_bind_host}:{cfg.dns_bind_port}, "
               f"upstream={cfg.upstream_mode}://{cfg.upstream_host}:{cfg.upstream_port})")
    if cfg.secret_key.startswith("change-me"):
        report(WARN, "SECRET_KEY is still the default; set a real value in .env before deployment")
    (BASE_DIR / "data").mkdir(exist_ok=True)
    (BASE_DIR / "logs").mkdir(exist_ok=True)
    report(OK, "data/ and logs/ folders ready")

    # 4. Development DNS port free? ------------------------------------------
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.bind((cfg.dns_bind_host, cfg.dns_bind_port))
        report(OK, f"UDP port {cfg.dns_bind_port} is free on {cfg.dns_bind_host}")
    except OSError as exc:
        report(FAIL, f"Cannot bind UDP {cfg.dns_bind_host}:{cfg.dns_bind_port} ({exc}). "
                     "Pick another DNS_BIND_PORT in .env")
    finally:
        probe.close()
except Exception as exc:
    report(FAIL, f"Configuration problem: {exc}")

# 5. Command-line tools -------------------------------------------------------
for tool, needed, hint in [
    ("git", True, "install git"),
    ("dig", True, "Linux: sudo apt install dnsutils (Windows: use nslookup or WSL)"),
    ("docker", False, "needed later for packaging; install Docker when we reach that step"),
]:
    if shutil.which(tool):
        report(OK, f"{tool} found")
    else:
        report(FAIL if needed else WARN, f"{tool} not found: {hint}")

print()
if failures:
    print(f"{failures} check(s) failed. Fix the [FAIL] lines above and run this script again.")
    sys.exit(1)
print("Environment ready. Step 1 verified.")
