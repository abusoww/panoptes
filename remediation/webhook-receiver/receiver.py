import asyncio
import logging
import os
import re
import subprocess
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

import yaml
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

with open(os.path.join(os.path.dirname(__file__), "config.yaml"), "r") as f:
    CONFIG = yaml.safe_load(f)

COOLDOWN_DURATION = timedelta(minutes=CONFIG["cooldown"]["duration_minutes"])
PLAYBOOK_DIR = CONFIG["ansible"]["playbook_dir"]
INVENTORY = CONFIG["ansible"]["inventory"]

logging.basicConfig(
    filename=CONFIG["logging"]["file"],
    level=getattr(logging, CONFIG["logging"]["level"], logging.INFO),
    format="%(asctime)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("remediation")

console_handler = logging.StreamHandler()
console_handler.setLevel(getattr(logging, CONFIG["logging"]["level"], logging.INFO))
console_handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
logger.addHandler(console_handler)

app = FastAPI(title="Panoptes Remediation Webhook Receiver")

PLAYBOOK_MAP = {
    "disk_cleanup": "playbooks/disk_cleanup.yml",
    "restart_service": "playbooks/restart_service.yml",
    "clear_memory": "playbooks/clear_memory.yml",
    "rotate_logs": "playbooks/rotate_logs.yml",
    "docker_cleanup": "playbooks/docker_cleanup.yml",
}

cooldowns: dict[str, datetime] = {}
history: list[dict[str, Any]] = []
MAX_HISTORY = 50

_cooldowns_lock = threading.Lock()
_history_lock = threading.Lock()


def validate_input(value: str) -> str:
    if not value or value.startswith("-") or not re.fullmatch(r"[a-zA-Z0-9_.:@-]+", value):
        raise ValueError(f"Invalid input: {value}")
    return value


def is_in_cooldown(host: str, remediation: str) -> bool:
    key = f"{host}:{remediation}"
    with _cooldowns_lock:
        if key in cooldowns:
            if datetime.now(timezone.utc) - cooldowns[key] < COOLDOWN_DURATION:
                return True
            del cooldowns[key]
    return False


def set_cooldown(host: str, remediation: str) -> None:
    key = f"{host}:{remediation}"
    with _cooldowns_lock:
        cooldowns[key] = datetime.now(timezone.utc)


def try_acquire_cooldown(host: str, remediation: str) -> bool:
    key = f"{host}:{remediation}"
    now = datetime.now(timezone.utc)
    with _cooldowns_lock:
        started = cooldowns.get(key)
        if started is not None and now - started < COOLDOWN_DURATION:
            return False
        cooldowns[key] = now
        return True


def run_playbook(playbook: str, target_host: str, extra_vars: dict | None = None) -> dict:
    playbook_path = os.path.join(PLAYBOOK_DIR, os.path.basename(playbook))
    validate_input(target_host)
    cmd = [
        "ansible-playbook",
        playbook_path,
        "-i", INVENTORY,
        "--extra-vars", f"target_host={target_host}",
    ]
    if extra_vars:
        for k, v in extra_vars.items():
            validate_input(v)
            cmd.extend(["--extra-vars", f"{k}={v}"])

    logger.info("Running: %s", " ".join(cmd))

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300,
        )
        # ansible-playbook exits 0 when the target is missing from the inventory.
        if result.returncode == 0 and "no hosts matched" in result.stdout:
            logger.error("Host %s is not in the Ansible inventory", target_host)
            return {
                "returncode": -1,
                "stdout": result.stdout,
                "stderr": f"Host {target_host} is not in the Ansible inventory",
            }
        if result.returncode != 0:
            logger.error(
                "Playbook %s failed with code %s: %s",
                playbook, result.returncode, (result.stdout + result.stderr)[-2000:],
            )
        return {
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }
    except subprocess.TimeoutExpired:
        logger.error("Playbook timed out: %s", playbook)
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": "Playbook execution timed out after 300 seconds",
        }
    except FileNotFoundError:
        logger.error("ansible-playbook binary not found")
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": "ansible-playbook binary not found",
        }


def add_history(entry: dict) -> None:
    with _history_lock:
        history.insert(0, entry)
        while len(history) > MAX_HISTORY:
            history.pop()


@app.post("/webhook")
async def webhook(request: Request):
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"error": "invalid json"})

    if not isinstance(payload, dict):
        return JSONResponse(status_code=400, content={"error": "invalid payload"})

    alerts = payload.get("alerts")
    if alerts is None:
        alerts = []
    if not isinstance(alerts, list):
        return JSONResponse(status_code=400, content={"error": "invalid payload"})

    results = []

    for alert in alerts:
        labels = alert.get("labels", {})
        annotations = alert.get("annotations", {})
        remediation = labels.get("remediation", annotations.get("remediation", ""))
        instance = labels.get("instance", "localhost")
        # "instance" is the scrape address (e.g. a container name), so prefer the real hostname.
        target_host = labels.get("hostname") or instance.split(":")[0]
        alert_name = labels.get("alertname", "unknown")
        service_name = (
            labels.get("service_name")
            or labels.get("name")
            or labels.get("job")
            or "unknown"
        )
        status = alert.get("status", payload.get("status", "firing"))

        if status != "firing":
            results.append({
                "alert": alert_name,
                "status": "skipped",
                "reason": f"alert status is {status}",
            })
            continue

        if not remediation:
            logger.warning("No remediation label for alert: %s", alert_name)
            results.append({
                "alert": alert_name,
                "status": "skipped",
                "reason": "no remediation label",
            })
            continue

        # Remote agents choose their own hostname, which could collide with one of ours.
        if labels.get("tenant"):
            results.append({
                "alert": alert_name,
                "status": "skipped",
                "reason": "tenant alerts are not remediated",
            })
            continue

        if remediation not in PLAYBOOK_MAP:
            logger.warning("Unknown remediation: %s", remediation)
            results.append({
                "alert": alert_name,
                "status": "skipped",
                "reason": f"unknown remediation: {remediation}",
            })
            continue

        extra_vars = {}
        cooldown_action = remediation
        if remediation == "restart_service":
            extra_vars["service_name"] = service_name
            cooldown_action = f"{remediation}:{service_name}"

        try:
            validate_input(target_host)
            for v in extra_vars.values():
                validate_input(v)
        except ValueError as exc:
            logger.warning("Skipping alert %s: %s", alert_name, exc)
            results.append({
                "alert": alert_name,
                "status": "skipped",
                "reason": str(exc),
            })
            continue

        if not try_acquire_cooldown(target_host, cooldown_action):
            logger.info("Cooldown active for %s on %s", cooldown_action, target_host)
            results.append({
                "alert": alert_name,
                "status": "skipped",
                "reason": "cooldown active",
            })
            continue

        logger.info("Executing %s for alert %s on %s", remediation, alert_name, target_host)

        playbook_result = await asyncio.to_thread(
            run_playbook, PLAYBOOK_MAP[remediation], target_host, extra_vars
        )

        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "alert": alert_name,
            "remediation": remediation,
            "target_host": target_host,
            "returncode": playbook_result["returncode"],
            "status": "success" if playbook_result["returncode"] == 0 else "failed",
        }
        add_history(entry)

        results.append({
            "alert": alert_name,
            "remediation": remediation,
            "target_host": target_host,
            "status": entry["status"],
        })

    return JSONResponse(content={"results": results})


@app.get("/health")
async def health():
    return {"status": "healthy"}


@app.get("/history")
async def get_history():
    with _history_lock:
        return {"history": list(history)}


@app.get("/cooldowns")
async def get_cooldowns():
    now = datetime.now(timezone.utc)
    active = {}
    expired_keys = []

    with _cooldowns_lock:
        for key, timestamp in cooldowns.items():
            elapsed = now - timestamp
            if elapsed < COOLDOWN_DURATION:
                remaining = COOLDOWN_DURATION - elapsed
                active[key] = {
                    "started": timestamp.isoformat(),
                    "remaining_seconds": int(remaining.total_seconds()),
                }
            else:
                expired_keys.append(key)

        for key in expired_keys:
            del cooldowns[key]

    return {"cooldowns": active}
