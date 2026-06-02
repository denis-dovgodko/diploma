import subprocess
import json
import os
import logging
from pathlib import Path

try:
    import yaml
except Exception:
    yaml = None

logger = logging.getLogger(__name__)

HUBBLE_RELAY = os.getenv("HUBBLE_RELAY", "hubble-relay.kube-system.svc.cluster.local:80")
MONITORED_APPS_PATH = os.getenv("MONITORED_APPS_PATH", "/apps/rules/monitored.yaml")

def load_monitored_apps():
    if yaml is None:
        logger.warning("PyYAML not installed, cannot load monitored apps config")
        return []
    candidates = [
        MONITORED_APPS_PATH,
        str(Path(__file__).resolve().parent.parent / "rules" / "monitored.yaml")
    ]
    for path in candidates:
        try:
            if not path or not Path(path).exists():
                continue
            with open(path, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            apps = data.get("apps") or []
            if isinstance(apps, list):
                return [str(app).strip() for app in apps if str(app).strip()]
        except Exception as exc:
            logger.warning("Failed to load monitored apps from %s: %s", path, exc)
    return []


def _parse_single_flow(raw: dict) -> dict:
    flow = raw.get("flow", {})
    src = flow.get("source", {})
    dst = flow.get("destination", {})
    l4 = flow.get("l4", {}).get("TCP", {})
    ip = flow.get("IP", {})

    return {
        "time": flow.get("time"),
        "verdict": flow.get("verdict"),
        "type": flow.get("Type"),
        "src_pod": src.get("pod_name"),
        "src_ns": src.get("namespace"),
        "src_labels": src.get("labels", []),
        "dst_pod": dst.get("pod_name"),
        "dst_ns": dst.get("namespace"),
        "dst_labels": dst.get("labels", []),
        "src_ip": ip.get("source"),
        "dst_ip": ip.get("destination"),
        "src_port": l4.get("source_port"),
        "dst_port": l4.get("destination_port"),
        "node": flow.get("node_name"),
        "direction": flow.get("traffic_direction"),
    }

def get_hubble_flows():
    monitored_apps = load_monitored_apps()
    if not monitored_apps:
        monitored_apps = ["backend"]
        logger.debug("No monitored apps configured, falling back to default: %s", monitored_apps)
    flows = []
    seen = set()
    for app in monitored_apps:
        cmd = [
            "hubble", "observe",
            "--server", HUBBLE_RELAY,
            "--output", "json",
            "--to-label", f"k8s:app={app}",
            "--verdict", "FORWARDED",
            "--verdict", "DROPPED",
            "--last", "200" 
        ]
        logger.debug("Running Hubble command: %s", " ".join(cmd))
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1
            )
            try:
                for line in proc.stdout:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                        if "flow" not in event:
                            continue
                        parsed = _parse_single_flow(event)
                        payload = json.dumps(parsed, sort_keys=True)
                        if payload in seen:
                            continue
                        seen.add(payload)
                        flows.append(parsed)
                    except json.JSONDecodeError as e:
                        logger.warning("Bad JSON line from Hubble: %s | %s", line[:50], e)
                        continue
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                logger.warning("Hubble process timed out for app %s, killing it...", app)
                proc.kill()
                proc.wait()
        except Exception as e:
            logger.exception("Failed to execute hubble subprocess for app %s: %s", app, e)

    return flows