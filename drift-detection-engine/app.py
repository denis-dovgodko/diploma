import json
import logging
import os
import time
import threading 
from flask import Flask, jsonify

from engine import DriftEngine
from collectors.hubble import get_hubble_flows
from collectors.k3s import get_k8s_pods, get_rbac_rules, get_cluster_roles, get_network_policies

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s %(levelname)s %(message)s"
)

logging.getLogger("kubernetes").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)

RULES_PATH = os.getenv("RULES_PATH", "/app/default/golden.yaml")
SCAN_INTERVAL = int(os.getenv("SCAN_INTERVAL", "180"))

app = Flask(__name__)
engine = DriftEngine()

latest_results = {}
lock = threading.Lock()

def emit_drift_logs(category, drifts):
    for drift in drifts:
        entry = {"category": category}
        entry.update(drift)
        logger.info("DRIFT %s", json.dumps(entry, ensure_ascii=False))

def scanner():
    global latest_results
    while True:
        try:
            flows = get_hubble_flows()
            pods = get_k8s_pods()
            rbac_bindings = get_rbac_rules()
            rbac_roles = get_cluster_roles()
            network_policies = get_network_policies()
            logger.debug("Fetched %d flows, %d pods, %d rbac_bindings, %d rbac_roles, %d netpols",
                        len(flows), len(pods), len(rbac_bindings), len(rbac_roles), len(network_policies))
            network_drifts = engine.check_network(flows)
            logger.debug("Network drifts count=%d", len(network_drifts))
            if network_drifts:
                emit_drift_logs("network", network_drifts)
            security_drifts = engine.check_security(pods)
            logger.debug("Security drifts count=%d", len(security_drifts))
            if security_drifts:
                emit_drift_logs("security", security_drifts)
            rbac_drifts = engine.check_rbac(rbac_bindings, rbac_roles)
            logger.debug("RBAC drifts count=%d", len(rbac_drifts))
            if rbac_drifts:
                emit_drift_logs("rbac", rbac_drifts)
            netpol_drifts = engine.check_network_policies(network_policies)
            logger.debug("NetworkPolicy drifts count=%d", len(netpol_drifts))
            if netpol_drifts:
                emit_drift_logs("network_policy", netpol_drifts)
            results = {
                "network": network_drifts,
                "security": security_drifts,
                "rbac": rbac_drifts,
                "network_policy": netpol_drifts
            }
            with lock:
                latest_results = results
        except Exception as e:
            logger.exception("Error during scanner execution")
            with lock:
                latest_results = {
                    "error": [{
                        "type": "ENGINE_ERROR",
                        "message": str(e)
                    }]
                }
        time.sleep(SCAN_INTERVAL)

# @app.route("/drift", methods=["GET"])
# def drift():
#     with lock:
#         total_drifts = 0
#         if isinstance(latest_results, dict):
#             for items in latest_results.items():
#                 if isinstance(items, list):
#                     total_drifts += len(items)
#         else:
#             total_drifts = len(latest_results)

#         return jsonify({
#             "drift_count": total_drifts,
#             "drifts": latest_results
#         })

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})

if __name__ == "__main__":
    threading.Thread(target=scanner, daemon=True).start()
    app.run(host="0.0.0.0", port=8080)