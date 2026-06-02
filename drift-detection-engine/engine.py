import logging
import os
from pathlib import Path

try:
    import yaml
except Exception:
    yaml = None

logger = logging.getLogger(__name__)

RULES_PATH = os.getenv("RULES_PATH", "/app/default/golden.yaml")

class DriftEngine:
    def __init__(self):
        self.network_rules = []
        self.allowed_ports = set()
        self.required_network_policy_namespaces = set()
        self.allowed_images = set()
        self.allow_privileged = False
        self.allow_host_network = False
        self.excluded_namespaces = set()
        self.forbid_wildcard_rules = False
        self.forbid_cluster_admin = False
        self.blocked_service_accounts = set()

        base = Path(__file__).resolve().parent
        rules_path = Path(RULES_PATH)
        
        if not rules_path.exists():
            alt_path = (base / ".." / "rules" / "golden.yaml").resolve()
            if alt_path.exists():
                rules_path = alt_path
            else:
                logger.info("golden rules not found at %s, using defaults", rules_path)
                self.allowed_ports = {"80", "443"}
                return
        if yaml is None:
            logger.warning("PyYAML not installed, cannot load golden rules; using defaults")
            self.allowed_ports = {"80", "443"}
            return
        try:
            with open(rules_path, 'r', encoding='utf-8') as fh:
                cfg = yaml.safe_load(fh) or {}
            network = cfg.get('network', {}) or {}
            for n in network.get('rules', []) or []:
                p = n.get('port')
                if p is not None:
                    self.allowed_ports.add(str(p))
                self.network_rules.append(n)
            for ns in network.get('required_policy_namespaces', []) or []:
                self.required_network_policy_namespaces.add(str(ns))
            security = cfg.get('security', {}) or {}
            for img in security.get('allowed_images', []) or []:
                self.allowed_images.add(str(img))
            self.allow_privileged = bool(security.get('allow_privileged', False))
            self.allow_host_network = bool(security.get('allow_host_network', False))
            for ns in security.get('excluded_namespaces', []) or []:
                self.excluded_namespaces.add(str(ns))
            rbac = security.get('rbac', {}) or {}
            self.forbid_wildcard_rules = bool(rbac.get('forbidden_wildcards', False))
            self.forbid_cluster_admin = bool(rbac.get('block_cluster_admin', False))
        except Exception as exc:
            logger.exception("Failed to load golden rules, using defaults: %s", exc)
            self.allowed_ports = {"80", "443"}

    def _extract_app_label(self, labels):
        if not isinstance(labels, (list, tuple)):
            return None
        for l in labels:
            if not isinstance(l, str):
                continue
            for key in ('k8s:app=', 'app=', 'app.kubernetes.io/name='):
                if key in l:
                    return l.split('=')[-1]
        return None

    def _token_match(self, rule_val, app_val, pod_name):
        if rule_val is None:
            return True
        if app_val and rule_val.lower() == app_val.lower():
            return True
        if app_val and rule_val.lower() in app_val.lower():
            return True
        if pod_name and rule_val.lower() in pod_name.lower():
            return True
        return False

    def check_network(self, flows):
        drifts = []
        for flow in flows:
            try:
                raw_port = flow.get("dst_port") or flow.get("destination_port") or flow.get("port") or flow.get("dstPort")
                dst_port = str(raw_port) if raw_port is not None and raw_port != "" else ""
                verdict = flow.get("verdict", "")
                source = flow.get("src_pod") or flow.get("source") or flow.get("src") or "unknown"
                destination = flow.get("dst_pod") or flow.get("destination") or flow.get("dst") or "unknown"   
                src_labels = flow.get('src_labels') or []
                dst_labels = flow.get('dst_labels') or []
                src_app = self._extract_app_label(src_labels)
                dst_app = self._extract_app_label(dst_labels)  
                allowed = False
                src_dst_match = False
                port_match = False
                
                for rule in self.network_rules:
                    rule_src = rule.get('source')
                    rule_dst = rule.get('destination')
                    rule_port = str(rule.get('port')) if rule.get('port') is not None else None
                    src_match = self._token_match(rule_src, src_app, source)
                    dst_match = self._token_match(rule_dst, dst_app, destination)
                    rule_port_match = (rule_port is None) or (rule_port == dst_port)
                    if src_match and dst_match:
                        src_dst_match = True
                    if src_match and dst_match and rule_port_match:
                        port_match = True
                    if dst_match and rule_port_match and src_match:
                        allowed = True
                        break
                if not allowed:
                    if src_dst_match and not port_match:
                        reason = 'Port does not match golden rule for this app pair'
                        violation = 'PORT_MISMATCH'
                    elif not src_dst_match:
                        reason = 'Source app label does not match golden rule - malicious peer or mislabelled pod'
                        violation = 'APP_LABEL_MISMATCH'
                    else:
                        reason = 'Flow does not match any golden network rule'
                        violation = 'NETWORK_RULE_VIOLATION'
                    drifts.append({
                        'type': 'NETWORK_RULE_VIOLATION',
                        'violation': violation,
                        'reason': reason,
                        'src': source,
                        'src_app': src_app,
                        'dst': destination,
                        'dst_app': dst_app,
                        'port': dst_port,
                        'verdict': verdict
                    })
                else:
                    if verdict == 'DROPPED':
                        drifts.append({
                            'type': 'NETWORK_POLICY_VIOLATION',
                            'reason': 'Traffic was dropped by policy',
                            'source': source,
                            'destination': destination,
                            'port': dst_port
                        })
            except Exception as e:
                drifts.append({
                    "type": "PARSE_ERROR",
                    "message": str(e)
                })
        return drifts

    def check_security(self, pods):
        drifts = []

        excluded = {
            str(ns).strip().lower()
            for ns in (self.excluded_namespaces or [])
        }

        def norm_ns(pod):
            return str(
                pod.get("metadata", {}).get("namespace")
                or pod.get("namespace")
                or ""
            ).strip().lower()

        def norm_name(pod):
            return (
                pod.get("metadata", {}).get("name")
                or pod.get("name")
                or ""
            )

        def norm_spec(pod):
            spec = pod.get("spec") or {}
            return (
                spec.get("template", {}).get("spec")
                or spec
            )
        
        def get(obj, attr, default=None):
            if isinstance(obj, dict):
                return obj.get(attr, default)
            return getattr(obj, attr, default)
        
        for pod in pods:
            try:
                ns = norm_ns(pod)
                name = norm_name(pod)
                spec = norm_spec(pod)

                if not name:
                    name = "unknown"

                if ns in excluded:
                    continue

                host_network = bool(
                    spec.get("hostNetwork")
                    or pod.get("hostNetwork")
                    or False
                )

                if host_network and not self.allow_host_network:
                    drifts.append({
                        "type": "HOST_NETWORK_POD",
                        "pod": name,
                        "namespace": ns
                    })

                pod_sec = (
                    get(spec, "securityContext")
                    or get(spec, "template", {}).get("spec", {}).get("securityContext")
                    or get(pod, "securityContext")
                    or {}
                )

                containers = (
                    get(spec, "containers")
                    or get(spec, "template", {}).get("spec", {}).get("containers")
                    or get(pod, "containers")
                    or []
                )

                for c in containers:
                    image = c.get("image")
                    c_sec = get(c, "securityContext") or pod_sec or {}
                    def safe_get(obj, key, default=None):
                        if isinstance(obj, dict):
                            return obj.get(key, default)
                        return getattr(obj, key, default)

                    privileged = bool(safe_get(c_sec, "privileged", False))
                    run_as_user = safe_get(c_sec, "runAsUser")
                    run_as_non_root = safe_get(c_sec, "runAsNonRoot")
                    effective_run_as_user = run_as_user if run_as_user is not None else safe_get(pod_sec, "runAsUser")
                    effective_run_as_non_root = run_as_non_root if run_as_non_root is not None else safe_get(pod_sec, "runAsNonRoot")

                    has_any_sc = (effective_run_as_user is not None or effective_run_as_non_root is not None)

                    if not has_any_sc:
                        run_as_root = True
                    else:
                        run_as_root = (
                            effective_run_as_user == 0
                            or effective_run_as_non_root is False
                        )

                    if self.allowed_images:
                        if not any(
                            image == allowed or image.startswith(allowed + ":")
                            for allowed in self.allowed_images
                        ):
                            drifts.append({
                                "type": "UNEXPECTED_IMAGE",
                                "pod": name,
                                "namespace": ns,
                                "image": image
                            })

                    if privileged and not self.allow_privileged:
                        drifts.append({
                            "type": "PRIVILEGED_POD",
                            "pod": name,
                            "namespace": ns
                        })

                    if run_as_root:
                        drifts.append({
                            "type": "RUN_AS_ROOT",
                            "pod": name,
                            "namespace": ns
                        })

            except Exception as e:
                drifts.append({
                    "type": "POD_PARSE_ERROR",
                    "pod": norm_name(pod),
                    "message": str(e)
                })

        return drifts

    def check_rbac(self, bindings, roles):
        drifts = []
        system_prefixes = ('system:', 'helm-', 'cilium-', 'hubble-', 'hcloud-')
        system_names = ('cluster-admin', 'kube-proxy')
        if self.forbid_wildcard_rules:
            for role in roles:
                role_name = role.get('name', '') or ''
                if role_name.startswith(system_prefixes) or role_name in system_names:
                    continue
                verbs = role.get('verbs', [])
                resources = role.get('resources', [])
                if '*' in verbs or '*' in resources:
                    drifts.append({
                        "type": "RBAC_WILDCARD_RULE",
                        "role_type": role.get('type'),
                        "role_name": role.get('name'),
                        "namespace": role.get('namespace'),
                        "has_wildcard_verbs": '*' in verbs,
                        "has_wildcard_resources": '*' in resources
                    })
        if self.forbid_cluster_admin:
            for binding in bindings:
                binding_name = binding.get('name', '') or ''
                role_ref = binding.get('role', '') or ''
                if binding_name.startswith(system_prefixes) or binding_name in system_names:
                    continue
                if role_ref.startswith(system_prefixes):
                    continue
                if binding.get('role') == 'cluster-admin':
                    drifts.append({
                        "type": "CLUSTER_ADMIN_ASSIGNED",
                        "binding_type": binding.get('type'),
                        "binding_name": binding.get('name'),
                        "subject_name": binding.get('subject_name'),
                        "subject_kind": binding.get('subject_kind'),
                        "namespace": binding.get('namespace')
                    })
        return drifts

    def check_network_policies(self, policies):
        drifts = []
        ns_with_policies = set()

        for policy in policies:
            ns_with_policies.add(policy.get('namespace'))

        for ns in self.required_network_policy_namespaces:
            if ns not in ns_with_policies:
                drifts.append({
                    "type": "MISSING_NETWORK_POLICY",
                    "namespace": ns,
                    "reason": "Required namespace has no NetworkPolicy"
                })

        for policy in policies:
            print(f"DEBUG: Checking policy={policy.get('name')} in ns={policy.get('namespace')}")
            for rule in policy.get('ingress', []):
                print(f"DEBUG: Rule Ingress from={rule.get('from')}")
            for rule in policy.get('egress', []):
                print(f"DEBUG: Rule Egress to={rule.get('to')}")
            def get_restricted_cidr(rule, key):
                items = rule.get(key, [])
                for item in items:
                    if item.get('podSelector') or item.get('namespaceSelector'):
                        return None
                    if item.get('ipBlock'):
                        cidr = item['ipBlock'].get('cidr')
                        if cidr != '0.0.0.0/0':
                            return None
                        return cidr
                return '0.0.0.0/0'

            for ingress_rule in policy.get('ingress', []):
                cidr = get_restricted_cidr(ingress_rule, 'from')
                if cidr is not None:
                    drifts.append({
                        "type": "UNRESTRICTED_INGRESS",
                        "policy_name": policy.get('name'),
                        "namespace": policy.get('namespace'),
                        "cidr": cidr
                    })

            for egress_rule in policy.get('egress', []):
                cidr = get_restricted_cidr(egress_rule, 'to')
                if cidr is not None:
                    drifts.append({
                        "type": "UNRESTRICTED_EGRESS",
                        "policy_name": policy.get('name'),
                        "namespace": policy.get('namespace'),
                        "cidr": cidr
                    })

        return drifts