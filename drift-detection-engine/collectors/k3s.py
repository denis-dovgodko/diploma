import logging
from kubernetes import client, config

logger = logging.getLogger(__name__)

try:
    config.load_incluster_config()
    logger.info("Successfully loaded in-cluster Kubernetes configuration")
except Exception as e:
    logger.error("Failed to load in-cluster config, attempting local kubeconfig: %s", e)
    try:
        config.load_kube_config()
    except Exception as kube_err:
        logger.critical("No valid Kubernetes configuration found: %s", kube_err)


def get_k8s_pods():
    try:
        v1 = client.CoreV1Api()
        pods = v1.list_pod_for_all_namespaces()
        result = []
        for pod in pods.items:
            containers = []
            for c in pod.spec.containers or []:
                containers.append({
                    "name": c.name,
                    "image": c.image,
                    "securityContext": {
                        "privileged": getattr(c.security_context, "privileged", None),
                        "runAsUser": getattr(c.security_context, "run_as_user", None),
                        "runAsNonRoot": getattr(c.security_context, "run_as_non_root", None),
                    }
                })
            result.append({
                "name": pod.metadata.name,
                "namespace": pod.metadata.namespace,
                "hostNetwork": getattr(pod.spec, "host_network", False),
                "securityContext": {
                    "runAsUser": getattr(pod.spec.security_context, "run_as_user", None),
                    "runAsNonRoot": getattr(pod.spec.security_context, "run_as_non_root", None),
                },
                "containers": containers
            })
        return result
    except Exception:
        logger.exception("Failed to load Kubernetes pods")
        return []

def get_rbac_rules():
    result = []
    try:
        rbac_api = client.RbacAuthorizationV1Api()
        try:
            crbs = rbac_api.list_cluster_role_binding()
            for crb in crbs.items:
                for subject in crb.subjects or []:
                    result.append({
                        "type": "ClusterRoleBinding",
                        "name": crb.metadata.name,
                        "namespace": None,
                        "role": crb.role_ref.name,
                        "subject_name": subject.name,
                        "subject_kind": subject.kind,
                        "subject_namespace": subject.namespace
                    })
        except Exception as e:
            logger.warning("Failed to fetch ClusterRoleBindings: %s", e)
        try:
            rbs = rbac_api.list_role_binding_for_all_namespaces()
            for rb in rbs.items:
                for subject in rb.subjects or []:
                    result.append({
                        "type": "RoleBinding",
                        "name": rb.metadata.name,
                        "namespace": rb.metadata.namespace,
                        "role": rb.role_ref.name,
                        "subject_name": subject.name,
                        "subject_kind": subject.kind,
                        "subject_namespace": subject.namespace
                    })
        except Exception as e:
            logger.warning("Failed to fetch RoleBindings: %s", e)
        return result
    except Exception:
        logger.exception("Failed to initialize RBAC API client")
        return []

def get_cluster_roles():
    result = []
    try:
        rbac_api = client.RbacAuthorizationV1Api()
        try:
            crs = rbac_api.list_cluster_role()
            for cr in crs.items:
                for rule in cr.rules or []:
                    result.append({
                        "type": "ClusterRole",
                        "name": cr.metadata.name,
                        "namespace": None,
                        "verbs": rule.verbs or [],
                        "resources": rule.resources or [],
                        "api_groups": rule.api_groups or []
                    })
        except Exception as e:
            logger.warning("Failed to fetch ClusterRoles: %s", e)
        try:
            rs = rbac_api.list_role_for_all_namespaces()
            for r in rs.items:
                for rule in r.rules or []:
                    result.append({
                        "type": "Role",
                        "name": r.metadata.name,
                        "namespace": r.metadata.namespace,
                        "verbs": rule.verbs or [],
                        "resources": rule.resources or [],
                        "api_groups": rule.api_groups or []
                    })
        except Exception as e:
            logger.warning("Failed to fetch Roles: %s", e)
        return result
    except Exception:
        logger.exception("Failed to initialize RBAC Roles API client")
        return []
def get_network_policies():
    result = []
    try:
        net_api = client.NetworkingV1Api()
        try:
            nps = net_api.list_network_policy_for_all_namespaces()
            for np in nps.items:
                ingress_rules = []
                egress_rules = []
                for ing_rule in np.spec.ingress or []:
                    from_list = []
                    peers = getattr(ing_rule, 'from_', None) or getattr(ing_rule, 'from', [])
                    
                    for peer in peers or []:
                        item = {}
                        if getattr(peer, 'ip_block', None):
                            item['ipBlock'] = {'cidr': peer.ip_block.cidr}
                        if getattr(peer, 'pod_selector', None):
                            item['podSelector'] = peer.pod_selector.match_labels or {}
                        if getattr(peer, 'namespace_selector', None):
                            item['namespaceSelector'] = peer.namespace_selector.match_labels or {}
                        from_list.append(item)
                    
                    ingress_rules.append({"from": from_list, "ports": ing_rule.ports or []})

                for eg_rule in np.spec.egress or []:
                    to_list = []
                    peers = getattr(eg_rule, 'to', [])
                    for peer in peers or []:
                        item = {}
                        if getattr(peer, 'ip_block', None):
                            item['ipBlock'] = {'cidr': peer.ip_block.cidr}
                        if getattr(peer, 'pod_selector', None):
                            item['podSelector'] = True
                        if getattr(peer, 'namespace_selector', None):
                            item['namespaceSelector'] = True
                        to_list.append(item)
                        
                    egress_rules.append({"to": to_list, "ports": eg_rule.ports or []})
                result.append({
                    "name": np.metadata.name,
                    "namespace": np.metadata.namespace,
                    "pod_selector": np.spec.pod_selector.match_labels or {},
                    "policy_types": np.spec.policy_types or [],
                    "ingress": ingress_rules,
                    "egress": egress_rules
                })
        except Exception as e:
            logger.warning("Failed to fetch NetworkPolicies: %s", e)

        return result
    except Exception:
        logger.exception("Failed to initialize Network API client")
        return []