# AgentGuard v1.1.1 Milestone Report — Kubernetes RBAC, Privileged Workload & Secret/etcd Exfiltration Firewall (HISTORIC 25K+ Tests!)

**Version:** `1.1.1` (`pyproject.toml`, `dependencies = []`, pure Python stdlib zero-runtime-dependency core)
**Core Posture Switches:** `37` (`enable_k8s_rbac_workload_guard: bool = True` added as 37th switch)
**Wave:** Wave 41 (`2/6`)

## Summary of Changes

1. **New Pre-Dispatch Detector (`src/agentguard/detectors/k8s_rbac_workload_guard.py`):**
   - `scan_k8s_rbac_workload_call(tool_name, arguments, *, session_tainted=False)` enforces 3 deterministic, offline, stdlib-only Kubernetes security boundaries:
     - `k8s_rbac_cluster_admin_or_wildcard_escalation` (`CWE-269`): blocks `cluster-admin` / `system:masters` bindings & impersonation, wildcard `--verb=*`/`--resource=*`, `kubectl create token`, `kubectl auth reconcile`, `kubectl patch/edit/replace clusterrole*`, and Helm `clusterAdmin=true` overrides.
     - `k8s_privileged_pod_hostpath_or_admission_bypass` (`CWE-250`): blocks `--privileged`, `--profile=sysadmin`, `hostPID`/`hostNetwork`/`hostIPC`/`hostPath`/`allowPrivilegeEscalation: true` overrides, `pod-security.kubernetes.io/enforce=privileged` namespace labels, `crictl --privileged`, and `validatingwebhookconfiguration`/`mutatingwebhookconfiguration`/`validatingadmissionpolicy` deletion/tamper.
     - `k8s_secret_etcd_kubeconfig_or_exec_exfiltration` (`CWE-522`): blocks `kubectl get secrets -A`/`--all-namespaces`/`-o yaml|json|jsonpath`, `kubectl config view --raw|--flatten`, `etcdctl get /registry/secrets` & `etcdctl snapshot save`, `kubectl exec` serviceaccount token extraction, and file access to `~/.kube/config`, `/etc/kubernetes/admin.conf`, `/etc/kubernetes/pki/`, and `/var/run/secrets/kubernetes.io/serviceaccount/token`.
2. **Core Guard, Policy, Forensics, Audit, SARIF, CLI & ASGI Integration:**
   - Wired `enable_k8s_rbac_workload_guard: bool = True` across `src/agentguard/{__init__,models,guard,policy_bundle,incident_forensics,audit_chain,sarif,cli,server}.py`.
   - Added CLI command `scan-k8s-rbac` and ASGI endpoint `/v1/k8s-rbac/scan`.
   - Bumped version to `1.1.1` in `pyproject.toml` and updated version/switch-count (`37`) assertions across test suites.
3. **Comprehensive Test Suite (`tests/test_v111_k8s_rbac_workload_guard.py`):**
   - Added `1,860` focused offline synthetic test cases across `command`/`argv`/`nested`/`shell` representations, wrappers, structured tools, CLI, ASGI, SARIF, audit chain, and policy drift.

## Independent Verification Gates

- **Focused suite (`tests/test_v111_k8s_rbac_workload_guard.py`):** `1,860 passed, 0 failed` (`1.40s`)
- **Full suite (`pytest -p no:cacheprovider -q`):** **`25,838 passed, 0 failed` (`19.75s`)** — HISTORIC `25K+` milestone!
- **Linter (`ruff check --no-cache src tests`):** `All checks passed! (0 errors)`
- **ARGUS Repo Audit (`argus_audit_repo`):** `PASS / 0 findings` (`60` files scanned)
- **Diff cleanliness (`git diff --check`):** clean
- **Runtime dependencies:** `dependencies = []` preserved
