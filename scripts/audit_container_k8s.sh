#!/usr/bin/env bash
set -uo pipefail

PASS=0
FAIL=0
WARN=0

log_pass() { echo -e "\e[32m[PASS]\e[0m $1"; ((PASS++)); }
log_fail() { echo -e "\e[31m[FAIL]\e[0m $1"; ((FAIL++)); }
log_warn() { echo -e "\e[33m[WARN]\e[0m $1"; ((WARN++)); }

echo "============================================================"
echo "  CONTAINER & KUBERNETES 99% HARDENING AUDITOR"
echo "============================================================"

if command -v docker &>/dev/null; then
  echo -e "\n[*] Auditing Docker Runtime..."

  if [[ -f /etc/docker/daemon.json ]]; then
    grep -q '"no-new-privileges": true' /etc/docker/daemon.json && \
      log_pass "Docker daemon enforces no-new-privileges" || \
      log_fail "Docker daemon missing 'no-new-privileges: true'"

    grep -q '"icc": false' /etc/docker/daemon.json && \
      log_pass "Docker inter-container communication (icc) disabled" || \
      log_fail "Docker icc is not disabled in /etc/docker/daemon.json"
  else
    log_fail "/etc/docker/daemon.json not found"
  fi

  CONTAINERS=$(docker ps -q 2>/dev/null || true)
  if [[ -n "$CONTAINERS" ]]; then
    for cid in $CONTAINERS; do
      cname=$(docker inspect --format '{{.Name}}' "$cid" | sed 's/^\/\|\/$//g')
      priv=$(docker inspect --format '{{.HostConfig.Privileged}}' "$cid")
      user=$(docker inspect --format '{{.Config.User}}' "$cid")
      ro=$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$cid")
      sock=$(docker inspect --format '{{range .Mounts}}{{.Source}} {{end}}' "$cid" | grep -c "docker.sock" || true)

      [[ "$priv" == "false" ]] && log_pass "[$cname] Not privileged" || log_fail "[$cname] Running in PRIVILEGED mode"
      [[ -n "$user" && "$user" != "root" && "$user" != "0" ]] && log_pass "[$cname] Non-root user ($user)" || log_fail "[$cname] Running as ROOT"
      [[ "$ro" == "true" ]] && log_pass "[$cname] Read-only rootfs enabled" || log_fail "[$cname] Writable root filesystem"
      [[ "$sock" -eq 0 ]] && log_pass "[$cname] No docker.sock mounted" || log_fail "[$cname] CRITICAL: docker.sock mounted"
    done
  else
    log_warn "No running Docker containers found."
  fi
else
  log_warn "Docker CLI not installed; skipping Docker checks."
fi

if command -v kubectl &>/dev/null && kubectl cluster-info &>/dev/null; then
  echo -e "\n[*] Auditing Kubernetes Cluster..."

  NS_LIST=$(kubectl get ns -o jsonpath='{.items[*].metadata.name}')
  for ns in $NS_LIST; do
    [[ "$ns" =~ ^(kube-system|kube-public|kube-node-lease)$ ]] && continue
    pss=$(kubectl get ns "$ns" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}' 2>/dev/null || true)
    [[ "$pss" == "restricted" ]] && \
      log_pass "Namespace [$ns] enforces PSS: restricted" || \
      log_fail "Namespace [$ns] does NOT enforce PSS: restricted"

    np_count=$(kubectl get networkpolicy -n "$ns" --no-headers 2>/dev/null | wc -l)
    [[ "$np_count" -gt 0 ]] && \
      log_pass "Namespace [$ns] has $np_count NetworkPolicy object(s)" || \
      log_fail "Namespace [$ns] has NO NetworkPolicies"
  done

  ADMIN_SA=$(kubectl get clusterrolebindings -o jsonpath='{range .items[?(@.roleRef.name=="cluster-admin")]}{.metadata.name}: {.subjects[*].kind}/{.subjects[*].name}{"\n"}{end}' | grep -i "ServiceAccount" || true)
  if [[ -z "$ADMIN_SA" ]]; then
    log_pass "No ServiceAccounts bound to cluster-admin"
  else
    log_fail "ServiceAccounts bound to cluster-admin: $ADMIN_SA"
  fi

  BAD_PODS=$(kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name} hostNet={.spec.hostNetwork} hostPID={.spec.hostPID} hostIPC={.spec.hostIPC}{"\n"}{end}' | grep -E "true" | grep -v "^kube-system/" || true)
  if [[ -z "$BAD_PODS" ]]; then
    log_pass "No non-system pods sharing hostNetwork, hostPID, or hostIPC"
  else
    log_fail "Pods sharing host namespaces: $BAD_PODS"
  fi
else
  log_warn "kubectl not configured or cluster unreachable; skipping Kubernetes checks."
fi

TOTAL=$((PASS + FAIL))
echo -e "\n============================================================"
if [[ "$TOTAL" -gt 0 ]]; then
  SCORE=$(( (PASS * 100) / TOTAL ))
  echo "  AUDIT SUMMARY: PASS=$PASS | FAIL=$FAIL | WARN=$WARN"
  echo "  HARDENING SCORE: ${SCORE}%"
else
  echo "  AUDIT SUMMARY: No active targets audited."
fi
echo "============================================================"
[[ "$FAIL" -eq 0 ]] && exit 0 || exit 1
