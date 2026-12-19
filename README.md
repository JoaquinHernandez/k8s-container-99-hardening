# k8s-container-99-hardening
# k8s-container-99-hardening

Zero Trust container and Kubernetes security auditing and hardening suite engineered to achieve **99%+ CIS Benchmark & Pod Security Standards (Restricted)** compliance.

## Security Controls Covered
- **Build & Supply Chain:** Multi-stage distroless builds, digest pinning, SBOM generation (Syft), vulnerability gating (Trivy), and keyless signing (Cosign).
- **Runtime Isolation:** Non-root execution (`UID 65532`), read-only root filesystem, `ALL` Linux capabilities dropped, `allowPrivilegeEscalation: false`, and `RuntimeDefault` Seccomp.
- **Cluster & Network:** Default-DROP Ingress/Egress `NetworkPolicy`, PSS `restricted` namespace enforcement, `automountServiceAccountToken: false`, and least-privilege RBAC.
- **Automated Auditing:** Zero-dependency Bash auditor (`scripts/audit_container_k8s.sh`) scoring Docker & Kubernetes posture out of 100%.

## Quick Start

### 1. Run the Security Auditor
```bash
chmod +x scripts/audit_container_k8s.sh
./scripts/audit_container_k8s.sh
kubectl apply -f hardening/k8s/namespace-pss-restricted.yaml
kubectl apply -f hardening/k8s/networkpolicy-default-drop.yaml
kubectl apply -f hardening/k8s/rbac-least-privilege.yaml
kubectl apply -f hardening/k8s/deployment-hardened.yaml

# Run CIS Kubernetes Benchmark via kube-bench
kubectl apply -f [https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml](https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml)
