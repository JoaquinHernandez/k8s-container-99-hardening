# k8s-container-99-hardening

<img width="1344" height="756" alt="image" src="https://github.com/user-attachments/assets/82327d01-de0d-425c-9256-1d9b29680afd" />


Zero Trust container and Kubernetes security auditing and hardening suite for 99%+ CIS Benchmark and Pod Security Standards (Restricted) compliance.

## Included Controls
- Multi-stage distroless Docker build (non-root UID 65532)
- Kubernetes Pod Security Standards (Restricted)
- Default-DROP Ingress and Egress NetworkPolicies
- Least-privilege RBAC and disabled ServiceAccount token automounting
- Automated Bash security auditor (`scripts/audit_container_k8s.sh`)
- GitHub Actions CI/CD security gate (Hadolint, Trivy, Kubescape, Syft SBOM)

## Quick Start & Terminal Commands

### 1. Create the folder structure on your machine
```bash
mkdir -p k8s-container-99-hardening/{scripts,hardening/k8s,.github/workflows}
cd k8s-container-99-hardening
```

### 2. Run the audit script
```bash
chmod +x scripts/audit_container_k8s.sh
./scripts/audit_container_k8s.sh
```

### 3. Apply the hardened Kubernetes manifests
```bash
kubectl apply -f hardening/k8s/namespace-pss-restricted.yaml
kubectl apply -f hardening/k8s/networkpolicy-default-drop.yaml
kubectl apply -f hardening/k8s/rbac-least-privilege.yaml
kubectl apply -f hardening/k8s/deployment-hardened.yaml
```

### 4. Apply Docker daemon hardening (Linux Host)
Copy the hardened configuration to `/etc/docker/daemon.json`, then restart Docker:
```bash
sudo systemctl restart docker
```

### 5. Push everything to GitHub
```bash
git init
git add .
git commit -m "Initial commit: 99% container and Kubernetes hardening repo"
git branch -M main
git remote add origin [https://github.com/YOUR_USERNAME/k8s-container-99-hardening.git](https://github.com/YOUR_USERNAME/k8s-container-99-hardening.git)
git push -u origin main
```
