#!/usr/bin/env bash
set -euo pipefail

echo "[+] Ensuring tailscale..."
if ! command -v tailscale >/dev/null; then
  curl -fsSL https://tailscale.com/install.sh | sh
fi
sudo tailscale up || true

echo "[+] Ensuring kubectl..."
if ! command -v kubectl >/dev/null; then
  VERSION=$(curl -sL https://dl.k8s.io/release/stable.txt)
  OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
  ARCH="$(uname -m)"
  [[ "$ARCH" == "x86_64" ]] && ARCH="amd64"
  curl -LO "https://dl.k8s.io/release/$VERSION/bin/$OS/$ARCH/kubectl"
  chmod +x kubectl
  sudo mv kubectl /usr/local/bin/
fi

echo "[+] Configuring kubeconfig for the Tailscale API server proxy..."
tailscale configure kubeconfig k8s-operator

echo "[+] Checking cluster access..."
kubectl get nodes

echo "✅ Done."
