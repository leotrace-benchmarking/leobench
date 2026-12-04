#!/usr/bin/env bash
#
# gce_up.sh: create an EPHEMERAL x86_64 Google Compute Engine host to verify A.S.E on, the GCP
# counterpart of ec2_up.sh (Google credits instead of AWS). Pairs with gce_down.sh, which deletes
# everything this creates. State goes to a JSON file both scripts share, written after every step,
# so a teardown works even if this script is interrupted.
#
# Creates, all named ${TAG}-<timestamp> and labelled purpose=${TAG}:
#   - its OWN VPC network + one subnet, so no project-wide firewall rule (e.g. a default
#     allow-ssh from 0.0.0.0/0) applies to the host;
#   - one firewall rule: inbound tcp:22 from YOUR public IP /32 only;
#   - an ed25519 SSH key pair, private key saved locally (chmod 600), public key in the VM metadata;
#   - one VM (default n2-standard-32, Ubuntu 24.04 x86_64, ${DISK_GB} GB pd-balanced boot disk,
#     auto-deleted with the VM) with NO service account and NO API scopes: verification is LLM-free
#     and needs no credentials. A startup script installs Docker + Python, clones the public fork
#     at REPO_COMMIT and builds the scan venv, then touches ~leobench/PROVISIONED.
#
# Usage:   ase/scripts/gce_up.sh      # then verify_host.sh --host leobench@IP --ssh-opts '-i KEY', then gce_down.sh
# Override via env: PROJECT, ZONE, MACHINE_TYPE, DISK_GB, REPO_URL, REPO_COMMIT, STATE_FILE, TAG.
set -euo pipefail
PROJECT="${PROJECT:-$(gcloud config get-value project 2>/dev/null)}"
ZONE="${ZONE:-europe-west4-a}"
MACHINE_TYPE="${MACHINE_TYPE:-n2-standard-32}"
DISK_GB="${DISK_GB:-1000}"
TAG="${TAG:-ase-verify}"
STATE_FILE="${STATE_FILE:-.ase_verify_gce.json}"
REPO_URL="${REPO_URL:-https://github.com/leotrace-benchmarking/AICGSecEval.git}"
REPO_COMMIT="${REPO_COMMIT:-25f8a43}"

# Operator-set values are interpolated into gcloud flags and the startup script: validate them.
[[ "$PROJECT" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]] || { echo "invalid PROJECT '$PROJECT'" >&2; exit 2; }
[[ "$ZONE" =~ ^[a-z]+-[a-z]+[0-9]-[a-z]$ ]] || { echo "invalid ZONE '$ZONE'" >&2; exit 2; }
[[ "$MACHINE_TYPE" =~ ^[a-z0-9-]+$ ]] || { echo "invalid MACHINE_TYPE" >&2; exit 2; }
[[ "$DISK_GB" =~ ^[0-9]+$ ]] && [ "$DISK_GB" -ge 50 ] && [ "$DISK_GB" -le 4000 ] \
  || { echo "DISK_GB must be an integer 50-4000" >&2; exit 2; }
[[ "$REPO_URL" =~ ^https://[A-Za-z0-9._/-]+$ ]] || { echo "invalid REPO_URL" >&2; exit 2; }
[[ "$REPO_COMMIT" =~ ^[0-9a-f]{7,40}$ ]] || { echo "invalid REPO_COMMIT (a commit sha)" >&2; exit 2; }
[[ "$TAG" =~ ^[a-z][a-z0-9-]{0,30}$ ]] || { echo "invalid TAG" >&2; exit 2; }
[ -e "$STATE_FILE" ] && { echo "$STATE_FILE exists: a host may already be up. Run gce_down.sh first." >&2; exit 1; }
REGION="${ZONE%-*}"

MYIP=$(curl -fsS https://checkip.amazonaws.com | tr -d '[:space:]')
[[ "$MYIP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "couldn't detect public IP" >&2; exit 1; }

SUFFIX=$(date +%Y%m%d-%H%M%S)
NAME="${TAG}-${SUFFIX}"; NET="${NAME}-net"; SUBNET="${NAME}-subnet"; FW="${NAME}-ssh"
KEY_FILE="${NAME}.key"
NET_MADE="" SUBNET_MADE="" FW_MADE="" VM_MADE=""
write_state() {
  printf '{"project":"%s","zone":"%s","region":"%s","name":"%s","network":"%s","subnet":"%s","firewall":"%s","key_file":"%s","created":{"network":"%s","subnet":"%s","firewall":"%s","vm":"%s"}}\n' \
    "$PROJECT" "$ZONE" "$REGION" "$NAME" "$NET" "$SUBNET" "$FW" "$KEY_FILE" \
    "$NET_MADE" "$SUBNET_MADE" "$FW_MADE" "$VM_MADE" > "$STATE_FILE"
}
G() { gcloud --project "$PROJECT" --quiet "$@"; }

echo "[up] project=$PROJECT zone=$ZONE type=$MACHINE_TYPE disk=${DISK_GB}GB fork=$REPO_COMMIT; ssh from ${MYIP}/32 only"
write_state
ssh-keygen -q -t ed25519 -N '' -C leobench -f "$KEY_FILE"; chmod 600 "$KEY_FILE"
echo "[up] ssh key -> $KEY_FILE"

G compute networks create "$NET" --subnet-mode=custom --description="purpose=$TAG ephemeral A.S.E verify host" >/dev/null
NET_MADE=1; write_state
G compute networks subnets create "$SUBNET" --network="$NET" --region="$REGION" --range=10.77.0.0/24 >/dev/null
SUBNET_MADE=1; write_state
G compute firewall-rules create "$FW" --network="$NET" --direction=INGRESS --action=ALLOW \
  --rules=tcp:22 --source-ranges="${MYIP}/32" --target-tags="$NAME" >/dev/null
FW_MADE=1; write_state
echo "[up] network $NET, subnet $SUBNET, firewall $FW (tcp:22 <- ${MYIP}/32)"

STARTUP=$(mktemp)
cat > "$STARTUP" <<EOF
#!/bin/bash
set -e
[ -f /home/leobench/PROVISIONED ] && exit 0
id leobench >/dev/null 2>&1 || useradd -m -s /bin/bash leobench
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q docker.io git python3-venv python3-pip rsync
systemctl enable --now docker
usermod -aG docker leobench
sudo -u leobench bash -lc '
  cd ~ && git clone -q ${REPO_URL} ase && cd ase && git checkout -q ${REPO_COMMIT}
  python3 -m venv .venv && .venv/bin/pip install -q --upgrade pip
  .venv/bin/pip install -q docker gitpython tqdm requests chardet numpy tenacity openai transformers claude-agent-sdk filelock
'
touch /home/leobench/PROVISIONED
EOF
KEYMETA=$(mktemp); printf 'leobench:%s\n' "$(cat "$KEY_FILE.pub")" > "$KEYMETA"

G compute instances create "$NAME" --zone="$ZONE" --machine-type="$MACHINE_TYPE" \
  --subnet="$SUBNET" --tags="$NAME" --labels="purpose=$TAG" \
  --image-family=ubuntu-2404-lts-amd64 --image-project=ubuntu-os-cloud \
  --boot-disk-size="${DISK_GB}GB" --boot-disk-type=pd-balanced --boot-disk-auto-delete \
  --no-service-account --no-scopes \
  --metadata-from-file=startup-script="$STARTUP",ssh-keys="$KEYMETA" \
  --metadata=block-project-ssh-keys=true >/dev/null
VM_MADE=1; write_state
rm -f "$STARTUP" "$KEYMETA"
IP=$(G compute instances describe "$NAME" --zone="$ZONE" --format='value(networkInterfaces[0].accessConfigs[0].natIP)')
echo "[up] VM $NAME running at $IP"
echo
echo "  Wait for provisioning:  ssh -i $KEY_FILE -o StrictHostKeyChecking=accept-new leobench@$IP 'while [ ! -f PROVISIONED ]; do sleep 5; done; echo ready'"
echo "  Verify a batch:         ase/scripts/verify_host.sh --host leobench@$IP --ssh-opts '-i $KEY_FILE' ..."
echo "  When done:              ase/scripts/gce_down.sh   # deletes VM + disk, firewall, subnet, network, key"
