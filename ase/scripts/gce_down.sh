#!/usr/bin/env bash
#
# gce_down.sh: delete everything gce_up.sh created (VM + its boot disk, firewall rule, subnet,
# network, local SSH key), in dependency order, then CONFIRM each is gone by listing it. Reads the
# state file gce_up.sh wrote; safe to re-run after a partial failure. Prints the VM's audit-log
# delete entry so the teardown is provable later.
set -uo pipefail
STATE_FILE="${STATE_FILE:-.ase_verify_gce.json}"
[ -f "$STATE_FILE" ] || { echo "no $STATE_FILE: nothing to tear down" >&2; exit 1; }
j() { python3 -c "import json,sys;d=json.load(open(sys.argv[1]));v=d
for k in sys.argv[2].split('.'): v=v.get(k,'')
print(v)" "$STATE_FILE" "$1"; }
PROJECT=$(j project); ZONE=$(j zone); REGION=$(j region); NAME=$(j name)
NET=$(j network); SUBNET=$(j subnet); FW=$(j firewall); KEY_FILE=$(j key_file)
G() { gcloud --project "$PROJECT" --quiet "$@"; }
exists() { G "$@" >/dev/null 2>&1; }

echo "[down] project=$PROJECT vm=$NAME"
if exists compute instances describe "$NAME" --zone="$ZONE"; then
  G compute instances delete "$NAME" --zone="$ZONE" --delete-disks=all >/dev/null && echo "[down] VM $NAME deleted (with its disk)"
fi
exists compute firewall-rules describe "$FW" && G compute firewall-rules delete "$FW" >/dev/null && echo "[down] firewall $FW deleted"
exists compute networks subnets describe "$SUBNET" --region="$REGION" && G compute networks subnets delete "$SUBNET" --region="$REGION" >/dev/null && echo "[down] subnet $SUBNET deleted"
exists compute networks describe "$NET" && G compute networks delete "$NET" >/dev/null && echo "[down] network $NET deleted"

left=0
exists compute instances describe "$NAME" --zone="$ZONE" && { echo "[down] STILL PRESENT: VM $NAME" >&2; left=1; }
[ -n "$(G compute disks list --filter="name=$NAME" --format='value(name)' 2>/dev/null)" ] && { echo "[down] STILL PRESENT: disk $NAME" >&2; left=1; }
exists compute firewall-rules describe "$FW" && { echo "[down] STILL PRESENT: firewall $FW" >&2; left=1; }
exists compute networks subnets describe "$SUBNET" --region="$REGION" && { echo "[down] STILL PRESENT: subnet $SUBNET" >&2; left=1; }
exists compute networks describe "$NET" && { echo "[down] STILL PRESENT: network $NET" >&2; left=1; }
if [ "$left" = 1 ]; then echo "[down] teardown INCOMPLETE; state kept in $STATE_FILE, re-run to retry" >&2; exit 1; fi

echo "[down] confirmed gone: VM, disk, firewall, subnet, network"
echo "[down] audit log (instance delete):"
G logging read "protoPayload.methodName=\"v1.compute.instances.delete\" AND protoPayload.resourceName:\"$NAME\"" \
  --freshness=1d --limit=3 --format='value(timestamp,protoPayload.authenticationInfo.principalEmail,protoPayload.resourceName)' 2>/dev/null \
  || echo "[down] (audit log not readable from here; the listing above is the confirmation)"
rm -f "$KEY_FILE" "$KEY_FILE.pub"
mv "$STATE_FILE" "$STATE_FILE.down-$(date +%Y%m%d-%H%M%S)"
echo "[down] done"
