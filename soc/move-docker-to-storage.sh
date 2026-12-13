#!/usr/bin/env bash
# Move Docker's and containerd's data to the 1 TB disk using bind mounts.
# Run with: sudo bash ~/cyber-ai-lab/move-docker-to-storage.sh
# Nothing is deleted: the old folders are kept as *.old until you remove them.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
mountpoint -q /mnt/storage || { echo "/mnt/storage is not mounted"; exit 1; }
grep -q "/var/lib/docker " /etc/fstab && { echo "already in fstab, nothing to do"; exit 0; }

echo "Stopping Docker and containerd..."
systemctl stop docker.socket docker containerd

for d in docker containerd; do
  echo "Copying /var/lib/$d (this can take a few minutes)..."
  mkdir -p /mnt/storage/var-lib-$d
  rsync -aHAX --numeric-ids /var/lib/$d/ /mnt/storage/var-lib-$d/
  mv /var/lib/$d /var/lib/$d.old
  mkdir /var/lib/$d
  chmod --reference=/var/lib/$d.old /var/lib/$d
  echo "/mnt/storage/var-lib-$d /var/lib/$d none bind,nofail,x-systemd.requires-mounts-for=/mnt/storage 0 0" >>/etc/fstab
done

systemctl daemon-reload
mount /var/lib/containerd
mount /var/lib/docker
findmnt --verify --tab-file /etc/fstab | tail -1

echo "Starting containerd and Docker..."
systemctl start containerd docker
sleep 5
docker ps -a --format '{{.Names}}  {{.Status}}'
df -h / /mnt/storage
echo
echo "If the lab containers above are Up and ca2/btc_node are listed, free the space with:"
echo "  sudo rm -rf /var/lib/docker.old /var/lib/containerd.old"
