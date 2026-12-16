#!/usr/bin/env bash
# =====================================================================
#  Wrapper: führt ansible / ansible-playbook / ansible-inventory im
#  Docker-Container "ansible-patch" aus. Wird als
#  /usr/local/bin/ansible, ansible-playbook, ansible-inventory verlinkt.
# =====================================================================
set -euo pipefail
ANSIBLE_DIR="${ANSIBLE_DIR:-/opt/ansible-patch}"
IMAGE="${ANSIBLE_IMAGE:-ansible-patch:latest}"
CMD="$(basename "$0")"

# Arbeitsverzeichnis: aktuelles, falls innerhalb von /opt/ansible-patch
WORKDIR="$ANSIBLE_DIR"
[[ "$PWD" == "$ANSIBLE_DIR"* ]] && WORKDIR="$PWD"

TTY=(-i)
[[ -t 0 && -t 1 ]] && TTY=(-it)

mkdir -p /var/log/ansible-patch

exec docker run --rm "${TTY[@]}" \
  --network host \
  --name "ansible-$$" \
  -v "$ANSIBLE_DIR:$ANSIBLE_DIR" \
  -v /root/.ssh:/root/.ssh \
  -v /var/log/ansible-patch:/var/log/ansible-patch \
  -v /etc/localtime:/etc/localtime:ro \
  -e ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$ANSIBLE_DIR/ansible.cfg}" \
  -w "$WORKDIR" \
  "$IMAGE" "$CMD" "$@"
