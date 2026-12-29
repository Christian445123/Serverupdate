# Ansible-Container für das Proxmox Patch-Management
FROM python:3.13-slim

ARG ANSIBLE_CORE_VERSION=2.18.*
# ansible.windows: Windows-Updates (win_updates/win_reboot) – Verbindung per OpenSSH,
# darum kein pywinrm nötig.
ARG ANSIBLE_WINDOWS_VERSION=2.8.0

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client sshpass rsync tzdata ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir "ansible-core==${ANSIBLE_CORE_VERSION}"

# Collection direkt von GitHub laden (feste Version). Ansible Galaxy ist nur die Reserve:
# fällt galaxy.ansible.com aus, würde sonst jedes Update hier abbrechen.
RUN D=/usr/share/ansible/collections; T="$D/ansible_collections/ansible/windows"; mkdir -p "$T" \
 && { python3 -c "import sys, urllib.request as u; open('/tmp/w.tgz', 'wb').write(u.urlopen(sys.argv[1], timeout=60).read())" \
        "https://codeload.github.com/ansible-collections/ansible.windows/tar.gz/refs/tags/${ANSIBLE_WINDOWS_VERSION}" \
      && tar -xzf /tmp/w.tgz -C "$T" --strip-components=1 \
      || { echo "GitHub nicht erreichbar - versuche Ansible Galaxy"; \
           ansible-galaxy collection install --force -p "$D" "ansible.windows:==${ANSIBLE_WINDOWS_VERSION}"; }; } \
 && rm -rf /tmp/w.tgz /root/.ansible \
 && test -f "$T/plugins/modules/win_updates.ps1"

ENV ANSIBLE_FORCE_COLOR=1
WORKDIR /opt/ansible-patch
CMD ["ansible", "--version"]
