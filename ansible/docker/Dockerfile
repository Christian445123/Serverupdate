# Ansible-Container für das Proxmox Patch-Management
FROM python:3.13-slim

ARG ANSIBLE_CORE_VERSION=2.18.*

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client sshpass rsync tzdata ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir "ansible-core==${ANSIBLE_CORE_VERSION}"

ENV ANSIBLE_FORCE_COLOR=1

WORKDIR /opt/ansible-patch
CMD ["ansible", "--version"]
