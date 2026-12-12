#!/bin/bash
# Turns the Arch container it runs in into the VM's root filesystem and
# writes it as an ext4 image to /out/rootfs.raw. Inputs are in /in.
set -euxo pipefail

pacman -Syu --noconfirm --needed \
    openssh sudo strace curl git python jq ripgrep less which \
    iproute2 procps-ng ca-certificates e2fsprogs tar

# Accounts: root for the host's ssh sessions, "agent" for the traced command.
usermod -p '*' root
useradd -m -u 1000 -s /bin/bash agent
echo 'agent ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/agent
chmod 440 /etc/sudoers.d/agent
install -d -o agent -g agent /home/agent/work

# sshd with the host key the host already knows, reachable by its key only.
install -d -m 700 /root/.ssh
install -m 600 /in/ssh_key.pub /root/.ssh/authorized_keys
install -m 600 /in/host_key /etc/ssh/ssh_host_ed25519_key
install -m 644 /in/host_key.pub /etc/ssh/ssh_host_ed25519_key.pub
cat > /etc/ssh/sshd_config.d/10-ratgpt.conf <<SSHD
HostKey /etc/ssh/ssh_host_ed25519_key
PermitRootLogin prohibit-password
PasswordAuthentication no
SSHD
systemctl enable sshd.service
systemctl mask sshdgenkeys.service systemd-firstboot.service
tr -d - < /proc/sys/kernel/random/uuid > /etc/machine-id

# The interception CA is different for every run; the host installs it
# after boot (see session.execute).
install -d /usr/local/share/ca-certificates
install -m 755 /in/ratgpt-run /in/ratgpt-trace /usr/local/bin/
# Started by the host once it has written the run's trace settings.
install -m 644 /in/ratgpt-trace.service /etc/systemd/system/ratgpt-trace.service

# Claude Code, without its first-run wizard; the login is supplied per run.
su - agent -c 'curl -fsSL https://claude.ai/install.sh | bash'
ln -sf /home/agent/.local/bin/claude /usr/local/bin/claude
su - agent -c 'claude --version'
su - agent -c 'echo "{\"hasCompletedOnboarding\": true}" > ~/.claude.json'

if [ -s /in/extra-install ]; then
    bash -eux /in/extra-install
fi

# In the VM everything goes through the proxy the host forwards to
# 10.0.2.100:8080.
bundle=/etc/ssl/certs/ca-certificates.crt
cat > /etc/environment <<ENV
PATH=/home/agent/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/bin
HTTP_PROXY=http://10.0.2.100:8080
HTTPS_PROXY=http://10.0.2.100:8080
http_proxy=http://10.0.2.100:8080
https_proxy=http://10.0.2.100:8080
NO_PROXY=localhost,127.0.0.1,::1
no_proxy=localhost,127.0.0.1,::1
NODE_USE_ENV_PROXY=1
NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/ratgpt.crt
SSL_CERT_FILE=$bundle
REQUESTS_CA_BUNDLE=$bundle
CURL_CA_BUNDLE=$bundle
GIT_SSL_CAINFO=$bundle
DISABLE_AUTOUPDATER=1
ENV

rm -rf /var/cache/pacman/pkg/* /var/lib/pacman/sync/*

# Mounted paths (/proc, /sys, /dev, /in, /out) are left out by
# --one-file-system and come out as empty directories.
tar --one-file-system -C / -c . | mkfs.ext4 -q -F -L root -d - /out/rootfs.raw "$RATGPT_DISK"
