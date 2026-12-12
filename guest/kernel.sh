#!/bin/bash
# Builds the VM kernel inside an Arch container: the newest long-term release
# with everything the VM needs compiled in, so there are no modules and no
# initramfs. Output: /out/vmlinuz, /out/kernel.config, /out/kernel.version.
set -euo pipefail

pacman -Syu --noconfirm --needed base-devel bc cpio libelf xz jq

mkdir -p /build && cd /build
release=$(curl -fsSL https://www.kernel.org/releases.json |
    jq -r '[.releases[] | select(.moniker == "longterm")][0] | "\(.version) \(.source)"')
version=${release% *}
echo "kernel $version"
curl -fsSL "${release#* }" | tar -xJ
cd "linux-$version"

make defconfig
make kvm_guest.config
./scripts/config \
    -d MODULES \
    -e VIRTIO_PCI -e VIRTIO_BLK -e VIRTIO_NET -e VIRTIO_CONSOLE -e HW_RANDOM_VIRTIO \
    -e EXT4_FS -e TMPFS -e TMPFS_POSIX_ACL -e DEVTMPFS -e DEVTMPFS_MOUNT \
    -e OVERLAY_FS -e FUSE_FS -e AUTOFS_FS -e FHANDLE \
    -e IP_PNP -e INET -e IPV6 -e UNIX -e PACKET -e TUN -e VETH -e BRIDGE \
    -e CGROUPS -e MEMCG -e CGROUP_PIDS -e CGROUP_BPF -e NAMESPACES -e USER_NS \
    -e SECCOMP -e SECCOMP_FILTER -e INOTIFY_USER -e FANOTIFY -e DMIID \
    -e BPF_SYSCALL -e BPF_JIT -e BPF_EVENTS -e FTRACE -e FTRACE_SYSCALLS \
    -e KPROBES -e UPROBES \
    -d SOUND -d WLAN -d WIRELESS -d CFG80211 -d BT -d RFKILL \
    -d USB_SUPPORT -d DRM -d FB -d AGP -d HID -d INPUT_JOYSTICK -d INPUT_TABLET \
    -d INPUT_TOUCHSCREEN -d ETHERNET -d ATA -d SCSI -d PCCARD -d MACINTOSH_DRIVERS \
    -d X86_PLATFORM_DEVICES -d CHROME_PLATFORMS -d MEDIA_SUPPORT \
    -d NFS_FS -d NFSD -d ISO9660_FS -d SUSPEND -d HIBERNATION -d NUMA \
    -d DEBUG_INFO -d XEN -d HYPERV
make olddefconfig
make -j"$(nproc)" bzImage

cp arch/x86/boot/bzImage /out/vmlinuz
cp .config /out/kernel.config
echo "$version" > /out/kernel.version
