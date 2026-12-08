#!/bin/bash
# MLS + separate /home and /var on LVM: exercise the LVM autoactivation chain
#
#   udev -> systemd-run (transient unit) -> vgchange -aay (lvm_t)
#        -> dm device -> dev-mapper-*.device -> /home and /var mounts
#
# vg_mls carries /home and /var and is only exercised at boot, because neither
# can be unmounted on a live system. vg_mls_rt carries a throwaway mountpoint
# so the same chain can also be driven at runtime, independent of boot order.
#
# TF's public CentOS pool gives one disk fully used by an unshrinkable XFS
# root, and Artemis rejects a two-disk request, so the PV is loop-backed. The
# SELinux decisions on the chain are unchanged; only the block device origin
# differs.
#
# Env:
#   COPR_REPO             test a real selinux-policy build instead of the
#                         distro one (see mls-copr-prepare.sh)
#   WITH_UDEV_FIX=0       skip the PR #3552 rule, to confirm the chain fails
#   BOOT_FS_ON_LV=0       leave /home and /var on the root filesystem and
#                         exercise only the runtime VG. A control run with
#                         /var on an LV loses its /var and goes unreachable,
#                         which is the reported symptom but tells you nothing
#                         about why; this keeps the guest alive so the denial
#                         and the empty mount can be read off directly.
set -eo pipefail

reboot_count="${TMT_REBOOT_COUNT:-0}"
VG=vg_mls           # /home + /var: mounted at boot, never torn down
VG_RT=vg_mls_rt     # /srv/mls_data: torn down and re-activated at runtime
IMG=/mls-pv.img
IMG_RT=/mls-pv-rt.img

# shellcheck source=/dev/null
source "$TMT_TREE/tmt/prepare_for_mls.sh"

die() { echo "FAIL: $*" >&2; exit 1; }

# Scaffolding only: losetup runs as fsadm_t and is denied /dev/loop-control
# under MLS, which would stop the loop PV from ever appearing. Not part of the
# fix under test -- kept in its own module so the results stay unambiguous.
install_harness_module() {
    local t
    t=$(ls -Z "$IMG" | awk '{print $1}' | cut -d: -f3)
    [ -n "$t" ] || die "could not read the type of $IMG"
    echo "backing image type: $t"
    build_module mls_lvm_harness "
allow fsadm_t loop_control_device_t:chr_file rw_chr_file_perms;
allow fsadm_t $t:file rw_file_perms;
" "type fsadm_t; type loop_control_device_t; type $t;"
}

# The rule from selinux-policy PR #3552.
install_udev_fix() {
    build_module udev_mls_transient '
allow udev_t init_t:system { start status };
' 'type udev_t; type init_t;'
}

# "dnf copr enable" guesses the chroot from the running system and picks
# epel-9 on CentOS Stream, so write the repo file directly instead.
COPR_REPO_ID=mls-copr
enable_copr() {
    local owner=${1%%/*} project=${1#*/} chroot
    # shellcheck source=/dev/null
    . /etc/os-release
    case "$ID" in
        centos) chroot=centos-stream-$VERSION_ID ;;
        rhel)   chroot=rhel-$VERSION_ID ;;
        *)      chroot=$ID-$VERSION_ID ;;
    esac
    cat >"/etc/yum.repos.d/$COPR_REPO_ID.repo" <<EOF
[$COPR_REPO_ID]
name=COPR $owner/$project
baseurl=https://download.copr.fedorainfracloud.org/results/$owner/$project/$chroot-\$basearch/
gpgcheck=0
enabled=1
# the distro can carry a higher release of the same version
priority=1
EOF
    dnf -q --disablerepo='*' --enablerepo="$COPR_REPO_ID" makecache \
        || die "COPR chroot $chroot not available in $1"
}

build_module() {
    local name=$1 rules=$2 req=$3 tmp
    tmp=$(mktemp -d)
    {
        echo "policy_module($name, 1.0)"
        echo "gen_require(\`$req')"
        echo "$rules"
    } >"$tmp/$name.te"
    make -C "$tmp" -f /usr/share/selinux/devel/Makefile "$name.pp" >/dev/null
    semodule -i "$tmp/$name.pp"
    semodule -l | grep -qF "$name" || die "$name not loaded"
}

setup_loop_lvm() {
    dnf install -y lvm2 xfsprogs util-linux rsync
    # losetup -f needs the loop module; at early boot nothing else loads it
    echo loop >/etc/modules-load.d/mls-loop.conf
    modprobe loop
    truncate -s 10G "$IMG"
    truncate -s 2G "$IMG_RT"
    local dev dev_rt
    dev=$(losetup -f --show "$IMG") || die "losetup failed"
    dev_rt=$(losetup -f --show "$IMG_RT") || die "losetup failed"

    pvcreate -y -ff "$dev" "$dev_rt"
    vgcreate "$VG" "$dev"
    vgcreate "$VG_RT" "$dev_rt"
    lvcreate -y -L 2G -n home "$VG"
    lvcreate -y -L 6G -n var "$VG"
    lvcreate -y -L 1G -n data "$VG_RT"
    mkfs.xfs -f "/dev/$VG/home"
    mkfs.xfs -f "/dev/$VG/var"
    mkfs.xfs -f "/dev/$VG_RT/data"
    mkdir -p /srv/mls_data

    cat >/etc/systemd/system/mls-loop-pv.service <<EOF
[Unit]
Description=MLS test loop-backed PVs
DefaultDependencies=no
After=systemd-udevd.service
Before=local-fs-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/losetup -f --show $IMG
ExecStart=/usr/sbin/losetup -f --show $IMG_RT

[Install]
WantedBy=local-fs-pre.target
EOF
    systemctl enable mls-loop-pv.service

    # nofail: show the reported symptom without stranding the guest
    local opts="defaults,nofail,x-systemd.device-timeout=45s 0 2"
    {
        if [ "${BOOT_FS_ON_LV:-1}" = 1 ]; then
            echo "/dev/mapper/$VG-home /home xfs $opts"
            echo "/dev/mapper/$VG-var /var xfs $opts"
        fi
        echo "/dev/mapper/$VG_RT-data /srv/mls_data xfs $opts"
    } >>/etc/fstab
    cat /etc/fstab
    lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT
}

# Must run as late as possible: everything between this and the reboot that
# writes under /var (notably the MLS store in /var/lib/selinux) would
# otherwise be left behind on the root filesystem and shadowed by the LV.
sync_fs_to_lv() {
    [ "${BOOT_FS_ON_LV:-1}" = 1 ] || return 0
    dnf clean all || true
    local m
    for m in home var; do
        mkdir -p "/mnt/new_$m"
        mount "/dev/$VG/$m" "/mnt/new_$m"
        # -x: do not descend into other mounts; sockets are skipped with a
        # warning, hence the tolerated non-zero exit
        rsync -aAXx "/$m/" "/mnt/new_$m/" || true
        sync
        df -h "/mnt/new_$m"
        umount "/mnt/new_$m"
    done
}

# Drive the chain the way a hotplugged PV would, independent of boot ordering.
retrigger() {
    umount /srv/mls_data 2>/dev/null || true
    vgchange -an "$VG_RT" || true
    losetup -d "$(losetup -j "$IMG_RT" -O NAME -n | tr -d ' ')" 2>/dev/null || true
    sleep 2
    losetup -f --show "$IMG_RT"
    udevadm settle -t 60 || true
    sleep 5
    systemctl daemon-reload
    mount /srv/mls_data 2>/dev/null || true
    lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT
    dmsetup ls || true
    systemctl list-units --all --no-pager --no-legend 'lvm-activate*' || true
}

dump_avcs() {
    local tag=$1 since=$2
    echo "===== [$tag] AVCs since $since ====="
    ausearch -m avc,user_avc,selinux_err -i --input-logs -ts "$since" 2>/dev/null \
        | grep 'denied' | sed -E 's/ pid=[0-9]+//; s/ ino=[0-9]+//' | sort -u | head -60 \
        || echo '(none)'
}

dump_journal() {
    echo "===== journal: lvm / dm / mount ====="
    journalctl -b -o short-precise --no-pager | grep -E \
      'systemd-run|vgchange|lvm-activate|dev-mapper|\.mount|Timed out waiting|Dependency failed|mls-loop-pv' \
      | tail -60 || true
}

on_lv() {
    findmnt -n -o SOURCE "$1" 2>/dev/null | grep -qE "^/dev/(mapper/$2-|$2/)"
}

# The report names both /home and /var; both must come up at boot.
boot_fs_on_lv() {
    [ "${BOOT_FS_ON_LV:-1}" = 1 ] || return 0
    on_lv /home "$VG" && on_lv /var "$VG"
}
rt_fs_on_lv()   { on_lv /srv/mls_data "$VG_RT"; }

report_mounts() {
    local m
    echo -n "$1:"
    for m in /home /var /srv/mls_data; do
        echo -n " $m = $(findmnt -n -o SOURCE "$m" 2>/dev/null || echo NONE)"
    done
    echo
}

case "$reboot_count" in
0)
    if [ -n "${COPR_REPO:-}" ]; then
        enable_copr "$COPR_REPO"
        dnf install -y --allowerasing selinux-policy selinux-policy-devel selinux-policy-mls
        rpm -q selinux-policy selinux-policy-mls selinux-policy-devel
        want=$(dnf --disablerepo='*' --enablerepo="$COPR_REPO_ID" repoquery \
                   --qf '%{evr}' selinux-policy 2>/dev/null | sort -V | tail -1)
        got=$(rpm -q --qf '%{evr}' selinux-policy)
        [ -n "$want" ] && [ "$want" = "$got" ] \
            || die "installed selinux-policy is $got, not the COPR build $want"
    fi
    dnf install -y selinux-policy-mls selinux-policy-devel policycoreutils-python-utils audit
    setup_loop_lvm
    prepare_for_mls_configure
    sync_fs_to_lv
    prepare_for_mls_reboot
    ;;
1)
    deadline=$(( $(date +%s) + 1500 ))
    while [ -e /.autorelabel ] || systemctl is-active --quiet selinux-autorelabel.service 2>/dev/null; do
        [ "$(date +%s)" -lt "$deadline" ] || die "autorelabel still running after 25m"
        sleep 15
    done
    sestatus; getenforce
    dump_journal
    report_mounts "permissive boot"
    dump_avcs permissive-boot boot

    # The chain under permissive: every denial on it, unblocked.
    ts=$(date +%T); sleep 1
    retrigger
    report_mounts "permissive retrigger"
    dump_avcs permissive-retrigger "$ts"

    install_harness_module
    if [ "${WITH_UDEV_FIX:-1}" = 1 ]; then install_udev_fix; fi
    prepare_for_mls_set_enforcing
    prepare_for_mls_reboot
    ;;
*)
    sestatus
    [ "$(getenforce)" = Enforcing ] || die "not enforcing"
    sestatus | grep -qi mls || die "not MLS"
    dump_journal

    boot_ok=NO; if boot_fs_on_lv; then boot_ok=YES; fi
    report_mounts "enforcing boot"
    dump_avcs enforcing-boot boot

    ts=$(date +%T); sleep 1
    retrigger
    rt_ok=NO; if rt_fs_on_lv; then rt_ok=YES; fi
    report_mounts "enforcing retrigger"
    dump_avcs enforcing-retrigger "$ts"

    echo "##### SUMMARY #####"
    echo "udev fix applied: ${WITH_UDEV_FIX:-1}"
    echo "/home + /var on LVs: ${BOOT_FS_ON_LV:-1}"
    echo "enforcing boot mount (/home + /var): $boot_ok"
    echo "enforcing runtime autoactivation (/srv/mls_data): $rt_ok"
    journalctl -b --no-pager | grep -qE 'Timed out waiting for device' \
        && echo "device timeout: PRESENT" || echo "device timeout: absent"

    [ "$boot_ok" = YES ] || die "/home or /var did not mount from LVM under MLS enforcing"
    [ "$rt_ok" = YES ] || die "LVM autoactivation chain still broken under MLS enforcing"
    echo "PASS: MLS enforcing, /home and /var mounted at boot, autoactivation works"
    ;;
esac
