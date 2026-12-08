#!/bin/bash
# MLS + separate /home on LVM: exercise the LVM autoactivation chain
#
#   udev -> systemd-run (transient unit) -> vgchange -aay (lvm_t)
#        -> dm device -> dev-mapper-*.device -> /home mount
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
set -eo pipefail

reboot_count="${TMT_REBOOT_COUNT:-0}"
VG=vg_mls
IMG=/mls-pv.img

# shellcheck source=/dev/null
source "$TMT_TREE/tmt/prepare_for_mls.sh"

die() { echo "FAIL: $*" >&2; exit 1; }

# Scaffolding only: losetup runs as fsadm_t and is denied /dev/loop-control
# under MLS, which would stop the loop PV from ever appearing. Not part of the
# fix under test -- kept in its own module so the results stay unambiguous.
install_harness_module() {
    build_module mls_lvm_harness '
allow fsadm_t loop_control_device_t:chr_file rw_chr_file_perms;
allow fsadm_t var_lib_t:file rw_file_perms;
' 'type fsadm_t; type loop_control_device_t; type var_lib_t;'
}

# The rule from selinux-policy PR #3552.
install_udev_fix() {
    build_module udev_mls_transient '
allow udev_t init_t:system { start status };
' 'type udev_t; type init_t;'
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
    dnf install -y lvm2 xfsprogs util-linux
    # losetup -f needs the loop module; at early boot nothing else loads it
    echo loop >/etc/modules-load.d/mls-loop.conf
    modprobe loop
    truncate -s 8G "$IMG"
    local dev
    dev=$(losetup -f --show "$IMG") || die "losetup failed"
    pvcreate -y -ff "$dev"
    vgcreate "$VG" "$dev"
    lvcreate -y -L 2G -n home "$VG"
    lvcreate -y -L 3G -n var "$VG"
    mkfs.xfs -f "/dev/$VG/home"
    mkfs.xfs -f "/dev/$VG/var"

    local m
    for m in home var; do
        mkdir -p "/mnt/new_$m"
        mount "/dev/$VG/$m" "/mnt/new_$m"
        cp -a "/$m/." "/mnt/new_$m/" 2>/dev/null || true
        sync
        umount "/mnt/new_$m"
    done

    cat >/etc/systemd/system/mls-loop-pv.service <<EOF
[Unit]
Description=MLS test loop-backed PV
DefaultDependencies=no
After=systemd-udevd.service
Before=local-fs-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/losetup -f --show $IMG

[Install]
WantedBy=local-fs-pre.target
EOF
    systemctl enable mls-loop-pv.service

    # nofail: show the reported symptom without stranding the guest
    for m in home var; do
        grep -q "^/dev/mapper/$VG-$m " /etc/fstab || echo \
          "/dev/mapper/$VG-$m /$m xfs defaults,nofail,x-systemd.device-timeout=45s 0 2" >>/etc/fstab
    done
    cat /etc/fstab
    lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT
}

# Drive the chain the way a hotplugged PV would, independent of boot ordering.
retrigger() {
    umount /home 2>/dev/null || true
    umount /var 2>/dev/null || true
    vgchange -an "$VG" || true
    losetup -D || true
    sleep 2
    losetup -f --show "$IMG"
    udevadm settle -t 60 || true
    sleep 5
    systemctl daemon-reload
    mount /home 2>/dev/null || true
    mount /var 2>/dev/null || true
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
      'systemd-run|vgchange|lvm-activate|dev-mapper|home\.mount|Timed out waiting|Dependency failed|mls-loop-pv' \
      | tail -60 || true
}

# Both /home and /var must come from the VG, as in the report.
fs_on_lv() {
    local m
    for m in /home /var; do
        findmnt -n -o SOURCE "$m" 2>/dev/null | grep -qE "^/dev/(mapper/$VG-|$VG/)" || return 1
    done
}

report_mounts() {
    echo "$1: /home = $(findmnt -n -o SOURCE /home 2>/dev/null || echo NONE)" \
         "| /var = $(findmnt -n -o SOURCE /var 2>/dev/null || echo NONE)"
}

case "$reboot_count" in
0)
    if [ -n "${COPR_REPO:-}" ]; then
        dnf install -y 'dnf-command(copr)' || true
        dnf -y copr enable "$COPR_REPO"
        dnf install -y --allowerasing selinux-policy selinux-policy-devel selinux-policy-mls
    fi
    dnf install -y selinux-policy-mls selinux-policy-devel policycoreutils-python-utils audit
    setup_loop_lvm
    prepare_for_mls_configure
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

    boot_ok=NO; if fs_on_lv; then boot_ok=YES; fi
    report_mounts "enforcing boot"
    dump_avcs enforcing-boot boot

    ts=$(date +%T); sleep 1
    retrigger
    rt_ok=NO; if fs_on_lv; then rt_ok=YES; fi
    report_mounts "enforcing retrigger"
    dump_avcs enforcing-retrigger "$ts"

    echo "##### SUMMARY #####"
    echo "udev fix applied: ${WITH_UDEV_FIX:-1}"
    echo "enforcing boot mount: $boot_ok"
    echo "enforcing runtime autoactivation: $rt_ok"
    journalctl -b --no-pager | grep -qE 'Timed out waiting for device' \
        && echo "device timeout: PRESENT" || echo "device timeout: absent"

    [ "$rt_ok" = YES ] || die "LVM autoactivation chain still broken under MLS enforcing"
    echo "PASS: MLS enforcing, LVM autoactivation with /home and /var on LVs"
    ;;
esac
