#!/bin/bash
# MLS + separate /home and /var on LVM: reproduce the post-relabel mount failure.
#
# Unlike mls-el9-lvm-transient.sh this does NOT silently continue when the guest
# is not LVM -- the whole point is the dm device + mount path, so a guest we
# cannot set up is a hard failure, not a pass.
set -euxo pipefail

reboot_count="${TMT_REBOOT_COUNT:-0}"
VG=vg_mls
FIX_MOD=udev_mls_transient
STATE=/var/tmp/mls-lvm-state   # /var/tmp survives the /var migration via copy

die() { echo "FATAL: $*" >&2; exit 1; }

find_spare_disk() {
    local root_src root_disk d
    root_src=$(findmnt -n -o SOURCE /)
    root_disk=$(lsblk -no PKNAME "$root_src" 2>/dev/null | head -1)
    [ -n "$root_disk" ] || root_disk=$(basename "$root_src")
    for d in $(lsblk -dno NAME,TYPE | awk '$2=="disk"{print $1}'); do
        [ "$d" = "$root_disk" ] && continue
        # unpartitioned and unmounted only
        [ -n "$(lsblk -no NAME "/dev/$d" | tail -n +2)" ] && continue
        [ -n "$(lsblk -no MOUNTPOINT "/dev/$d" | tr -d ' \n')" ] && continue
        echo "/dev/$d"; return 0
    done
    return 1
}

setup_lvm_filesystems() {
    dnf install -y lvm2 xfsprogs util-linux

    echo "===== block layout before ====="
    lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT
    pvs || true; vgs || true; lvs || true

    local disk
    disk=$(find_spare_disk) || die "no spare unpartitioned disk on this guest; \
the plan requests a second disk via provision.hardware -- check whether the \
ranch honoured it (lsblk output above)"
    echo "spare_disk=$disk"

    pvcreate -y -ff "$disk"
    vgcreate "$VG" "$disk"
    lvcreate -y -L 2G -n home "$VG"
    lvcreate -y -L 4G -n var  "$VG"
    mkfs.xfs -f "/dev/$VG/home"
    mkfs.xfs -f "/dev/$VG/var"

    mkdir -p /mnt/new_home /mnt/new_var
    mount "/dev/$VG/home" /mnt/new_home
    mount "/dev/$VG/var"  /mnt/new_var
    cp -a /home/. /mnt/new_home/ 2>/dev/null || true
    cp -a /var/.  /mnt/new_var/  2>/dev/null || true
    sync
    umount /mnt/new_home
    umount /mnt/new_var

    # /dev/mapper paths so systemd generates dev-mapper-*.device units, which is
    # exactly what timed out in the bug report.
    grep -q "^/dev/mapper/$VG-home" /etc/fstab || \
        echo "/dev/mapper/$VG-home /home xfs defaults 0 2" >>/etc/fstab
    grep -q "^/dev/mapper/$VG-var" /etc/fstab || \
        echo "/dev/mapper/$VG-var /var xfs defaults 0 2" >>/etc/fstab
    cat /etc/fstab

    echo "===== block layout after ====="
    lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT
    vgs; lvs
}

switch_mls_permissive() {
    dnf install -y selinux-policy-mls policycoreutils-python-utils audit
    sed -i 's/^SELINUX=.*/SELINUX=permissive/' /etc/selinux/config
    sed -i 's/^SELINUXTYPE=.*/SELINUXTYPE=mls/' /etc/selinux/config
    semanage login -N -m -s sysadm_u root || true
    semanage boolean -N -m --on ssh_sysadm_login || true
    fixfiles -F onboot
    grep -E '^(SELINUX|SELINUXTYPE)=' /etc/selinux/config
}

install_udev_fix() {
    # Mirrors PR #3552: init_start() + init_status() on udev_t.
    dnf install -y checkpolicy policycoreutils selinux-policy-devel
    local tmp; tmp=$(mktemp -d)
    cat >"$tmp/$FIX_MOD.te" <<'TE'
policy_module(udev_mls_transient, 1.0)

gen_require(`
	type udev_t;
	type init_t;
')

allow udev_t init_t:system { start status };
TE
    make -C "$tmp" -f /usr/share/selinux/devel/Makefile "$FIX_MOD.pp"
    semodule -i "$tmp/$FIX_MOD.pp"
    semodule -l | grep -F "$FIX_MOD"
}

assert_separate_lvm_mounts() {
    local phase="$1" fail=0 m src
    for m in /home /var; do
        src=$(findmnt -n -o SOURCE "$m" 2>/dev/null || true)
        echo "$phase: $m source = ${src:-<NOT MOUNTED>}"
        case "$src" in
            /dev/mapper/$VG-*|/dev/$VG/*) ;;
            *) echo "FAIL[$phase]: $m is not on the $VG LV (got '${src:-none}')" >&2; fail=1 ;;
        esac
    done
    return $fail
}

dump_boot_avcs() {
    local tag="$1"
    echo "===== [$tag] ausearch since boot ====="
    ausearch -m avc,user_avc,selinux_err -i --input-logs -ts boot \
        >"/var/tmp/avc-$tag.txt" 2>/dev/null || true
    echo "--- unique denials ---"
    grep -hoE 'denied +\{ [a-z_ ]+\} .*(scontext|comm)=[^ ]+.*tcontext=[^ ]+ tclass=[a-z_]+' \
        "/var/tmp/avc-$tag.txt" 2>/dev/null \
        | sed -E 's/pid=[0-9]+ //; s/ino=[0-9]+ //; s/dev="[^"]*" //' \
        | sort -u | head -80 || echo '(none)'
    echo "--- lvm / udev / mount relevant ---"
    grep -E 'lvm_t|udev_t|mount_t|init_t.*tclass=(system|service)|device' \
        "/var/tmp/avc-$tag.txt" 2>/dev/null | sort -u | head -40 || echo '(none)'
}

dump_boot_journal() {
    echo "===== journal: lvm / dm / mount / timeout ====="
    journalctl -b -o short-precise --no-pager | grep -E \
        'systemd-run|vgchange|lvm-activate|dev-mapper|home\.mount|var\.mount|Timed out waiting|Dependency failed|emergency|local-fs' \
        | tail -80 || true
}

case "$reboot_count" in
0)
    setup_lvm_filesystems
    switch_mls_permissive
    date +%s >"$STATE"
    tmt-reboot -t 1800
    ;;
1)
    # Boot #1: permissive MLS, autorelabel runs, LVs must come up.
    for i in $(seq 1 100); do
        [ -e /.autorelabel ] || break
        sleep 15
    done
    [ -e /.autorelabel ] && { fixfiles -F restore / || true; rm -f /.autorelabel; }

    sestatus
    getenforce
    lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT
    dump_boot_journal
    # Permissive, so this must hold; if the LVs are missing here the guest is
    # not set up the way the bug needs and nothing below is meaningful.
    assert_separate_lvm_mounts "permissive-boot" \
        || die "LVs not mounted even in permissive -- setup problem, not a policy bug"

    # The goldmine: every denial on the real LVM path, unblocked.
    dump_boot_avcs permissive

    install_udev_fix
    sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
    grep -E '^(SELINUX|SELINUXTYPE)=' /etc/selinux/config
    tmt-reboot -t 1800
    ;;
*)
    # Boot #2: enforcing MLS. This is the bug report's exact scenario.
    sestatus
    getenforce | grep -qx Enforcing || die "not enforcing"
    sestatus | grep -qi mls || die "not MLS"
    lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT
    dump_boot_journal
    dump_boot_avcs enforcing

    if journalctl -b --no-pager | grep -qE 'Timed out waiting for device|Dependency failed for /(home|var)'; then
        echo "FAIL: device timeout / mount dependency failure on enforcing boot" >&2
        exit 1
    fi
    assert_separate_lvm_mounts "enforcing-boot" \
        || die "separate /home or /var failed to mount under MLS enforcing"

    echo "PASS: MLS enforcing boot with LVM-backed separate /home and /var"
    ;;
esac
