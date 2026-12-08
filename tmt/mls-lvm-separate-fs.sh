#!/bin/bash
# MLS + separate /home on LVM: exercise the full LVM autoactivation chain
#
#   udev -> systemd-run (transient unit) -> lvm vgchange -aay (lvm_t)
#        -> dm device appears -> dev-mapper-*.device -> /home mount
#
# TF's public CentOS pool gives a single disk fully consumed by an XFS root
# (unshrinkable), and Artemis refuses a 2-disk hardware request, so the PV is
# loop-backed. The SELinux decisions on the chain above are identical; only the
# origin of the block device differs.
#
# Safety: the /home fstab entry uses nofail + a short device timeout, so a
# failure reproduces the reported symptom in the journal without stranding the
# guest in emergency mode and losing the logs.
set -euxo pipefail

reboot_count="${TMT_REBOOT_COUNT:-0}"
VG=vg_mls
IMG=/var/lib/mls-pv.img
FIX_MOD=udev_mls_transient
LOOP_UNIT=mls-loop-pv.service

die() { echo "FATAL: $*" >&2; exit 1; }

setup_loop_lvm() {
    dnf install -y lvm2 xfsprogs util-linux

    truncate -s 8G "$IMG"
    local dev
    dev=$(losetup -f --show "$IMG") || die "losetup failed"
    echo "loop_dev=$dev"

    pvcreate -y -ff "$dev"
    vgcreate "$VG" "$dev"
    lvcreate -y -L 2G -n home "$VG"
    lvcreate -y -L 2G -n data "$VG"
    mkfs.xfs -f "/dev/$VG/home"
    mkfs.xfs -f "/dev/$VG/data"

    # migrate /home onto the LV
    mkdir -p /mnt/new_home
    mount "/dev/$VG/home" /mnt/new_home
    cp -a /home/. /mnt/new_home/ 2>/dev/null || true
    sync
    umount /mnt/new_home
    mkdir -p /srv/mls_data

    # Re-establish the loop device early at every boot so udev sees the PV and
    # fires the LVM autoactivation rule, exactly as a real PV would.
    cat >"/etc/systemd/system/$LOOP_UNIT" <<EOF
[Unit]
Description=MLS test loop-backed PV
DefaultDependencies=no
After=systemd-udevd.service
Before=local-fs-pre.target
RequiresMountsFor=/var/lib

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/losetup -f --show $IMG

[Install]
WantedBy=local-fs-pre.target
EOF
    systemctl enable "$LOOP_UNIT"

    # nofail: reproduce the timeout symptom without killing the guest
    grep -q "^/dev/mapper/$VG-home" /etc/fstab || echo \
      "/dev/mapper/$VG-home /home xfs defaults,nofail,x-systemd.device-timeout=45s 0 2" >>/etc/fstab
    grep -q "^/dev/mapper/$VG-data" /etc/fstab || echo \
      "/dev/mapper/$VG-data /srv/mls_data xfs defaults,nofail,x-systemd.device-timeout=45s 0 2" >>/etc/fstab
    cat /etc/fstab
    lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT
    vgs; lvs
}

switch_mls_permissive() {
    dnf install -y selinux-policy-mls policycoreutils-python-utils audit
    sed -i 's/^SELINUX=.*/SELINUX=permissive/' /etc/selinux/config
    sed -i 's/^SELINUXTYPE=.*/SELINUXTYPE=mls/' /etc/selinux/config
    semanage login -N -m -s sysadm_u root || true
    fixfiles -F onboot
    grep -E '^(SELINUX|SELINUXTYPE)=' /etc/selinux/config
}

install_udev_fix() {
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

# Authoritative runtime test of the chain, independent of boot ordering:
# deactivate the VG, drop the loop device, then re-add it and let udev drive
# autoactivation the way a hotplugged PV would.
retrigger_autoactivation() {
    local tag="$1"
    echo "===== [$tag] re-trigger LVM autoactivation via udev ====="
    umount /home 2>/dev/null || true
    umount /srv/mls_data 2>/dev/null || true
    vgchange -an "$VG" || true
    losetup -D || true
    sleep 2
    systemctl reset-failed || true
    local dev
    dev=$(losetup -f --show "$IMG")
    echo "[$tag] re-attached $dev"
    udevadm settle -t 60 || true
    sleep 5
    echo "--- dm devices ---"
    lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT
    dmsetup ls || true
    echo "--- transient activation units ---"
    systemctl list-units --all --no-pager --no-legend 'lvm-activate*' || true
    for u in $(systemctl list-units --all --no-legend --no-pager 'lvm-activate*' | awk '{print $1}'); do
        systemctl show -p Result -p ActiveState -p ExecMainStatus "$u" || true
    done
}

dump_avcs() {
    local tag="$1" since="$2"
    echo "===== [$tag] ausearch since $since ====="
    ausearch -m avc,user_avc,selinux_err -i --input-logs -ts "$since" \
        >"/var/tmp/avc-$tag.txt" 2>/dev/null || true
    echo "--- unique denials ---"
    grep -hoE 'denied +\{ [a-z_ ]+\} .*' "/var/tmp/avc-$tag.txt" 2>/dev/null \
        | sed -E 's/ pid=[0-9]+//g; s/ ino=[0-9]+//g; s/dev="[^"]*" //g; s/ path=[^ ]+//g' \
        | sort -u | head -60 || echo '(none)'
    echo "--- lvm / udev / mount / device relevant ---"
    grep -E 'lvm_t|udev_t|mount_t|tclass=(system|service)|fixed_disk|device_t' \
        "/var/tmp/avc-$tag.txt" 2>/dev/null | sort -u | head -40 || echo '(none)'
}

dump_journal() {
    echo "===== journal: lvm / dm / mount / timeout ====="
    journalctl -b -o short-precise --no-pager | grep -E \
      'systemd-run|vgchange|lvm-activate|dev-mapper|home\.mount|mls_data|Timed out waiting|Dependency failed|emergency|local-fs|mls-loop-pv' \
      | tail -80 || true
}

report_mounts() {
    local phase="$1" m src rc=0
    for m in /home /srv/mls_data; do
        src=$(findmnt -n -o SOURCE "$m" 2>/dev/null || true)
        echo "$phase: $m = ${src:-<NOT MOUNTED>}"
        case "$src" in /dev/mapper/$VG-*|/dev/$VG/*) ;; *) rc=1 ;; esac
    done
    return $rc
}

case "$reboot_count" in
0)
    setup_loop_lvm
    switch_mls_permissive
    tmt-reboot -t 1800
    ;;
1)
    for i in $(seq 1 100); do [ -e /.autorelabel ] || break; sleep 15; done
    [ -e /.autorelabel ] && { fixfiles -F restore / || true; rm -f /.autorelabel; }

    sestatus; getenforce
    dump_journal
    report_mounts "permissive-boot" || echo "NOTE: not mounted at boot (permissive)"
    dump_avcs permissive-boot boot

    # Clean window: the chain under permissive, unblocked.
    TS=$(date +%T); sleep 1
    retrigger_autoactivation permissive
    report_mounts "permissive-retrigger" || true
    dump_avcs permissive-retrigger "$TS"

    install_udev_fix
    sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
    tmt-reboot -t 1800
    ;;
*)
    sestatus
    getenforce | grep -qx Enforcing || die "not enforcing"
    sestatus | grep -qi mls || die "not MLS"

    dump_journal
    echo "##### BOOT-TIME RESULT #####"
    boot_ok=0; report_mounts "enforcing-boot" || boot_ok=1
    dump_avcs enforcing-boot boot

    echo "##### RUNTIME RESULT #####"
    TS=$(date +%T); sleep 1
    retrigger_autoactivation enforcing
    rt_ok=0; report_mounts "enforcing-retrigger" || rt_ok=1
    dump_avcs enforcing-retrigger "$TS"

    echo "##### SUMMARY #####"
    echo "enforcing boot mounts ok: $([ $boot_ok -eq 0 ] && echo YES || echo NO)"
    echo "enforcing runtime autoactivation ok: $([ $rt_ok -eq 0 ] && echo YES || echo NO)"
    journalctl -b --no-pager | grep -qE 'Timed out waiting for device' \
        && echo "device timeout PRESENT on enforcing boot" \
        || echo "no device timeout on enforcing boot"

    [ $rt_ok -eq 0 ] || die "LVM autoactivation chain still broken under MLS enforcing with the udev fix applied"
    echo "PASS: MLS enforcing, LVM autoactivation and separate-fs mount both work"
    ;;
esac
