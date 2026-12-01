#!/bin/bash
# EL9 MLS: prove udev_t can start transient units (systemd-run) after fix,
# with a separate /home LV when the VG has free space.
set -euxo pipefail

reboot_count="${TMT_REBOOT_COUNT:-0}"
FIX_MOD=udev_mls_transient

install_fix_module() {
    dnf install -y checkpolicy policycoreutils selinux-policy-devel
    tmp=$(mktemp -d)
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

trigger_udev_systemd_run() {
    # Runs systemd-run in udev_t via a one-shot udev rule (same path as LVM).
    unit="mls-udev-transient-test"
    systemctl reset-failed "$unit.service" 2>/dev/null || true
    systemctl stop "$unit.service" 2>/dev/null || true
    rm -f /etc/udev/rules.d/99-mls-udev-transient-test.rules
    cat >/etc/udev/rules.d/99-mls-udev-transient-test.rules <<EOF
ACTION=="add", SUBSYSTEM=="mem", KERNEL=="null", RUN+="/usr/bin/systemd-run --no-block --property DefaultDependencies=no --unit $unit /bin/true"
EOF
    udevadm control --reload
    udevadm settle -t 30 || true
    udevadm trigger --action=add --subsystem-match=mem --sysname-match=null
    udevadm settle -t 30 || true
    sleep 2
    systemctl show -p ActiveState -p Result -p ExecMainStatus "$unit.service" || true
    # cleanup rule so it does not fire forever
    rm -f /etc/udev/rules.d/99-mls-udev-transient-test.rules
    udevadm control --reload
}

ensure_separate_home() {
    dnf install -y lvm2 xfsprogs util-linux
    lsblk
    vgs || true
    pvs || true
    root_src=$(findmnt -n -o SOURCE /)
    echo "root_src=$root_src"
    if ! lvs "$root_src" >/dev/null 2>&1; then
        echo "WARN: root is not an LV; skip dedicated /home LV (AVC trigger still runs)"
        return 0
    fi
    vg=$(lvs --noheadings -o vg_name "$root_src" | awk '{print $1}')
    echo "vg=$vg"
    # grow PV if possible
    dnf install -y cloud-utils-growpart || true
    pv=$(pvs --noheadings -o pv_name -S "vg_name=$vg" | awk 'NR==1{print $1}')
    if [ -n "$pv" ]; then
        pk=$(lsblk -no PKNAME "$pv" | head -1 || true)
        pn=$(lsblk -no PARTNUM "$pv" | head -1 || true)
        if [ -n "${pk:-}" ] && [ -n "${pn:-}" ]; then
            growpart "/dev/$pk" "$pn" || true
            pvresize "$pv" || true
        fi
    fi
    free=$(vgs --noheadings --units m -o vg_free "$vg" | tr -d ' ' | awk '{print int($1)}')
    echo "free=${free}M"
    home_src=$(findmnt -n -o SOURCE /home 2>/dev/null || true)
    if [ -n "$home_src" ] && [ "$home_src" != "$root_src" ]; then
        echo "INFO: /home already separate: $home_src"
        findmnt /home
        return 0
    fi
    if [ "${free:-0}" -lt 512 ]; then
        echo "WARN: not enough VG free space for /home LV; continue with AVC trigger only"
        return 0
    fi
    umount /home 2>/dev/null || true
    mkdir -p /home
    if ! [ -e "/dev/$vg/home_mls" ]; then
        lvcreate -y -L 512M -n home_mls "$vg"
        mkfs.xfs -f "/dev/$vg/home_mls"
    fi
    mkdir -p /mnt/home_mls
    mount "/dev/$vg/home_mls" /mnt/home_mls
    if [ "$(ls -A /home 2>/dev/null || true)" ]; then
        cp -a /home/. /mnt/home_mls/ || true
    fi
    umount /mnt/home_mls
    uuid=$(blkid -s UUID -o value "/dev/$vg/home_mls")
    if grep -qE '[[:space:]]/home[[:space:]]' /etc/fstab; then
        sed -i -E 's|^[^#]*[[:space:]]/home[[:space:]].*|# &|' /etc/fstab
    fi
    grep -q "UUID=$uuid" /etc/fstab || echo "UUID=$uuid /home xfs defaults 0 2" >>/etc/fstab
    mount /home
    restorecon -Rv /home || true
    findmnt /home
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

case "$reboot_count" in
0)
    ensure_separate_home
    switch_mls_permissive
    tmt-reboot -t 1800
    ;;
1)
    for i in $(seq 1 80); do
        [ -e /.autorelabel ] || break
        sleep 15
    done
    if [ -e /.autorelabel ]; then
        fixfiles -F restore / || true
        rm -f /.autorelabel
    fi
    sestatus
    findmnt / /home || true
    echo "===== BEFORE fix: trigger udev systemd-run ====="
    trigger_udev_systemd_run || true
    echo "===== ausearch BEFORE fix ====="
    ausearch -m avc,user_avc,selinux_err -i --input-logs -ts recent 2>/dev/null | \
        grep -E 'udev_t|systemd-run|tclass=system|method_start_transient' | tail -40 || echo '(none)'
    echo "===== install fix ====="
    install_fix_module
    echo "===== AFTER fix: trigger udev systemd-run ====="
    # fresh stamp for ausearch
    sleep 2
    BEFORE_TS=$(date +%T)
    trigger_udev_systemd_run
    echo "===== ausearch AFTER fix (since $BEFORE_TS) ====="
    set +e
    ausearch -m avc,user_avc,selinux_err -i --input-logs -ts "$BEFORE_TS" >/tmp/avc-after.txt 2>/dev/null
    ar=$?
    set -e
    if grep -E 'method_start_transient|mac_selinux_filter|scontext=.*:udev_t:.*tcontext=.*:init_t:.*tclass=system' /tmp/avc-after.txt; then
        echo "FAIL: AVC still present after fix" >&2
        cat /tmp/avc-after.txt >&2
        exit 1
    fi
    echo "PASS: no udev_t init_t:system start/status AVC after fix"
    if [ "$ar" -eq 1 ]; then
        echo "PASS: ausearch found no AVC/SELINUX_ERR in window"
    else
        echo "===== other AVCs in window (informational) ====="
        grep 'avc:  denied' /tmp/avc-after.txt | head -20 || true
    fi
    sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
    grep -E '^(SELINUX|SELINUXTYPE)=' /etc/selinux/config
    tmt-reboot -t 1200
    ;;
*)
    sestatus
    getenforce | grep -qx Enforcing
    sestatus | grep -qi mls
    if findmnt /home >/dev/null 2>&1; then
        findmnt /home
    fi
    echo "===== journal lvm/udev/home ====="
    journalctl -b -o short-precise --no-pager | \
        grep -E 'systemd-run|vgchange|home.mount|Timed out waiting|lvm-activate|mls-udev-transient' | tail -80 || true
    echo "===== ausearch boot (udev system start) ====="
    set +e
    ausearch -m avc,user_avc,selinux_err -i --input-logs -ts boot >/tmp/avc-boot.txt 2>/dev/null
    br=$?
    set -e
    if grep -E 'method_start_transient|mac_selinux_filter|scontext=.*:udev_t:.*tcontext=.*:init_t:.*tclass=system' /tmp/avc-boot.txt; then
        echo "FAIL: udev_t init_t system AVC on enforcing boot" >&2
        exit 1
    fi
    echo "PASS: no udev_t -> init_t:system start/status AVC on enforcing boot"
    if [ "$br" -eq 1 ]; then
        echo "PASS: ausearch found no AVC/SELINUX_ERR since boot"
    else
        echo "===== other AVCs since boot (informational) ====="
        grep 'avc:  denied' /tmp/avc-boot.txt | head -30 || true
    fi

    echo "===== enforcing re-trigger udev systemd-run (no staff workaround) ====="
    sleep 1
    BEFORE_TS=$(date +%T)
    trigger_udev_systemd_run
    systemctl show -p ActiveState -p Result -p ExecMainStatus mls-udev-transient-test.service | tee /tmp/unit-show.txt
    grep -q 'Result=success' /tmp/unit-show.txt
    set +e
    ausearch -m avc,user_avc,selinux_err -i --input-logs -ts "$BEFORE_TS" >/tmp/avc-enf-trig.txt 2>/dev/null
    set -e
    if grep -E 'method_start_transient|mac_selinux_filter' /tmp/avc-enf-trig.txt; then
        echo "FAIL: transient-unit AVC after fix on enforcing" >&2
        exit 1
    fi
    echo "PASS: enforcing systemd-run via udev works without sysadm newrole workaround"

    echo "===== staff_t exercise (ticket reporter context; not the mount root cause) ====="
    # Mirror staff_r admin session from the bug report; capture AVCs separately.
    STAFF_CTX='staff_u:staff_r:staff_t:s0-s15:c0.c1023'
    sleep 1
    STAFF_TS=$(date +%T)
    set +e
    # RHEL runcon has no GNU '--' separator
    runcon "$STAFF_CTX" id -Z
    # same tools called out in the staff_t AVC dump from the ticket
    runcon "$STAFF_CTX" bash -c 'fixfiles -F onboot >/tmp/staff-fixfiles.out 2>&1; echo fixfiles_rc=$?'
    runcon "$STAFF_CTX" bash -c 'setfiles -v -n -q /etc/selinux/mls/contexts/files/file_contexts /var/log/audit >/tmp/staff-setfiles.out 2>&1; echo setfiles_rc=$?'
    runcon "$STAFF_CTX" bash -c 'semodule -l >/tmp/staff-semodule.out 2>&1; echo semodule_rc=$?'
    set -e
    echo "----- staff tool output (informational) -----"
    cat /tmp/staff-fixfiles.out 2>/dev/null | tail -20 || true
    cat /tmp/staff-setfiles.out 2>/dev/null | tail -20 || true
    echo "----- staff_t / genhomedircon / setfiles / fixfiles AVCs since $STAFF_TS -----"
    set +e
    ausearch -m avc,user_avc,selinux_err -i --input-logs -ts "$STAFF_TS" >/tmp/avc-staff.txt 2>/dev/null
    set -e
    grep -E 'staff_t|genhomedircon|setfiles|fixfiles|semanage_store_t|selinux_config_t|seusers|\.autorelabel' \
        /tmp/avc-staff.txt | head -60 || echo '(none)'
    echo "----- confirm udev transient path still clean after staff exercise -----"
    sleep 1
    AFTER_STAFF_TS=$(date +%T)
    trigger_udev_systemd_run
    set +e
    ausearch -m avc,user_avc,selinux_err -i --input-logs -ts "$AFTER_STAFF_TS" >/tmp/avc-after-staff.txt 2>/dev/null
    set -e
    if grep -E 'method_start_transient|mac_selinux_filter' /tmp/avc-after-staff.txt; then
        echo "FAIL: udev transient AVC after staff exercise" >&2
        exit 1
    fi
    echo "PASS: udev LVM-autoactivation path still OK under enforcing with staff_t noise separate"
    ;;
esac
