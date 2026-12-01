#!/bin/bash
# MLS permissive AVC dump for separate-FS / LVM systemd-run boot failure.
# Stays permissive, does NOT install a fix — collect denials for RCA.
set -euxo pipefail

reboot_count="${TMT_REBOOT_COUNT:-0}"

trigger_udev_systemd_run() {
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

dump_avcs() {
    local tag="$1"
    echo "===== FULL ausearch ($tag) ====="
    set +e
    ausearch -m avc,user_avc,selinux_err -i --input-logs -ts boot >/tmp/avc-full.txt 2>/dev/null
    ar=$?
    set -e
    if [ "$ar" -eq 1 ]; then
        echo "(no AVC/USER_AVC/SELINUX_ERR since boot)"
        return 0
    fi
    echo "----- summary (comm / permission / tclass) -----"
    grep 'avc:  denied' /tmp/avc-full.txt | \
        sed -E 's/.*\{ ([^}]+) \}.*comm=([^ ]+).*tclass=([^ ]+).*/\2 | { \1 } | \3/' | \
        sort | uniq -c | sort -rn | head -60 || true
    echo "----- udev / systemd-run / init_t:system (bug path) -----"
    grep -E 'method_start_transient|mac_selinux_filter|udev_t.*init_t|comm=systemd-run|lvm-activate|tclass=system' \
        /tmp/avc-full.txt | head -80 || echo '(none)'
    echo "----- staff_t / genhomedircon / setfiles / fixfiles (RCA claim) -----"
    grep -E 'staff_t|genhomedircon|setfiles|fixfiles|semanage_store_t|selinux_config_t|seusers|\.autorelabel' \
        /tmp/avc-full.txt | head -80 || echo '(none)'
    echo "----- raw count -----"
    grep -c 'avc:  denied' /tmp/avc-full.txt || true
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
    getenforce
    findmnt / /home || true
    echo "===== permissive: trigger udev systemd-run (no policy fix) ====="
    trigger_udev_systemd_run || true
    dump_avcs "after udev trigger, still permissive"
    # stay permissive, reboot once more to collect boot-time denials
    grep -E '^(SELINUX|SELINUXTYPE)=' /etc/selinux/config
    tmt-reboot -t 1200
    ;;
*)
    sestatus
    getenforce | grep -qi permissive
    sestatus | grep -qi mls
    findmnt / /home || true
    echo "===== journal lvm/udev/home (permissive boot) ====="
    journalctl -b -o short-precise --no-pager | \
        grep -E 'systemd-run|vgchange|home.mount|Timed out waiting|lvm-activate|mls-udev-transient|Failed.*udev' | \
        tail -80 || true
    dump_avcs "permissive MLS boot"
    echo "===== re-trigger udev systemd-run on permissive boot ====="
    sleep 1
    BEFORE_TS=$(date +%T)
    trigger_udev_systemd_run || true
    echo "===== ausearch since trigger $BEFORE_TS ====="
    set +e
    ausearch -m avc,user_avc,selinux_err -i --input-logs -ts "$BEFORE_TS" >/tmp/avc-trig.txt 2>/dev/null
    set -e
    grep -E 'method_start_transient|mac_selinux_filter|udev_t.*init_t|staff_t|genhomedircon|setfiles' \
        /tmp/avc-trig.txt | head -40 || echo '(none matching filters)'
    echo "===== FULL trigger window ====="
    cat /tmp/avc-trig.txt || true
    ;;
esac
