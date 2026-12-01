#!/bin/bash
# EL9 MLS: separate /home LV + udev systemd-run transient-unit fix.
set -eo pipefail

reboot_count="${TMT_REBOOT_COUNT:-0}"
FIX_MOD=udev_mls_transient

grow_lvm_free() {
    # Best-effort: grow partition/PV so we can lvcreate /home
    dnf install -y cloud-utils-growpart lvm2 xfsprogs >/dev/null 2>&1 || dnf install -y lvm2 xfsprogs >/dev/null
    root_src=$(findmnt -n -o SOURCE /)
    # e.g. /dev/mapper/cs-root or /dev/cs/root
    if [[ "$root_src" == /dev/mapper/* ]]; then
        dm=${root_src##*/}
        vg=${dm%-*}
        # mapper escapes: cs-root -> vg cs, lv root; rhel_foo-root harder
        vg=$(lvs --noheadings -o vg_name "$root_src" 2>/dev/null | awk '{print $1}')
    else
        vg=$(lvs --noheadings -o vg_name "$root_src" 2>/dev/null | awk '{print $1}')
    fi
    : "${vg:?cannot detect VG}"
    pv=$(pvs --noheadings -o pv_name -S "vg_name=$vg" | awk 'NR==1{print $1}')
    echo "INFO: root=$root_src vg=$vg pv=$pv"
    # grow disk partition if possible
    if [ -n "$pv" ]; then
        pkname=$(lsblk -no PKNAME "$pv" 2>/dev/null | head -1)
        partnum=$(lsblk -no PARTNUM "$pv" 2>/dev/null | head -1)
        if [ -n "$pkname" ] && [ -n "$partnum" ]; then
            growpart "/dev/$pkname" "$partnum" || true
            pvresize "$pv" || true
        fi
    fi
    vgs "$vg"
}

install_fix_module() {
    dnf install -y checkpolicy policycoreutils selinux-policy-devel >/dev/null
    tmp=$(mktemp -d)
    cat >"$tmp/$FIX_MOD.te" <<'TE'
policy_module(udev_mls_transient, 1.0)

gen_require(`
	type udev_t;
	type init_t;
')

allow udev_t init_t:service start;
TE
    make -C "$tmp" -f /usr/share/selinux/devel/Makefile "$FIX_MOD.pp"
    semodule -i "$tmp/$FIX_MOD.pp"
    semodule -lfull | grep -F "$FIX_MOD" || semodule -l | grep -F "$FIX_MOD"
    echo "INSTALLED $FIX_MOD"
}

ensure_separate_home() {
    if findmnt -n /home >/dev/null 2>&1; then
        src=$(findmnt -n -o SOURCE /home)
        root_src=$(findmnt -n -o SOURCE /)
        if [ "$src" != "$root_src" ]; then
            echo "INFO: /home already on separate fs: $src"
            findmnt /home
            return 0
        fi
        echo "INFO: /home is on root fs ($src); creating dedicated LV"
    fi
    grow_lvm_free
    vg=$(lvs --noheadings -o vg_name "$(findmnt -n -o SOURCE /)" | awk '{print $1}')
    free=$(vgs --noheadings --units m -o vg_free "$vg" | awk '{print int($1)}')
    echo "INFO: VG=$vg free=${free}M"
    if [ "${free:-0}" -lt 512 ]; then
        echo "FAIL: need >=512M free in VG $vg for separate /home LV" >&2
        vgs; pvs; lsblk; exit 1
    fi
    # move existing /home aside
    umount /home 2>/dev/null || true
    mkdir -p /home
    if [ -e "/dev/$vg/home_mls" ]; then
        echo "INFO: LV home_mls already exists"
    else
        lvcreate -y -L 512M -n home_mls "$vg"
        mkfs.xfs -f "/dev/$vg/home_mls"
    fi
    mkdir -p /mnt/home_mls
    mount "/dev/$vg/home_mls" /mnt/home_mls
    if [ "$(ls -A /home 2>/dev/null)" ]; then
        cp -a /home/. /mnt/home_mls/ || true
    fi
    umount /mnt/home_mls
    uuid=$(blkid -s UUID -o value "/dev/$vg/home_mls")
    # replace any existing /home fstab line
    if grep -qE '[[:space:]]/home[[:space:]]' /etc/fstab; then
        sed -i -E 's|^[^#]*[[:space:]]/home[[:space:]].*|# &|' /etc/fstab
    fi
    grep -q "UUID=$uuid" /etc/fstab || echo "UUID=$uuid /home xfs defaults 0 2" >>/etc/fstab
    mount /home
    restorecon -Rv /home || true
    echo "INFO: separate /home on /dev/$vg/home_mls uuid=$uuid"
    findmnt /home
    lsblk
}

switch_mls_permissive() {
    dnf install -y selinux-policy-mls policycoreutils-python-utils audit >/dev/null
    sed -i 's/^SELINUX=.*/SELINUX=permissive/' /etc/selinux/config
    sed -i 's/^SELINUXTYPE=.*/SELINUXTYPE=mls/' /etc/selinux/config
    semanage login -N -m -s sysadm_u root || true
    semanage boolean -N -m --on ssh_sysadm_login || true
    fixfiles -F onboot
    echo "INFO: MLS permissive + /.autorelabel"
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
        echo "WARN: autorelabel marker still present; running fixfiles restore"
        fixfiles -F restore / || true
        rm -f /.autorelabel
    fi
    echo "===== after MLS permissive boot ====="
    sestatus || true
    findmnt / /home || true
    install_fix_module
    # Exercise udev LVM activation path while still permissive
    for pv in $(pvs --noheadings -o pv_name); do
        udevadm trigger --action=add --sysname-match="$(basename "$pv")" || \
            udevadm trigger --action=add "$pv" || true
    done
    udevadm settle -t 60 || true
    sleep 2
    echo "===== ausearch after fix (permissive) ====="
    ausearch -m avc,user_avc,selinux_err -i --input-logs -ts boot 2>/dev/null | \
        grep -E 'udev_t.*service|comm=systemd-run|init_t:service' || echo 'NO udev/systemd-run service AVC'
    sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
    grep -E '^(SELINUX|SELINUXTYPE)=' /etc/selinux/config
    tmt-reboot -t 1200
    ;;
*)
    echo "===== enforcing MLS ready ====="
    [ "$(getenforce)" = Enforcing ] || { echo "FAIL: not enforcing"; exit 1; }
    sestatus | grep -qi mls || { echo "FAIL: not MLS"; exit 1; }
    findmnt /home >/dev/null || { echo "FAIL: /home not mounted"; exit 1; }
    echo "PASS: enforcing MLS with /home mounted"
    ;;
esac
