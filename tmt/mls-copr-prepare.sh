#!/bin/bash
# Install selinux-policy-mls from COPR and switch the guest to MLS.
# COPR_REPO is required unless SKIP_COPR_INSTALL=1.
# With MLS_STAY_PERMISSIVE=1 the guest is left in permissive MLS.
set -eo pipefail

reboot_count="${TMT_REBOOT_COUNT:-0}"

# shellcheck source=/dev/null
source "$TMT_TREE/tmt/prepare_for_mls.sh"

die() { echo "FAIL: $*" >&2; exit 1; }

install_copr_policy_set() {
    dnf install -y 'dnf-command(copr)'
    dnf -y copr enable "${COPR_REPO:?set COPR_REPO}"
    # Prefer the COPR build even when the distro carries a higher version.
    for repo in /etc/yum.repos.d/_copr*.repo; do
        grep -q '^priority=' "$repo" || echo 'priority=1' >>"$repo"
    done
    dnf install -y --allowerasing \
        selinux-policy selinux-policy-devel selinux-policy-mls
}

# A split policy set silently produces a guest that is not running what we
# think it is, so check it rather than assume.
verify_policy_set() {
    local base mls
    base=$(rpm -q --qf '%{EVR}' selinux-policy)
    mls=$(rpm -q --qf '%{EVR}' selinux-policy-mls)
    [ "$base" = "$mls" ] || die "selinux-policy $base != selinux-policy-mls $mls"
    echo "selinux-policy set: $base"
}

# fixfiles -F onboot leaves /.autorelabel for selinux-autorelabel.service to
# act on during the next boot. That service may reboot the guest when it is
# done, so this can be interrupted; tmt re-runs the script and the loop then
# finds the flag already gone.
wait_for_autorelabel() {
    local deadline=$(( $(date +%s) + 1200 ))
    while [ -e /.autorelabel ] || systemctl is-active --quiet selinux-autorelabel.service 2>/dev/null; do
        [ "$(date +%s)" -lt "$deadline" ] || die "selinux-autorelabel still running after 20m"
        sleep 15
    done
}

verify_mls_ready() {
    [ "$(getenforce)" = Enforcing ] || die "not enforcing: $(getenforce)"
    [ "$(sestatus | awk -F': *' '/Loaded policy name/ {print $2}')" = mls ] || die "not MLS"
    semanage login -l | grep -q 'root.*sysadm_u' || die "root not mapped to sysadm_u"
}

case "$reboot_count" in
0)
    if [ "${SKIP_COPR_INSTALL:-0}" != 1 ]; then
        install_copr_policy_set
    fi
    dnf install -y policycoreutils-python-utils audit
    verify_policy_set
    prepare_for_mls_configure
    prepare_for_mls_reboot
    ;;
1)
    # Always wait, including in the permissive case: the AVC check must not
    # run while the relabel is still going, or it reports the relabel's own
    # denials.
    wait_for_autorelabel
    if [ "${MLS_STAY_PERMISSIVE:-0}" = 1 ]; then
        exit 0
    fi
    prepare_for_mls_set_enforcing
    prepare_for_mls_reboot
    ;;
*)
    verify_mls_ready
    ;;
esac
