#!/bin/bash
# Do the reported relabel operations as staff_t under MLS enforcing.
#
# The bug report's AVCs (genhomedircon, setfiles, fixfiles) all came from a
# root:staff_r:staff_t session, and all were permissive=1, so nobody has seen
# how they behave when enforced. runcon cannot be used to get there: sysadm_t
# has no transition down to staff_t. This logs in over ssh instead, so sshd
# establishes the context through pam_selinux the way a real session does.
#
# Arm A runs the operations as staff_t, arm B as sysadm_t (root is mapped to
# sysadm_u by prepare_for_mls). Comparing the two shows whether the documented
# "switch to sysadm_r first" workaround is in fact sufficient.
set -eo pipefail

reboot_count="${TMT_REBOOT_COUNT:-0}"
STAFF_USER=mlsstaff
KEY=/root/.ssh/mls_staff_key

# shellcheck source=/dev/null
source "$TMT_TREE/tmt/prepare_for_mls.sh"

die() { echo "FAIL: $*" >&2; exit 1; }

create_staff_user() {
    # selinux-policy-mls must exist before prepare_for_mls_configure runs
    # semanage against SELINUXTYPE=mls, or the store cannot be accessed
    dnf install -y selinux-policy-mls policycoreutils-python-utils audit \
        openssh-clients openssh-server
    id "$STAFF_USER" >/dev/null 2>&1 || useradd -m "$STAFF_USER"
    semanage login -a -s staff_u "$STAFF_USER" 2>/dev/null \
        || semanage login -m -s staff_u "$STAFF_USER"
    mkdir -p /root/.ssh
    [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -f "$KEY"
    install -d -m 700 -o "$STAFF_USER" -g "$STAFF_USER" "/home/$STAFF_USER/.ssh"
    install -m 600 -o "$STAFF_USER" -g "$STAFF_USER" \
        "$KEY.pub" "/home/$STAFF_USER/.ssh/authorized_keys"
    systemctl enable --now sshd
    semanage login -l
}

as_staff() {
    ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -i "$KEY" "$STAFF_USER@localhost" "$@"
}

# Run one operation in both domains and record the outcome + any denials.
probe() {
    local label=$1 cmd=$2 ts rc_staff rc_sysadm
    echo
    echo "=============== $label ==============="
    sleep 1; ts=$(date +%T)

    set +e
    as_staff "$cmd" >/tmp/staff.out 2>&1; rc_staff=$?
    set -e
    echo "--- staff_t rc=$rc_staff ---"
    tail -5 /tmp/staff.out
    echo "--- staff_t denials ---"
    ausearch -m avc,user_avc,selinux_err -i --input-logs -ts "$ts" 2>/dev/null \
        | grep 'denied' | sed -E 's/ pid=[0-9]+//; s/ ino=[0-9]+//' | sort -u | head -20 \
        || echo '(none)'

    sleep 1; ts=$(date +%T)
    set +e
    bash -c "$cmd" >/tmp/sysadm.out 2>&1; rc_sysadm=$?
    set -e
    echo "--- sysadm_t rc=$rc_sysadm ---"
    tail -5 /tmp/sysadm.out
    echo "--- sysadm_t denials ---"
    ausearch -m avc,user_avc,selinux_err -i --input-logs -ts "$ts" 2>/dev/null \
        | grep 'denied' | sed -E 's/ pid=[0-9]+//; s/ ino=[0-9]+//' | sort -u | head -20 \
        || echo '(none)'

    echo "RESULT $label: staff_t=$rc_staff sysadm_t=$rc_sysadm"
}

case "$reboot_count" in
0)
    create_staff_user
    prepare_for_mls_configure
    prepare_for_mls_reboot
    ;;
1)
    deadline=$(( $(date +%s) + 1500 ))
    while [ -e /.autorelabel ] || systemctl is-active --quiet selinux-autorelabel.service 2>/dev/null; do
        [ "$(date +%s)" -lt "$deadline" ] || die "autorelabel still running after 25m"
        sleep 15
    done
    prepare_for_mls_set_enforcing
    prepare_for_mls_reboot
    ;;
*)
    sestatus
    [ "$(getenforce)" = Enforcing ] || die "not enforcing"
    sestatus | grep -qi mls || die "not MLS"

    echo "===== session contexts ====="
    echo "root session: $(id -Z)"
    echo "staff session: $(as_staff 'id -Z' 2>&1 || echo 'SSH FAILED')"

    as_staff 'id -Z' >/dev/null 2>&1 || die "cannot get a staff_t session over ssh"

    rm -f /.autorelabel
    probe "fixfiles-onboot" 'fixfiles -F onboot'
    echo "--- /.autorelabel label after staff_t run ---"
    ls -Z /.autorelabel 2>/dev/null || echo '(not created)'
    rm -f /.autorelabel

    probe "setfiles-auditlog" \
      'setfiles -v -n -q /etc/selinux/mls/contexts/files/file_contexts /var/log/audit'
    probe "semodule-list" 'semodule -l'
    probe "semanage-genhomedircon" 'semodule -B'

    rm -f /.autorelabel
    echo
    echo "##### SUMMARY #####"
    echo "Compare RESULT lines above: a non-zero staff_t rc with a zero sysadm_t rc"
    echo "means the operation needs sysadm_r, i.e. the documented workaround is"
    echo "the fix and no policy change is required."
    ;;
esac
