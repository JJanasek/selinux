#!/bin/bash
# Gate: cloud-init must reach "done" under MLS enforcing with no denials
# for the cloud-init related domains. Full denial list is always dumped.
timeout 300 cloud-init status --wait || true
status=$(cloud-init status --long 2>&1)
echo "$status"
sestatus
avc=$(ausearch -m AVC,USER_AVC --input-logs -ts boot 2>/dev/null || true)
echo "=== all denials since boot ==="
echo "$avc" | grep -E 'avc: +denied' | cut -c1-400
echo "=== denials for cloud-init domains ==="
bad=$(echo "$avc" | grep -E 'avc: +denied' | grep -E 'scontext=[^ ]*:(cloud_init_t|initrc_t|udev_t|fsadm_t|ssh_keygen_t|passwd_t|dhcpc_t|ifconfig_t):|tcontext=[^ ]*:cloud_init_t:' | grep -v 'permissive=1' | grep -vE 'tclass=process.*\{ (noatsecure|rlimitinh|siginh)|capability=12' || true)
echo "$bad" | cut -c1-400
rc=0
echo "$status" | grep -q '^status: done' || { echo "FAIL: cloud-init not done"; rc=1; }
[ -n "$bad" ] && { echo "FAIL: enforcing denials above"; rc=1; }
exit $rc
