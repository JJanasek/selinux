#!/bin/bash
# Dump all AVCs since boot, de-duplicated (permissive domains log, not deny).
timeout 300 cloud-init status --wait || true
cloud-init status --long || true
sestatus
echo "=== cloud-init context ==="; cat /var/log/cloud-init-selinux-context.log 2>&1 || true
echo "=== unique denials ==="
ausearch -m AVC,USER_AVC --input-logs -ts boot 2>/dev/null \
  | grep -o 'avc: *denied *{[^}]*}.*' \
  | sed -E 's/ pid=[0-9]+//; s/ ino=[0-9]+//; s/ dev="[^"]*"//; s/ name="[^"]*"/ name=X/; s/ path="[^"]*"/ path=X/; s/ permissive=[01]//' \
  | sed -E 's/.*{ *([^}]*)} *for *(.*)scontext=([^ ]*) tcontext=([^ ]*) tclass=([^ ]*).*/\3 -> \4 : \5 { \1}/' \
  | awk '{sub(/:s0.*->/," ->"); print}' | sort | uniq -c | sort -rn
echo "=== raw ==="
ausearch -m AVC,USER_AVC --input-logs -ts boot 2>&1 | head -2000
exit 0
