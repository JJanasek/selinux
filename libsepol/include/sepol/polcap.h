#ifndef _SEPOL_POLCAP_H_
#define _SEPOL_POLCAP_H_

#include <sepol/handle.h>
#include <sepol/policydb.h>
#include <sepol/policydb/polcaps.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sepol_polcap_iter sepol_polcap_iter_t;

/*
 * Unlike permissive types, policy capabilities are not kernel-format
 * only: policydb_write() and policydb_read() both handle policycaps
 * unconditionally, for every policy_type, and checkpolicy's
 * define_polcap() sets the bits at parse time regardless of whether it
 * is building a base, a module or a kernel policy. So this iterator can
 * legitimately yield capabilities from a POLICY_BASE/POLICY_MOD
 * policydb, including one read back from a compiled .pp.
 *
 * It is still empty on a policydb that has only been through
 * sepol_policydb_create(), like every other iterator here; see
 * "Introspecting a policydb that has not been populated" in
 * sepol/policydb.h.
 */
extern int sepol_polcap_iter_create(sepol_handle_t *handle,
				    const sepol_policydb_t *p,
				    sepol_polcap_iter_t **iter);

extern void sepol_polcap_iter_destroy(sepol_polcap_iter_t *iter);

/* O(1) snapshot taken at *_create(); not refreshed if the policydb mutates. NULL iter returns 0. */
extern size_t sepol_polcap_iter_get_count(const sepol_polcap_iter_t *iter);

/*
 * Exhaustion: on success, *_next() returns 0. *has_next is set to 1 when
 * a capability was produced (*cap_num is a 0-based POLICYDB_CAP_*
 * number), or 0 when the iterator is exhausted, in which case *cap_num
 * is set to 0 and *cap_name to NULL. Returns non-zero on error. Note
 * that 0 is a valid capability number, so exhaustion must be detected
 * via *has_next, not via *cap_num.
 *
 * *cap_name may be NULL even when *has_next is 1: a policy built against
 * a newer libsepol can set a capability bit this build has no name for
 * (sepol_polcap_getname() returns NULL above POLICYDB_CAP_MAX). The
 * capability is still reported, because *cap_num is meaningful and
 * dropping it would silently hide it. Always check *cap_name before
 * dereferencing it.
 */
extern int sepol_polcap_iter_next(sepol_handle_t *handle,
				  sepol_polcap_iter_t *iter, uint32_t *cap_num,
				  const char **cap_name, int *has_next);

/*
 * sepol_polcap_getnum()/sepol_polcap_getname() are declared by
 * <sepol/policydb/polcaps.h>, included above.
 */

#ifdef __cplusplus
}
#endif

#endif
