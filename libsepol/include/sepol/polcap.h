#ifndef _SEPOL_POLCAP_H_
#define _SEPOL_POLCAP_H_

#include <sepol/handle.h>
#include <sepol/policydb.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sepol_polcap_iter sepol_polcap_iter_t;

/*
 * Unlike permissive types, policy capabilities are not kernel-format
 * only: sepol_policydb_write() and sepol_policydb_read() handle them for
 * every policy type, and checkpolicy sets them while parsing, whether it
 * is building a base, a module or a kernel policy. So this iterator can
 * legitimately yield capabilities from a SEPOL_POLICY_BASE or
 * SEPOL_POLICY_MOD policydb, including one read back from a compiled .pp.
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
 * Exhaustion: on success, *_next() returns 0. *has_next is set to 1 when a
 * capability was produced (*cap_num is a 0-based policy capability number, see
 * sepol_polcap_getname()), or 0 when the iterator is exhausted, in which case
 * *cap_num is set to 0 and *cap_name to NULL. Returns non-zero on error. Note
 * that 0 is a valid capability number, so exhaustion must be detected via
 * *has_next, not via *cap_num.
 *
 * A policy that sets a capability this build has no name for is rejected
 * when it is read, so *cap_name is not NULL for a policy that was read or
 * expanded. Should a policydb hold such a capability anyway, it is still
 * reported, with *cap_name NULL.
 */
extern int sepol_polcap_iter_next(sepol_handle_t *handle,
				  sepol_polcap_iter_t *iter, uint32_t *cap_num,
				  const char **cap_name, int *has_next);

/*
 * sepol_polcap_getnum()/sepol_polcap_getname(), which convert between a
 * capability number and its name, are declared in
 * <sepol/policydb/polcaps.h>.
 */

#ifdef __cplusplus
}
#endif

#endif
