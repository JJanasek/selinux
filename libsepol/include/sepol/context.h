#ifndef _SEPOL_CONTEXT_H_
#define _SEPOL_CONTEXT_H_

#include <sepol/context_record.h>
#include <sepol/flask.h>
#include <sepol/policydb.h>
#include <sepol/handle.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* -- Deprecated -- */

extern int sepol_check_context(const char *context);

/* -- End deprecated -- */

extern int sepol_context_check(sepol_handle_t *handle,
			       const sepol_policydb_t *policydb,
			       const sepol_context_t *context);

extern int sepol_mls_contains(sepol_handle_t *handle,
			      const sepol_policydb_t *policydb,
			      const char *mls1, const char *mls2,
			      int *response);

extern int sepol_mls_check(sepol_handle_t *handle,
			   const sepol_policydb_t *policydb, const char *mls);

/*
 * Build a security context string from policy-internal symbol values (1-based)
 * and optional MLS range string (same MLS syntax as in full context strings).
 * When MLS is disabled for the policy, mls_range must be NULL or empty.
 * *out_len counts the terminating NUL, so it is strlen(*out) + 1.
 */
extern int sepol_values_to_context_string(sepol_handle_t *handle,
					  const sepol_policydb_t *policydb,
					  uint32_t user_val, uint32_t role_val,
					  uint32_t type_val,
					  const char *mls_range, char **out,
					  size_t *out_len);

extern int sepol_values_to_context_record(sepol_handle_t *handle,
					  const sepol_policydb_t *policydb,
					  uint32_t user_val, uint32_t role_val,
					  uint32_t type_val,
					  const char *mls_range,
					  sepol_context_t **record);

/*
 * Resolve a SID to a context using only the given policydb (no process-global
 * sepol_set_policydb / sepol_set_sidtab). Builds a temporary SID table from
 * the policy's initial SID contexts on each call; for many lookups prefer
 * sepol_sid_table_t with sepol_sid_table_load_isids().
 *
 * *out_len counts the terminating NUL, so it is strlen(*out) + 1.
 *
 * Fails if the policy does not define the SID. This differs from the
 * process-global sepol_sid_to_context_*() below, which follow the kernel
 * and report the unlabeled context for an unknown SID.
 */
extern int
sepol_policydb_sid_to_context_string(sepol_handle_t *handle,
				     const sepol_policydb_t *policydb,
				     uint32_t sid, char **out, size_t *out_len);

extern int
sepol_policydb_sid_to_context_record(sepol_handle_t *handle,
				     const sepol_policydb_t *policydb,
				     uint32_t sid, sepol_context_t **record);

/*
 * Resolve a SID against the process-global policydb and sidtab (see
 * sepol_set_policydb() and sepol_sid_table_activate()). The caller owns
 * *record and must free it with sepol_context_free().
 *
 * The two globals are set independently, so it is the caller's job to
 * keep them consistent: a sidtab installed by sepol_sid_table_activate()
 * is only meaningful alongside the policydb its SIDs were loaded from.
 * A never-set policydb, or one whose symbol indexes are not built, fails
 * with STATUS_ERR, as does a context whose user, role, type, sensitivity or
 * categories the policydb does not define. Two different but valid policies
 * cannot be told apart: such a mismatch resolves to a context whose names
 * come from the policydb, not from the policy the SIDs were loaded from.
 * Prefer sepol_policydb_sid_to_context_record() above, which takes the
 * policydb explicitly and cannot be mispaired.
 *
 * Also declared in <sepol/policydb/services.h> alongside the older
 * string-returning sepol_sid_to_context(), which this header does not
 * re-declare.
 */
extern int sepol_sid_to_context_record(sepol_handle_t *handle,
				       sepol_security_id_t sid,
				       sepol_context_t **record);

#ifdef __cplusplus
}
#endif

#endif
