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
 * and an MLS range string (same MLS syntax as in full context strings).
 * When MLS is enabled for the policy, mls_range is required; when it is
 * disabled, mls_range must be NULL or empty.
 * *out_len counts the terminating NUL, so it is strlen(*out) + 1.
 *
 * The context is checked against the policy as it is, including that the
 * role may have the type and the user the role and MLS range. On a base or
 * module policydb role attributes are not expanded, so a role attribute is
 * accepted as the role, and a context that the kernel policy built from it
 * accepts can be rejected. Use a kernel policy to check contexts.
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
 * Resolve an initial SID to its context in the given policydb.
 *
 * *out_len counts the terminating NUL, so it is strlen(*out) + 1.
 *
 * Fails if the policy does not define the SID. This differs from the
 * process-global sepol_sid_to_context(), which follows the kernel and
 * reports the unlabeled context for an unknown SID.
 */
extern int
sepol_policydb_sid_to_context_string(sepol_handle_t *handle,
				     const sepol_policydb_t *policydb,
				     uint32_t sid, char **out, size_t *out_len);

extern int
sepol_policydb_sid_to_context_record(sepol_handle_t *handle,
				     const sepol_policydb_t *policydb,
				     uint32_t sid, sepol_context_t **record);

#ifdef __cplusplus
}
#endif

#endif
