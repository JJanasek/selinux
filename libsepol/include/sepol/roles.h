#ifndef _SEPOL_ROLES_H_
#define _SEPOL_ROLES_H_

#include <sepol/policydb.h>
#include <sepol/role_record.h>
#include <sepol/handle.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct sepol_role_iter;
typedef struct sepol_role_iter sepol_role_iter_t;

/*
 * Return the number of roles, including role attributes. A kernel policy
 * read from a file has no role attributes, but checkpolicy leaves an unused
 * role value for each one, so the count can be smaller than the highest
 * role value: a loop over 1..count with sepol_role_value_to_name() can
 * fail and miss roles.
 */
extern int sepol_role_count(sepol_handle_t *handle, const sepol_policydb_t *p,
			    unsigned int *response);

/* Check if the specified role exists */
extern int sepol_role_exists(sepol_handle_t *handle, const sepol_policydb_t *p,
			     const sepol_role_key_t *key, int *response);

/*
 * Query a role - returns the role or NULL if not found.
 *
 * On a base or module policydb, what an optional block adds to a role is
 * missing; see "Optional blocks" in sepol/policydb.h. Role attributes are
 * not expanded there either: the types given to a role attribute are not
 * reported for its member roles, as they are on a kernel policy.
 */
extern int sepol_role_query(sepol_handle_t *handle, const sepol_policydb_t *p,
			    const sepol_role_key_t *key,
			    sepol_role_t **response);

/* Resolve a role value to its name.  Returns non-zero on invalid value,
 * including a value that no role uses: a kernel policy built by
 * checkpolicy has one for each role attribute, which it does not keep.
 * The returned pointer is borrowed from the policydb; do not free. */
extern int sepol_role_value_to_name(sepol_handle_t *handle,
				    const sepol_policydb_t *p, uint32_t value,
				    const char **name);

/* Query a role by value - returns the role or NULL if not found */
extern int sepol_role_query_by_value(sepol_handle_t *handle,
				     const sepol_policydb_t *p, uint32_t value,
				     sepol_role_t **response);

/*
 * Iterating roles. Iteration order follows ascending role value. Values
 * need not follow declaration order: when checkpolicy builds a kernel
 * policy it assigns them in hash order.
 *
 * Ownership: each successful sepol_role_iter_next() that produces an
 * item heap-allocates a fresh caller-owned sepol_role_t (free with
 * sepol_role_free()), including strdup'd type/subrole name lists.
 * Exhaustion: on success *_next() returns 0 and sets *has_next to
 * 1 when an item was produced, or 0 when the iterator is exhausted.
 * *item is additionally set to NULL on exhaustion, so either signal
 * may be tested. Returns non-zero on error.
 */
extern int sepol_role_iter_create(sepol_handle_t *handle,
				  const sepol_policydb_t *p,
				  sepol_role_iter_t **iter);
extern void sepol_role_iter_destroy(sepol_role_iter_t *iter);

/* O(1) snapshot taken at *_create(); not refreshed if the policydb mutates. NULL iter returns 0. */
extern size_t sepol_role_iter_get_count(const sepol_role_iter_t *iter);
extern int sepol_role_iter_next(sepol_handle_t *handle, sepol_role_iter_t *iter,
				sepol_role_t **item, int *has_next);

#ifdef __cplusplus
}
#endif

#endif
