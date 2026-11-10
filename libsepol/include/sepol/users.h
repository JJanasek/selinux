#ifndef _SEPOL_USERS_H_
#define _SEPOL_USERS_H_

#include <sepol/cat_set.h>
#include <sepol/policydb.h>
#include <sepol/user_record.h>
#include <sepol/handle.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct sepol_user_iter;
typedef struct sepol_user_iter sepol_user_iter_t;

/* Modify the user, or add it, if the key is not found.
 * Role names and the MLS default level and range are resolved and
 * validated into local state before the policydb is modified, and no
 * fallible step remains once the user has been inserted, so a failure
 * while adding a new user does not leave a partially populated user
 * behind in the policydb.
 *
 * Intended for kernel-format policy. On a POLICY_BASE or POLICY_MOD policydb
 * this only inserts the user: it registers no scope declaration, so the
 * policydb then fails validation (and sepol_policydb_to_image()) with
 * "Invalid scope". */
extern int sepol_user_modify(sepol_handle_t *handle, sepol_policydb_t *policydb,
			     const sepol_user_key_t *key,
			     const sepol_user_t *data);

/* Return the number of users */
extern int sepol_user_count(sepol_handle_t *handle, const sepol_policydb_t *p,
			    unsigned int *response);

/* Check if the specified user exists */
extern int sepol_user_exists(sepol_handle_t *handle,
			     const sepol_policydb_t *policydb,
			     const sepol_user_key_t *key, int *response);

/* Query a user - returns the user or NULL if not found.
 *
 * On an MLS policydb the record carries the user's MLS level and range. A
 * POLICY_MOD policydb does not expand them, so for those the record is
 * returned with the MLS level and range unset (NULL). The same applies to
 * sepol_user_query_by_value() and sepol_user_iter_next(). In any other
 * policydb a level or category the policy does not define is an error. */
extern int sepol_user_query(sepol_handle_t *handle, const sepol_policydb_t *p,
			    const sepol_user_key_t *key,
			    sepol_user_t **response);

/* Resolve a user value to its name.  Returns non-zero on invalid value.
 * The returned pointer is borrowed from the policydb; do not free. */
extern int sepol_user_value_to_name(sepol_handle_t *handle,
				    const sepol_policydb_t *p, uint32_t value,
				    const char **name);

/* Query a user by value - returns the user or NULL if not found */
extern int sepol_user_query_by_value(sepol_handle_t *handle,
				     const sepol_policydb_t *p, uint32_t value,
				     sepol_user_t **response);

/* Iterate the users
 * The handler may return:
 * -1 to signal an error condition,
 * 1 to signal successful exit
 * 0 to signal continue */
extern int sepol_user_iterate(sepol_handle_t *handle,
			      const sepol_policydb_t *policydb,
			      int (*fn)(const sepol_user_t *user, void *fn_arg),
			      void *arg);

/*
 * Users iterator. Iteration order follows ascending internal value
 * assignment, which typically -- but is not guaranteed to -- match
 * declaration order; callers should not treat it as a stable guarantee
 * across policydb versions.
 *
 * Ownership: each successful sepol_user_iter_next() that produces an
 * item heap-allocates a fresh caller-owned sepol_user_t (free with
 * sepol_user_free()). Exhaustion: on success *_next() returns 0 and sets *has_next to
 * 1 when an item was produced, or 0 when the iterator is exhausted.
 * *item is additionally set to NULL on exhaustion, so either signal
 * may be tested. Returns non-zero on error.
 */
extern int sepol_user_iter_create(sepol_handle_t *handle,
				  const sepol_policydb_t *p,
				  sepol_user_iter_t **iter);
extern void sepol_user_iter_destroy(sepol_user_iter_t *iter);

/* O(1) snapshot taken at *_create(); not refreshed if the policydb mutates. NULL iter returns 0. */
extern size_t sepol_user_iter_get_count(const sepol_user_iter_t *iter);
extern int sepol_user_iter_next(sepol_handle_t *handle, sepol_user_iter_t *iter,
				sepol_user_t **item, int *has_next);

extern uint32_t sepol_user_get_dflt_level_sens(const sepol_policydb_t *p,
					       uint32_t user_value);

/*
 * NOTE on sepol_cat_set_iter_t **cat_iter parameters below: see the
 * ownership contract documented in cat_set.h. On success the callee
 * allocates a new, caller-owned iterator that must be freed with
 * sepol_cat_set_iter_destroy().
 *
 * The one exception to "always allocates" is an input these functions
 * cannot resolve at all: if user_value is 0 or out of range, or the
 * policydb is unindexed, they return SEPOL_OK with *cat_iter set to
 * NULL rather than an empty iterator. That differs from the
 * empty-category-set case, which does yield a real iterator whose first
 * sepol_cat_set_iter_next() reports exhaustion. Check *cat_iter for NULL
 * before using it.
 */
extern int sepol_user_get_dflt_level_cat(sepol_handle_t *handle,
					 const sepol_policydb_t *p,
					 uint32_t user_value,
					 sepol_cat_set_iter_t **cat_iter);

extern uint32_t sepol_user_get_range_low_sens(const sepol_policydb_t *p,
					      uint32_t user_value);

extern uint32_t sepol_user_get_range_high_sens(const sepol_policydb_t *p,
					       uint32_t user_value);

extern int sepol_user_get_range_low_cat(sepol_handle_t *handle,
					const sepol_policydb_t *p,
					uint32_t user_value,
					sepol_cat_set_iter_t **cat_iter);

extern int sepol_user_get_range_high_cat(sepol_handle_t *handle,
					 const sepol_policydb_t *p,
					 uint32_t user_value,
					 sepol_cat_set_iter_t **cat_iter);

#ifdef __cplusplus
}
#endif

#endif
