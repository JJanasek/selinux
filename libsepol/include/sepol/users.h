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

/*
 * Modify the user, or add it, if the key is not found. On failure the
 * policydb is left as it was.
 *
 * On a base or module policydb, a user that is added is declared in the
 * global block, so that sepol_link_modules() and sepol_expand_module()
 * keep it. A user that the policy only requires, without declaring it, is
 * updated but not declared, so linking and expanding still leave it out.
 *
 * An MLS module policydb is refused: a module numbers only the categories
 * it requires, so a user's categories cannot be stored there correctly.
 */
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

/*
 * Query a user - returns the user or NULL if not found.
 *
 * On an MLS base or module policydb the MLS level and range of the
 * returned record can be missing (NULL): a user that a base policy only
 * requires has none, and for a user declared in a module they are only
 * available in semantic form. The same applies to sepol_user_iterate(),
 * sepol_user_query_by_value() and sepol_user_iter_next(). Such a record
 * cannot be passed back to sepol_user_modify() unless the level and range
 * are set first. A level or category that the policy does not define is
 * an error.
 *
 * On a base or module policydb, what an optional block adds to a user is
 * missing; see "Optional blocks" in sepol/policydb.h. There a user's roles
 * can also include role attributes, which a kernel policy replaces with
 * their member roles.
 */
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
 * Users iterator. Iteration order follows ascending user value. Values
 * need not follow declaration order: when checkpolicy builds a kernel
 * policy it assigns them in hash order.
 *
 * Ownership: each successful sepol_user_iter_next() that produces an item
 * heap-allocates a fresh caller-owned sepol_user_t (free with
 * sepol_user_free()). Exhaustion: on success *_next() returns 0 and sets
 * *has_next to 1 when an item was produced, or 0 when the iterator is
 * exhausted. *item is additionally set to NULL on exhaustion, so either signal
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

/*
 * A user's default level and range, by user value, from their expanded
 * form. The sensitivity getters, sepol_user_get_dflt_level_sens() and
 * sepol_user_get_range_{low,high}_sens(), return 0 when there is nothing
 * to report: for a NULL, unindexed or non-MLS policydb, for a user_value
 * that is 0, out of range or used by no user, and for a user without an
 * expanded level. On a base
 * policydb that is a user that the policy only requires; on a module
 * policydb it is every user, even one declared with a level and range,
 * since those are only available in semantic form. The return value alone
 * does not tell these cases apart. For such a user the category getters
 * below return an empty set.
 */
extern uint32_t sepol_user_get_dflt_level_sens(const sepol_policydb_t *p,
					       uint32_t user_value);

/*
 * NOTE on sepol_cat_set_iter_t **cat_iter parameters below: see the
 * ownership contract documented in cat_set.h. On success the callee
 * allocates a new, caller-owned iterator that must be freed with
 * sepol_cat_set_iter_destroy().
 *
 * The one exception to "always allocates" is an input these functions cannot
 * resolve at all: if the policydb is NULL or unindexed, or user_value is 0, out
 * of range or used by no user, they return SEPOL_OK with *cat_iter set to NULL
 * rather than an empty iterator. That differs from the empty-category-set case,
 * which does yield a real iterator whose first sepol_cat_set_iter_next()
 * reports exhaustion. Check *cat_iter for NULL before using it.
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
