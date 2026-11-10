#ifndef _SEPOL_MLS_ITER_H_
#define _SEPOL_MLS_ITER_H_

#include <sepol/cat_set.h>
#include <sepol/handle.h>
#include <sepol/policydb.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * NOTE on sepol_cat_set_iter_t **cat_iter parameters below: see the
 * ownership contract documented in cat_set.h. On success the callee sets
 * *cat_iter to a new, caller-owned iterator that must be freed with
 * sepol_cat_set_iter_destroy(), except that it sets it to NULL when there is
 * no category set to walk, such as before the first _next() call or once the
 * iterator is exhausted.
 */

/* Category iterator */

typedef struct sepol_cat_iter sepol_cat_iter_t;

/*
 * Iteration order is unspecified (currently hash-bucket order of the
 * internal symbol table) and may change between library versions or
 * policydb loads; callers must not rely on it matching declaration order
 * or being stable across calls.
 */
extern int sepol_cat_iter_create(sepol_handle_t *handle,
				 const sepol_policydb_t *p,
				 sepol_cat_iter_t **iter);

extern void sepol_cat_iter_destroy(sepol_cat_iter_t *iter);

/* O(1) snapshot taken at *_create(); not refreshed if the policydb mutates.
 * Aliases are counted, so this can exceed the number of categories. NULL
 * iter returns 0. */
extern size_t sepol_cat_iter_get_count(const sepol_cat_iter_t *iter);

/*
 * Exhaustion: on success, *_next() returns 0. *has_next is set to 1 when
 * a category was produced (*name is borrowed from the policydb; *value is
 * 1-based; *isalias is non-zero when this entry is an alias rather than
 * the category's primary name), or 0 when the iterator is exhausted, in
 * which case *name is set to NULL and *value and *isalias to 0. Returns
 * non-zero on error.
 */
extern int sepol_cat_iter_next(sepol_handle_t *handle, sepol_cat_iter_t *iter,
			       const char **name, uint32_t *value, int *isalias,
			       int *has_next);

/* Sensitivity iterator */

typedef struct sepol_sens_iter sepol_sens_iter_t;

/*
 * Iteration order is unspecified (currently hash-bucket order of the
 * internal symbol table) and may change between library versions or
 * policydb loads; callers must not rely on it matching declaration order
 * or being stable across calls.
 */
extern int sepol_sens_iter_create(sepol_handle_t *handle,
				  const sepol_policydb_t *p,
				  sepol_sens_iter_t **iter);

extern void sepol_sens_iter_destroy(sepol_sens_iter_t *iter);

/* O(1) snapshot taken at *_create(); not refreshed if the policydb mutates.
 * Aliases are counted, so this can exceed the number of sensitivities.
 * NULL iter returns 0. */
extern size_t sepol_sens_iter_get_count(const sepol_sens_iter_t *iter);

/*
 * Exhaustion: on success, *_next() returns 0. *has_next is set to 1 when
 * a sensitivity was produced (*name is borrowed from the policydb;
 * *sens_value is 1-based; *isalias is non-zero when this entry is an
 * alias rather than the sensitivity's primary name), or 0 when the
 * iterator is exhausted, in which case *name is set to NULL and
 * *sens_value and *isalias to 0. Returns non-zero on error.
 */
extern int sepol_sens_iter_next(sepol_handle_t *handle, sepol_sens_iter_t *iter,
				const char **name, uint32_t *sens_value,
				int *isalias, int *has_next);

/*
 * Create an iterator over the categories of the level belonging to the
 * sensitivity the parent iterator last produced. Call only after a
 * sepol_sens_iter_next() that set *has_next to 1.
 *
 * The caller owns the returned iterator and must release it with
 * sepol_cat_set_iter_destroy(). It borrows from the policydb, not from
 * `iter`: see the lifetime rules in <sepol/cat_set.h>, which apply
 * here in full. Returns non-zero on error.
 */
extern int sepol_sens_iter_get_level_cat(sepol_handle_t *handle,
					 const sepol_sens_iter_t *iter,
					 sepol_cat_set_iter_t **cat_iter);

/* Resolve a category value to its name.  Returns non-zero on invalid value,
 * including a value that no category uses: an MLS kernel policy built by
 * checkpolicy has such values when it has category aliases.
 * The returned pointer is borrowed from the policydb; do not free. */
extern int sepol_cat_value_to_name(sepol_handle_t *handle,
				   const sepol_policydb_t *p, uint32_t value,
				   const char **name);

/* Resolve a sensitivity value to its name.  Returns non-zero on invalid
 * value, including a value that no sensitivity uses: an MLS kernel policy
 * built by checkpolicy has such values when it has sensitivity aliases.
 * The returned pointer is borrowed from the policydb; do not free. */
extern int sepol_sens_value_to_name(sepol_handle_t *handle,
				    const sepol_policydb_t *p, uint32_t value,
				    const char **name);

#ifdef __cplusplus
}
#endif

#endif
