#ifndef _SEPOL_COMMON_PERM_H_
#define _SEPOL_COMMON_PERM_H_

#include <sepol/handle.h>
#include <sepol/policydb.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sepol_common_iter sepol_common_iter_t;

/*
 * Iteration order is unspecified (currently hash-bucket order of the
 * internal symbol table) and may change between library versions or
 * policydb loads; callers must not rely on it matching declaration order
 * or being stable across calls.
 */
extern int sepol_common_iter_create(sepol_handle_t *handle,
				    const sepol_policydb_t *p,
				    sepol_common_iter_t **iter);

extern void sepol_common_iter_destroy(sepol_common_iter_t *iter);

/* O(1) snapshot taken at *_create(); not refreshed if the policydb mutates. NULL iter returns 0. */
extern size_t sepol_common_iter_get_count(const sepol_common_iter_t *iter);

/*
 * Exhaustion: on success, *_next() returns 0. *has_next is set to 1 when
 * a common was produced (*name is borrowed from the policydb; *value is
 * 1-based), or 0 when the iterator is exhausted, in which case *name is
 * set to NULL and *value to 0. Returns non-zero on error.
 */
extern int sepol_common_iter_next(sepol_handle_t *handle,
				  sepol_common_iter_t *iter, const char **name,
				  uint32_t *value, int *has_next);

typedef struct sepol_common_perm_iter sepol_common_perm_iter_t;

/*
 * Create an iterator over the permissions of one common, identified by
 * its 1-based value as reported by sepol_common_iter_next(). Returns
 * non-zero if `common_value` does not name a common in `p`.
 *
 * The caller owns the returned iterator and must release it with
 * sepol_common_perm_iter_destroy().
 */
extern int sepol_common_perm_iter_create(sepol_handle_t *handle,
					 const sepol_policydb_t *p,
					 uint32_t common_value,
					 sepol_common_perm_iter_t **iter);

extern void sepol_common_perm_iter_destroy(sepol_common_perm_iter_t *iter);

/* O(1) snapshot taken at *_create(); not refreshed if the policydb mutates. NULL iter returns 0. */
extern size_t
sepol_common_perm_iter_get_count(const sepol_common_perm_iter_t *iter);

/*
 * Exhaustion: on success, *_next() returns 0. *has_next is set to 1 when
 * a permission was produced (*perm_name is borrowed from the policydb;
 * *value is the 1-based permission value), or 0 when the iterator is
 * exhausted, in which case *perm_name is set to NULL and *value to 0.
 * Returns non-zero on error.
 */
extern int sepol_common_perm_iter_next(sepol_handle_t *handle,
				       sepol_common_perm_iter_t *iter,
				       const char **perm_name, uint32_t *value,
				       int *has_next);

/* Resolve a common permission set value to its name.
 * Returns non-zero on invalid value.
 * The returned pointer is borrowed from the policydb; do not free. */
extern int sepol_common_value_to_name(sepol_handle_t *handle,
				      const sepol_policydb_t *p, uint32_t value,
				      const char **name);

#ifdef __cplusplus
}
#endif

#endif
