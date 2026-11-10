#ifndef _SEPOL_CAT_SET_H_
#define _SEPOL_CAT_SET_H_

#include <sepol/handle.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Category set iterators are not created directly. Obtain instances from
 * MLS-related APIs such as sepol_sens_iter_get_level_cat().
 *
 * Ownership: every function that hands out a sepol_cat_set_iter_t **
 * (in mls_iter.h, range_trans.h and users.h) heap
 * allocates a new, caller-owned iterator whenever it returns 0 with a
 * non-NULL *cat_iter. The caller must call sepol_cat_set_iter_destroy()
 * on it exactly once when done. This applies even when the
 * underlying category set is empty: an empty set still yields a real
 * iterator whose first sepol_cat_set_iter_next() call sets *has_next to
 * 0. *cat_iter is left NULL on success only when there is no category set
 * to iterate at all; each function that hands one out says when that is
 * (for example, an outer iterator that has no current entry, or a user
 * value that no user has).
 *
 * Lifetime: the iterator walks the policydb's own category bitmap in
 * place rather than copying it, so it is valid only for as long as the
 * policydb it came from. Destroy it, or finish with it, before freeing
 * that policydb; calling sepol_cat_set_iter_next() afterwards reads
 * freed memory. The iterator does, however, keep no reference to the
 * outer iterator it was obtained from: that one may be advanced to the
 * next item or destroyed while this one is still in use.
 *
 * Exhaustion: on success, *_next() returns 0. *has_next is set to 1 when
 * a category was produced (*cat_value is the 1-based category value), or
 * 0 when the iterator is exhausted. *cat_value is additionally set to 0
 * on exhaustion, which is never a valid category value, so either signal
 * may be tested. Returns non-zero on error.
 */
typedef struct sepol_cat_set_iter sepol_cat_set_iter_t;

extern int sepol_cat_set_iter_next(sepol_handle_t *handle,
				   sepol_cat_set_iter_t *iter,
				   uint32_t *cat_value, int *has_next);

extern void sepol_cat_set_iter_destroy(sepol_cat_set_iter_t *iter);

/* O(1): the number of categories in the set, fixed when the iterator was
 * handed out; not refreshed if the policydb mutates. NULL iter returns 0. */
extern size_t sepol_cat_set_iter_get_count(const sepol_cat_set_iter_t *iter);

#ifdef __cplusplus
}
#endif

#endif
