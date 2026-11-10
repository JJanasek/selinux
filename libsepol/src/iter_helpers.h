#ifndef _SEPOL_ITER_HELPERS_H_
#define _SEPOL_ITER_HELPERS_H_

/*
 * Internal helpers shared by the public iterator and record code. Not
 * installed: none of these are part of the libsepol API.
 */

#include <stdint.h>

#include <sepol/handle.h>
#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/hashtab.h>

struct hashtab_iter {
	hashtab_t table;
	hashtab_node_t *curr;
	unsigned int bucket;
};
typedef struct hashtab_iter hashtab_iter_t;

/*
 * The iterator caches a bucket index and a node pointer, so the table
 * must not be mutated while it is live: hashtab_remove() frees the node
 * it may be pointing at, and a resize inside hashtab_insert() relinks
 * every chain under it. Passing a NULL table is allowed and yields an
 * iterator that is immediately exhausted.
 */
extern void hashtab_iter_init(hashtab_t table, hashtab_iter_t *iter);
/*
   Advances to the next item in hashtab, sets both pointers to NULL if no items
   are left
 */
extern void hashtab_iter_next(hashtab_iter_t *iter, hashtab_key_t *key,
			      hashtab_datum_t *datum);

extern int string_list_contains(char **const list, uint32_t num,
				const char *string);
extern int string_list_add(sepol_handle_t *handle, char ***list, uint32_t *num,
			   const char *string);
/*
 * Like string_list_add(), but a no-op success (STATUS_SUCCESS without
 * modifying the list) if string already appears in the list.
 */
extern int string_list_add_unique(sepol_handle_t *handle, char ***list,
				  uint32_t *num, const char *string);
/* Remove every entry equal to `string`, moving the last entry into each
 * freed slot, so the order of the list changes. */
extern int string_list_del(char **list, uint32_t *num, const char *string);
/*
 * Shallow copy: allocates a new array of `num` pointers, but the
 * pointers themselves alias the source list's strings rather than being
 * duplicated. The caller frees the returned array with free(); it must
 * not free the individual elements.
 *
 * The copy is therefore only valid for as long as the source list owns
 * those strings. Anything that frees an element of the source -
 * string_list_del(), or destroying the record that holds it -
 * invalidates the corresponding entry here. Callers handing this array
 * to a public getter must document the same borrowed lifetime.
 */
extern int string_list_scopy(sepol_handle_t *handle, char **list, uint32_t num,
			     const char ***copy, uint32_t *num_copy);

/*
 * Resumable version of ebitmap_for_each_positive_bit(): advances the node
 * and bit position to the next set bit at or after the current bit
 * (exclusive of highbit), returning 1 if one was found or 0 if the walk
 * is exhausted. Used by stateful iterators that need to pause/resume the
 * walk across calls rather than consuming the whole bitmap in one loop.
 */
static inline int ebitmap_find_next_set_bit(ebitmap_node_t **n, uint32_t *bit,
					    uint32_t highbit)
{
	while (*bit < highbit) {
		if (ebitmap_node_get_bit(*n, *bit))
			return 1;
		*bit = ebitmap_next(n, *bit);
	}
	return 0;
}

#endif
