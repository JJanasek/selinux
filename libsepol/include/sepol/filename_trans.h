#ifndef _SEPOL_FILENAME_TRANS_H_
#define _SEPOL_FILENAME_TRANS_H_

#include <sepol/handle.h>
#include <sepol/policydb.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct sepol_filename_trans_iter;
typedef struct sepol_filename_trans_iter sepol_filename_trans_iter_t;

/*
 * Kernel-format only. This table is written to a policy file only for
 * SEPOL_POLICY_KERN, so a SEPOL_POLICY_BASE or SEPOL_POLICY_MOD policydb
 * read from a file has an empty table -- filename transitions are kept with
 * the block that declares them instead -- and this iterator yields nothing.
 * Link and expand to a kernel policydb before using it for analysis.
 *
 * Iteration order is unspecified (currently hash-bucket order of the
 * internal symbol table) and may change between library versions or
 * policydb loads; callers must not rely on it matching declaration order
 * or being stable across calls.
 *
 * get_count is an O(1) snapshot taken at *_create(); it is not refreshed
 * if the policydb mutates. A NULL iter returns 0.
 */
extern int sepol_filename_trans_iter_create(sepol_handle_t *handle,
					    const sepol_policydb_t *p,
					    sepol_filename_trans_iter_t **iter);

extern void
sepol_filename_trans_iter_destroy(sepol_filename_trans_iter_t *iter);

/*
 * Exhaustion: on success, *_next() returns 0. *has_next is set to 1 when
 * a filename transition was produced (type/class values are 1-based), or
 * 0 when the iterator is exhausted (value outs may be zeroed). Returns
 * non-zero on error.
 *
 * *filename points at the policydb's own copy of the name; it is
 * borrowed, must not be freed by the caller, and is only valid for as
 * long as the policydb is.
 */
extern int sepol_filename_trans_iter_next(
	sepol_handle_t *handle, sepol_filename_trans_iter_t *iter,
	uint32_t *source_type, uint32_t *target_type, uint32_t *target_class,
	const char **filename, uint32_t *default_type, int *has_next);

extern size_t
sepol_filename_trans_iter_get_count(const sepol_filename_trans_iter_t *iter);

#ifdef __cplusplus
}
#endif

#endif
