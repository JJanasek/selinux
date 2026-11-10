#ifndef _SEPOL_AV_RULE_H_
#define _SEPOL_AV_RULE_H_

#include <sepol/handle.h>
#include <sepol/policydb.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- Avtab entry iterator --- */

struct sepol_avtab_iter;
typedef struct sepol_avtab_iter sepol_avtab_iter_t;

/*
 * Create an iterator over the unconditional TE rules of a kernel policy.
 * If 'specified' is 0, all rule types are returned. Otherwise it is a
 * bitmask of SEPOL_AVTAB_* flags (from constants.h) to filter by.
 * A dontaudit rule is reported as SEPOL_AVTAB_AUDITDENY with its
 * permission bitmask inverted.
 *
 * Kernel-format only: only a SEPOL_POLICY_KERN policydb has this rule
 * table. On a SEPOL_POLICY_BASE or SEPOL_POLICY_MOD policydb it is empty --
 * the rules are kept with the block that declares them instead -- so
 * this iterator silently yields nothing. Expand/link to a kernel
 * policydb before using these iterators for analysis.
 *
 * Iteration order is unspecified (currently hash-bucket order of the
 * internal avtab) and may change between library versions or policydb
 * loads; callers must not rely on it matching rule declaration order.
 */
extern int sepol_avtab_iter_create(sepol_handle_t *handle,
				   const sepol_policydb_t *p,
				   uint32_t specified,
				   sepol_avtab_iter_t **iter);

extern void sepol_avtab_iter_destroy(sepol_avtab_iter_t *iter);

/* O(1) snapshot taken at *_create(); not refreshed if the policydb mutates. NULL iter returns 0. */
extern size_t sepol_avtab_iter_get_count(const sepol_avtab_iter_t *iter);

/*
 * Exhaustion: on success, *_next() returns 0. *has_next is set to 1 when
 * an entry was produced (values are 1-based; resolve with
 * sepol_*_value_to_name()), or 0 when the iterator is exhausted (other
 * out-parameters are left unspecified). Returns non-zero on error.
 */
extern int sepol_avtab_iter_next(sepol_handle_t *handle,
				 sepol_avtab_iter_t *iter, uint32_t *ruletype,
				 uint32_t *source_type, uint32_t *target_type,
				 uint32_t *target_class, int *has_next);

/*
 * The getters below describe the rule that sepol_avtab_iter_next() last
 * produced. Before the first rule and after the last they return 0. Each
 * is meaningful only for the kind of rule it names; for another kind the
 * value means nothing (the type getter on an AV rule, for example, returns
 * its permission bitmask). 0 is also a valid xperm driver.
 */

/* For AV rules: permission bitmask (inverted for SEPOL_AVTAB_AUDITDENY). */
extern uint32_t sepol_avtab_iter_get_av_data(const sepol_avtab_iter_t *iter);

/* For type rules: 1-based default type value. */
extern uint32_t sepol_avtab_iter_get_type_data(const sepol_avtab_iter_t *iter);

/* For xperm rules: kind (SEPOL_AVTAB_XPERMS_IOCTLFUNCTION etc.). */
extern uint8_t sepol_avtab_iter_get_xperm_type(const sepol_avtab_iter_t *iter);

/* For xperm rules: driver/command group. */
extern uint8_t
sepol_avtab_iter_get_xperm_driver(const sepol_avtab_iter_t *iter);

/* --- Permission name sub-iterator --- */

struct sepol_perm_iter;
typedef struct sepol_perm_iter sepol_perm_iter_t;

/*
 * Decode a permission bitmask into individual permission names for
 * the given class. 'target_class' is 1-based.
 */
extern int sepol_perm_iter_create(sepol_handle_t *handle,
				  const sepol_policydb_t *p,
				  uint32_t target_class, uint32_t perm_data,
				  sepol_perm_iter_t **iter);

extern void sepol_perm_iter_destroy(sepol_perm_iter_t *iter);

/* O(1) snapshot taken at *_create(); not refreshed if the policydb mutates. NULL iter returns 0. */
extern size_t sepol_perm_iter_get_count(const sepol_perm_iter_t *iter);

/*
 * Exhaustion: on success *_next() returns 0 and sets *has_next to 1 when
 * a permission name was produced, or 0 when the iterator is exhausted.
 * *perm_name is additionally set to NULL and *value to 0 on exhaustion,
 * so either signal may be tested. Returns non-zero on error.
 *
 * *value is the permission's 1-based value, i.e. the access vector bit
 * this name came from is (1 << (*value - 1)), so a caller can line
 * results up against bit positions without a second lookup.
 *
 * The name pointer is borrowed from the policydb and must not be freed.
 * It remains valid only while the sepol_policydb_t is alive.
 */
extern int sepol_perm_iter_next(sepol_handle_t *handle, sepol_perm_iter_t *iter,
				const char **perm_name, uint32_t *value,
				int *has_next);

/* --- Extended permission value sub-iterator --- */

struct sepol_xperm_iter;
typedef struct sepol_xperm_iter sepol_xperm_iter_t;

/*
 * Create an iterator over xperm values (0-255) from the current
 * avtab entry's xperms bitmap. Fails if there is no current entry or it
 * is not an xperm rule.
 */
extern int sepol_xperm_iter_create(sepol_handle_t *handle,
				   const sepol_avtab_iter_t *iter,
				   sepol_xperm_iter_t **xperm_iter);

extern void sepol_xperm_iter_destroy(sepol_xperm_iter_t *xperm_iter);

/* O(1) snapshot taken at *_create(); not refreshed if the policydb mutates. NULL iter returns 0. */
extern size_t sepol_xperm_iter_get_count(const sepol_xperm_iter_t *iter);

/* Get the next xperm value. Sets *has_next to 0 when done.
 *
 * For a rule whose xperm kind is SEPOL_AVTAB_XPERMS_IOCTLDRIVER the values are
 * the driver numbers (0-255) and sepol_avtab_iter_get_xperm_driver() is 0; for
 * the other kinds they are function or message numbers within that driver. */
extern int sepol_xperm_iter_next(sepol_handle_t *handle,
				 sepol_xperm_iter_t *xperm_iter,
				 uint16_t *value, int *has_next);

/*
 * Format an access-vector permission bitmask as a list of permission names
 * for the given class (1-based), each preceded by a space, so a non-empty
 * result starts with one. A bitmask of 0, or bits that name no permission,
 * give an empty string. Returns a newly allocated string (caller must
 * free), or NULL on error.
 */
extern char *sepol_policydb_av_to_string(const sepol_policydb_t *policydb,
					 uint32_t class_val, uint32_t av);

/*
 * Format extended permissions (ioctl driver/function or netlink message) as a
 * human-readable string. 'specified' is SEPOL_AVTAB_XPERMS_IOCTLFUNCTION,
 * SEPOL_AVTAB_XPERMS_IOCTLDRIVER or SEPOL_AVTAB_XPERMS_NLMSG, 'driver' is
 * the driver/group byte, and 'perms' is the bitmap: 8 uint32_t, i.e. 32
 * bytes / 256 bits, one bit per function or message number.
 * Returns a newly allocated string (caller must free), or NULL on error.
 */
extern char *sepol_policydb_extended_perms_to_string(uint8_t specified,
						     uint8_t driver,
						     const uint32_t perms[8]);

#ifdef __cplusplus
}
#endif

#endif
