#ifndef _SEPOL_TYPES_H_
#define _SEPOL_TYPES_H_

#include <sepol/policydb.h>
#include <sepol/type_record.h>
#include <sepol/handle.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct sepol_type_iter;
typedef struct sepol_type_iter sepol_type_iter_t;

/*
 * Return the number of entries in the type symbol table: types, attributes
 * and aliases, the same entries that the iterator returns. This is not the
 * number of type values and can exceed it, since an alias in a kernel or
 * base policy shares the value of its primary type: a loop over 1..count
 * with sepol_type_value_to_name() can fail.
 */
extern int sepol_type_count(sepol_handle_t *handle, const sepol_policydb_t *p,
			    unsigned int *response);

/* Check if the specified type exists */
extern int sepol_type_exists(sepol_handle_t *handle,
			     const sepol_policydb_t *policydb,
			     const sepol_type_key_t *key, int *response);

/* Query a type - returns the type or NULL if not found.
 * The subtypes/attributes reported via sepol_type_get_subtypes() on
 * the returned record come from different sources depending on the
 * policydb's format: for source-format (SEPOL_POLICY_BASE or
 * SEPOL_POLICY_MOD) policydbs they are read directly off the type; for
 * kernel-format (SEPOL_POLICY_KERN) policydbs they come from the attribute
 * tables built when the policy is read or expanded. On a kernel policy an
 * attribute that "expandattribute" expanded has no members, and its former
 * members do not list it.
 *
 * In a module, an alias of a type that the module only requires has a
 * value of its own, so other records of the module (attribute members,
 * role types, bounds) can name the alias rather than the type; linking
 * resolves it.
 *
 * For a plain (non-attribute) type the attributes it belongs to are reported
 * only for kernel-format policydbs. In a source-format policydb the
 * membership is recorded on the attribute, not on the type, so the same type
 * reports an empty set. On a kernel-format policydb an alias reports the
 * attributes of its primary type.
 *
 * For an attribute the members are reported. In a kernel-format policydb
 * these are types; in a source-format policydb an attribute can also list
 * other attributes, which are reported as they are, not flattened.
 *
 * On a base or module policydb, what an optional block adds to a type is
 * missing; see "Optional blocks" in sepol/policydb.h.
 */
extern int sepol_type_query(sepol_handle_t *handle, const sepol_policydb_t *p,
			    const sepol_type_key_t *key,
			    sepol_type_t **response);

/* Resolve a type value to its name.  Returns non-zero on invalid value.
 * The returned pointer is borrowed from the policydb; do not free. */
extern int sepol_type_value_to_name(sepol_handle_t *handle,
				    const sepol_policydb_t *p, uint32_t value,
				    const char **name);

/* Query a type by value - returns the type or NULL if not found. On a
 * kernel or base policy an alias shares its primary type's value, so the
 * value of an alias gives the primary type's record. */
extern int sepol_type_query_by_value(sepol_handle_t *handle,
				     const sepol_policydb_t *p, uint32_t value,
				     sepol_type_t **response);

/*
 * Iterating types. Iteration order is unspecified (currently hash-bucket
 * order of the internal symbol table) and may change between library
 * versions or policydb loads; callers must not rely on it matching
 * declaration order or being stable across calls.
 *
 * Ownership / cost: each successful sepol_type_iter_next() that produces
 * an item heap-allocates a fresh caller-owned sepol_type_t (free with
 * sepol_type_free()). Materializing a type record copies every member of
 * the type's attribute/subtype lists via strdup, which on a real
 * refpolicy can mean thousands of types times tens of attributes -- a
 * significant allocation cost for a full walk.
 *
 * Aliases are included: each alias is yielded as its own record with
 * flavor SEPOL_TYPE_ALIAS, so a walk yields more records than there are
 * types and attributes.
 *
 * Exhaustion: on success *_next() returns 0 and sets *has_next to 1 when
 * an item was produced, or 0 when the iterator is exhausted. *item is
 * additionally set to NULL on exhaustion, so either signal may be
 * tested. Returns non-zero
 * on error.
 */
extern int sepol_type_iter_create(sepol_handle_t *handle,
				  const sepol_policydb_t *p,
				  sepol_type_iter_t **iter);
extern void sepol_type_iter_destroy(sepol_type_iter_t *iter);

/* O(1) snapshot taken at *_create(); not refreshed if the policydb mutates. NULL iter returns 0. */
extern size_t sepol_type_iter_get_count(const sepol_type_iter_t *iter);
extern int sepol_type_iter_next(sepol_handle_t *handle, sepol_type_iter_t *iter,
				sepol_type_t **item, int *has_next);

#ifdef __cplusplus
}
#endif

#endif
