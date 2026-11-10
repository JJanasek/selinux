#ifndef _SEPOL_POLICYDB_H_
#define _SEPOL_POLICYDB_H_

#include <stddef.h>
#include <stdio.h>

#include <sepol/handle.h>

#ifdef __cplusplus
extern "C" {
#endif

struct sepol_policy_file;
typedef struct sepol_policy_file sepol_policy_file_t;

struct sepol_policydb;
typedef struct sepol_policydb sepol_policydb_t;

/* Policy file public interfaces. */

/* Create and free memory associated with a policy file. */
extern int sepol_policy_file_create(sepol_policy_file_t **pf);
extern void sepol_policy_file_free(sepol_policy_file_t *pf);

/*
 * Set the policy file to represent a binary policy memory image.
 * Subsequent operations using the policy file will read and write
 * the image located at the specified address with the specified length.
 * If 'len' is 0, then merely compute the necessary length upon  
 * subsequent policydb write operations in order to determine the
 * necessary buffer size to allocate.
 */
extern void sepol_policy_file_set_mem(sepol_policy_file_t *pf, char *data,
				      size_t len);

/*
 * Get the size of the buffer needed to store a policydb write
 * previously done on this policy file.
 */
extern int sepol_policy_file_get_len(sepol_policy_file_t *pf, size_t *len);

/*
 * Set the policy file to represent a FILE.
 * Subsequent operations using the policy file will read and write
 * to the FILE.
 */
extern void sepol_policy_file_set_fp(sepol_policy_file_t *pf, FILE *fp);

/*
 * Associate a handle with a policy file, for use in
 * error reporting from subsequent calls that take the
 * policy file as an argument.
 */
extern void sepol_policy_file_set_handle(sepol_policy_file_t *pf,
					 sepol_handle_t *handle);

/* Policydb public interfaces. */

/*
 * Iterator conventions
 * --------------------
 * Every sepol_*_iter_next() in this library has the same shape and the
 * same end-of-iteration contract:
 *
 *   int sepol_FOO_iter_next(sepol_handle_t *handle, sepol_FOO_iter_t *iter,
 *                           <out params...>, int *has_next);
 *
 * On success it returns SEPOL_OK and sets *has_next to 1 when an entry was
 * produced, or 0 when the iterator is exhausted; on error it returns
 * non-zero. has_next is mandatory - passing NULL is an error - because for
 * iterators whose outputs are all scalars no output value can serve as a
 * sentinel (0 is a legitimate value for, e.g., a Xen pirq, ioport or PCI
 * device).
 *
 * Where the first output is a pointer, it is additionally set to NULL on
 * exhaustion, so `while (next(...), has_next)` and `while (item != NULL)`
 * are both valid. New code should test has_next, since that is the one
 * form which works for every iterator.
 *
 * sepol_*_iter_get_count() is an O(1) snapshot taken at _create() time and
 * is not refreshed if the policydb is mutated afterwards.
 *
 * The policydb must not be mutated while an iterator over it is live.
 * Adding or removing symbols invalidates any open iterator: the
 * hashtab-backed ones (classes, types, commons, categories,
 * sensitivities, filename and range transitions) hold a cursor into the
 * table, so a rehash or a removal leaves them pointing at freed memory,
 * while the value-indexed ones would silently skip or repeat entries.
 * The AV rule iterator is in the same class: it holds a bucket index
 * and node pointer into the rule table, so inserting a rule can rehash
 * the table under it. The same applies to the conditional iterators, which
 * walk the per-condition rule lists. Finish iterating, or re-create the
 * iterator after the change.
 */

/*
 * Introspecting a policydb that has not been populated
 * ----------------------------------------------------
 * The introspection APIs in this library (roles.h, types.h, users.h,
 * classes.h, booleans.h, common_perm.h, mls_iter.h, context.h, ...) read a
 * policydb's reverse-lookup indexes, which are built when a policy is read
 * with sepol_policydb_read() or produced by expanding a module. A policydb
 * that has only been through sepol_policydb_create() has no such indexes.
 *
 * All of those APIs report such a policydb as an empty symbol space:
 * *_count() yields 0, *_exists() yields 0, *_iter_create() yields an empty
 * iterator, *_query() and *_query_by_value() yield NULL with
 * SEPOL_OK, and *_value_to_name() fails. This holds even where the
 * underlying symbol table is not strictly empty - object_r is declared by
 * sepol_policydb_create() - so that a caller is never told a symbol exists,
 * or given a non-zero count for it, and then unable to retrieve it.
 *
 * Load or expand a policy first if you expect results.
 */

/*
 * Required symbols
 * ----------------
 * On a base or module policydb, the count, exists, query and iterate
 * functions also report symbols that the policy only requires (in a
 * require block) without declaring them, and do not tell them apart from
 * declared ones. A kernel policydb has only declared symbols.
 *
 * Optional blocks
 * ---------------
 * On a base or module policydb, symbols declared in an optional block are
 * reported, but what the statements in the block add to symbols is not,
 * whether those symbols are declared in the block or elsewhere: attribute
 * members, role types and subroles, user roles, type bounds, and the
 * permissive and neveraudit flags. Whether an optional block is enabled
 * is only known after linking. Link and expand the policy first to get
 * complete records.
 */

/* Create and free memory associated with a policydb. */
extern int sepol_policydb_create(sepol_policydb_t **p);
extern void sepol_policydb_free(sepol_policydb_t *p);

/* Legal types of policies that the policydb can represent. */
#define SEPOL_POLICY_KERN 0
#define SEPOL_POLICY_BASE 1
#define SEPOL_POLICY_MOD 2

/*
 * Range of policy versions for the kernel policy type supported
 * by this library.
 */
extern int sepol_policy_kern_vers_min(void);
extern int sepol_policy_kern_vers_max(void);

/*
 * Set the policy type as specified, and automatically initialize the
 * policy version accordingly to the maximum version supported for the
 * policy type.  
 * Returns -1 if the policy type is not legal.
 */
extern int sepol_policydb_set_typevers(sepol_policydb_t *p, unsigned int type);

/*
 * Set the policy version to a different value.
 * Returns -1 if the policy version is not in the supported range for
 * the (previously set) policy type.
 */
extern int sepol_policydb_set_vers(sepol_policydb_t *p, unsigned int vers);

/*
 * Get the policy version.
 *
 * `p` must not be NULL: the value returned for a NULL policydb is 0.
 * 0 is not a valid policy version, but a policydb from
 * sepol_policydb_create() that has not been read or given a version with
 * sepol_policydb_set_vers() also reports 0.
 */
extern unsigned int sepol_policydb_get_vers(const sepol_policydb_t *p);

/* Set how to handle unknown class/perms. */
#define SEPOL_DENY_UNKNOWN 0
#define SEPOL_REJECT_UNKNOWN 2
#define SEPOL_ALLOW_UNKNOWN 4
extern int sepol_policydb_set_handle_unknown(sepol_policydb_t *p,
					     unsigned int handle_unknown);

/*
 * Get how to handle unknown class/perms.
 *
 * `p` must not be NULL: the value returned for a NULL policydb is
 * SEPOL_DENY_UNKNOWN, which is indistinguishable from a real policy
 * that denies unknown classes and permissions, so it cannot be used to
 * detect the error.
 */
extern unsigned int
sepol_policydb_get_handle_unknown(const sepol_policydb_t *p);

/* Set the target platform */
#define SEPOL_TARGET_SELINUX 0
#define SEPOL_TARGET_XEN 1
extern int sepol_policydb_set_target_platform(sepol_policydb_t *p,
					      int target_platform);

/*
 * Get the target platform.
 *
 * `p` must not be NULL: the value returned for a NULL policydb is
 * SEPOL_TARGET_SELINUX, which is indistinguishable from a real SELinux
 * policy, so it cannot be used to detect the error.
 */
extern int sepol_policydb_get_target_platform(const sepol_policydb_t *p);

/*
 * Optimize the policy by removing redundant rules.
 */
extern int sepol_policydb_optimize(sepol_policydb_t *p);

/* 
 * Read a policydb from a policy file.
 * This automatically sets the type and version based on the 
 * image contents.
 */
extern int sepol_policydb_read(sepol_policydb_t *p, sepol_policy_file_t *pf);

/*
 * Write a policydb to a policy file.
 * The generated image will be in the binary format corresponding 
 * to the policy version associated with the policydb.
 */
extern int sepol_policydb_write(sepol_policydb_t *p, sepol_policy_file_t *pf);

/*
 * Extract a policydb from a binary policy memory image.  
 * This is equivalent to sepol_policydb_read with a policy file
 * set to refer to memory.
 */
extern int sepol_policydb_from_image(sepol_handle_t *handle, void *data,
				     size_t len, sepol_policydb_t *p);

/*
 * Generate a binary policy memory image from a policydb.  
 * This is equivalent to sepol_policydb_write with a policy file
 * set to refer to memory, but internally handles computing the 
 * necessary length and allocating an appropriately sized memory
 * buffer for the caller.  
 */
extern int sepol_policydb_to_image(sepol_handle_t *handle, sepol_policydb_t *p,
				   void **newdata, size_t *newlen);

/* 
 * Check whether the policydb has MLS enabled.
 */
extern int sepol_policydb_mls_enabled(const sepol_policydb_t *p);

/*
 * Check whether the compatibility mode for SELinux network
 * checks should be enabled when using this policy.
 */
extern int sepol_policydb_compat_net(const sepol_policydb_t *p);

#ifdef __cplusplus
}
#endif

#endif
