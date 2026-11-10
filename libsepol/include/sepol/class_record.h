#ifndef _SEPOL_CLASS_RECORD_H_
#define _SEPOL_CLASS_RECORD_H_

#include <stdint.h>

#include <sepol/handle.h>

#ifdef __cplusplus
extern "C" {
#endif

struct sepol_class;
typedef struct sepol_class sepol_class_t;
struct sepol_class_key;
typedef struct sepol_class_key sepol_class_key_t;

struct sepol_constraint;
typedef struct sepol_constraint sepol_constraint_t;
struct sepol_constraint_expr;
typedef struct sepol_constraint_expr sepol_constraint_expr_t;

/* Key */
extern int sepol_class_key_create(sepol_handle_t *handle, const char *name,
				  sepol_class_key_t **key);
extern void sepol_class_key_unpack(const sepol_class_key_t *key,
				   const char **name);
extern int sepol_class_key_extract(sepol_handle_t *handle,
				   const sepol_class_t *cls,
				   sepol_class_key_t **key);
extern void sepol_class_key_free(sepol_class_key_t *key);

extern int sepol_class_compare(const sepol_class_t *cls,
			       const sepol_class_key_t *key);
extern int sepol_class_compare2(const sepol_class_t *cls,
				const sepol_class_t *class2);

/* Class name */
extern const char *sepol_class_get_name(const sepol_class_t *cls);

/* Common name */
extern const char *sepol_class_get_common(const sepol_class_t *cls);

/* Class-specific permissions. sepol_class_get_perms() allocates the array
 * (free() it) but the strings in it are borrowed from the record and are
 * valid until sepol_class_free(). */
extern int sepol_class_has_perm(const sepol_class_t *cls, const char *perm);
extern int sepol_class_get_perms(sepol_handle_t *handle,
				 const sepol_class_t *cls, const char ***perms,
				 uint32_t *num_perms);

/*
 * Constraints
 *
 * The *_get_* accessors below (sepol_class_get_constraints(),
 * sepol_class_get_validatetrans(), sepol_constraint_get_exprs(), and
 * their perm/name siblings) allocate the outer array but fill it with
 * pointers BORROWED from the record. free() the array; never call
 * sepol_constraint_free() / sepol_constraint_expr_free() on an element,
 * since those objects are still owned by the class and will be freed
 * again by sepol_class_free(). The array is valid until the record
 * is freed.
 */
extern int sepol_class_get_constraints(sepol_handle_t *handle,
				       const sepol_class_t *cls,
				       const sepol_constraint_t ***constraints,
				       uint32_t *num_constraints);

/* Validate transitions */
extern int
sepol_class_get_validatetrans(sepol_handle_t *handle, const sepol_class_t *cls,
			      const sepol_constraint_t ***validatetrans,
			      uint32_t *num_validatetrans);

/*
 * Defaults. Each getter returns 0, which is no SEPOL_CLASS_DEFAULT_*, when
 * the class sets no default, and for a NULL class.
 */
#define SEPOL_CLASS_DEFAULT_SOURCE 1
#define SEPOL_CLASS_DEFAULT_TARGET 2
extern int sepol_class_get_default_user(const sepol_class_t *cls);
extern int sepol_class_get_default_role(const sepol_class_t *cls);
extern int sepol_class_get_default_type(const sepol_class_t *cls);

#define SEPOL_CLASS_DEFAULT_SOURCE_LOW 1
#define SEPOL_CLASS_DEFAULT_SOURCE_HIGH 2
#define SEPOL_CLASS_DEFAULT_SOURCE_LOW_HIGH 3
#define SEPOL_CLASS_DEFAULT_TARGET_LOW 4
#define SEPOL_CLASS_DEFAULT_TARGET_HIGH 5
#define SEPOL_CLASS_DEFAULT_TARGET_LOW_HIGH 6
#define SEPOL_CLASS_DEFAULT_GLBLUB 7
extern int sepol_class_get_default_range(const sepol_class_t *cls);

/* Clone/Destroy */
extern int sepol_class_clone(sepol_handle_t *handle, const sepol_class_t *cls,
			     sepol_class_t **class_ptr);
extern void sepol_class_free(sepol_class_t *cls);

/* Constraints */
extern int sepol_constraint_clone(sepol_handle_t *handle,
				  const sepol_constraint_t *constraint,
				  sepol_constraint_t **constraint_ptr);
extern void sepol_constraint_free(sepol_constraint_t *constraint);

/* Constrained permissions */
extern int sepol_constraint_has_perm(const sepol_constraint_t *constraint,
				     const char *perm);
extern int sepol_constraint_get_perms(sepol_handle_t *handle,
				      const sepol_constraint_t *constraint,
				      const char ***perms, uint32_t *num_perms);

/* Constraint sub expressions, in postfix (reverse polish) order, as the
 * policy stores them: an operator (SEPOL_CEXPR_TYPE_NOT, _AND or _OR)
 * follows its operands and has no attributes, names or operator of its
 * own. */
extern int sepol_constraint_get_exprs(sepol_handle_t *handle,
				      const sepol_constraint_t *constraint,
				      const sepol_constraint_expr_t ***exprs,
				      uint32_t *num_exprs);

/* Constraint expressions.
 *
 * For a type expression, sepol_constraint_expr_get_names() reports the
 * type set as written in policy source, not the set the kernel actually
 * evaluates: policy expansion keeps the written set for
 * sepol_compute_av_reason_buffer() and the resolved membership is not
 * exposed. So `constrain file write (t1 == some_attr)` yields
 * "some_attr", not the types belonging to it, on every policy type,
 * including SEPOL_POLICY_KERN. Callers wanting the resolved set should
 * expand the attribute themselves via sepol_type_query().
 *
 * Role names are different: on a kernel policy a role attribute is
 * replaced by its member roles, so `r1 == some_role_attr` yields the
 * member roles there, but the role attribute on a base or module policy.
 * On a base or module policy, a role attribute that an optional block
 * declares or extends can also change the names; see "Optional blocks" in
 * sepol/policydb.h.
 *
 * Separately, a negated type set and the "*" and "~" forms of a type set
 * have no representation on the public record. No compiler in this tree
 * currently emits them for a constraint -- checkpolicy does not accept
 * them in constraint type lists and CIL expresses negation with a "not"
 * expression -- but the binary format permits them, so a policy from
 * another producer would lose them here.
 */

extern int sepol_constraint_expr_clone(sepol_handle_t *handle,
				       const sepol_constraint_expr_t *expr,
				       sepol_constraint_expr_t **expr_ptr);
extern void sepol_constraint_expr_free(sepol_constraint_expr_t *expr);

/* Constraint expr type */
#define SEPOL_CEXPR_TYPE_NOT 1 /* not expr */
#define SEPOL_CEXPR_TYPE_AND 2 /* expr and expr */
#define SEPOL_CEXPR_TYPE_OR 3 /* expr or expr */
#define SEPOL_CEXPR_TYPE_ATTR 4 /* attr op attr */
#define SEPOL_CEXPR_TYPE_NAMES 5 /* attr op names */
/* Returns 0, which is no SEPOL_CEXPR_TYPE_*, for a NULL expression. */
extern uint32_t
sepol_constraint_expr_get_type(const sepol_constraint_expr_t *expr);

/* Constraint expr attr */
#define SEPOL_CEXPR_ATTR_USER 1 /* user */
#define SEPOL_CEXPR_ATTR_ROLE 2 /* role */
#define SEPOL_CEXPR_ATTR_TYPE 4 /* type */
#define SEPOL_CEXPR_ATTR_TARGET 8 /* target if set, source otherwise */
#define SEPOL_CEXPR_ATTR_XTARGET \
	16 /* special 3rd target for validatetrans rule */
#define SEPOL_CEXPR_ATTR_L1L2 32 /* low level 1 vs. low level 2 */
#define SEPOL_CEXPR_ATTR_L1H2 64 /* low level 1 vs. high level 2 */
#define SEPOL_CEXPR_ATTR_H1L2 128 /* high level 1 vs. low level 2 */
#define SEPOL_CEXPR_ATTR_H1H2 256 /* high level 1 vs. high level 2 */
#define SEPOL_CEXPR_ATTR_L1H1 512 /* low level 1 vs. high level 1 */
#define SEPOL_CEXPR_ATTR_L2H2 1024 /* low level 2 vs. high level 2 */
/* True if the expression has any of the attribute bits in attr. */
extern int sepol_constraint_expr_has_attr(const sepol_constraint_expr_t *expr,
					  uint32_t attr);

/* Constraint expr attr or names operator */
#define SEPOL_CEXPR_OP_EQ 1 /* == or eq */
#define SEPOL_CEXPR_OP_NEQ 2 /* != */
#define SEPOL_CEXPR_OP_DOM 3 /* dom */
#define SEPOL_CEXPR_OP_DOMBY 4 /* domby  */
#define SEPOL_CEXPR_OP_INCOMP 5 /* incomp */
/* Returns 0, which is no SEPOL_CEXPR_OP_*, for a NULL expression or one
 * without an operator. */
extern uint32_t
sepol_constraint_expr_get_op(const sepol_constraint_expr_t *expr);

/* Constraint names */
extern int sepol_constraint_expr_has_name(const sepol_constraint_expr_t *expr,
					  const char *name);
extern int sepol_constraint_expr_get_names(sepol_handle_t *handle,
					   const sepol_constraint_expr_t *expr,
					   const char ***names,
					   uint32_t *num_names);

#ifdef __cplusplus
}
#endif

#endif
