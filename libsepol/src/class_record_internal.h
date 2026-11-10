#ifndef _SEPOL_CLASS_RECORD_INTERNAL_H_
#define _SEPOL_CLASS_RECORD_INTERNAL_H_

/*
 * Constructors and mutators for the class, constraint and constraint expression records. The library builds
 * these records itself; only their getters, clone, free and key
 * functions are public. Not installed.
 */

#include <stdint.h>

#include <sepol/handle.h>
#include <sepol/class_record.h>

extern int sepol_class_set_name(sepol_handle_t *handle, sepol_class_t *cls,
				const char *name);
extern int sepol_class_set_common(sepol_handle_t *handle, sepol_class_t *cls,
				  const char *common);
extern int sepol_class_add_perm(sepol_handle_t *handle, sepol_class_t *cls,
				const char *perm);
extern int sepol_class_del_perm(sepol_handle_t *handle, sepol_class_t *cls,
				const char *perm);
/*
 * On success, cls takes ownership of constraint: it is stored by
 * reference (not copied) and will be freed when cls is freed or when
 * constraint is removed via sepol_class_del_constraint(). The caller
 * must not free or otherwise reuse constraint after a successful call.
 * On failure, ownership is not transferred and the caller remains
 * responsible for freeing constraint.
 *
 * A constraint can be owned only once. Passing one that has already
 * been accepted -- by this function, by sepol_class_add_validatetrans(),
 * or by either of them on a different class -- fails with SEPOL_ERR
 * rather than storing a second reference that would later be freed
 * twice. To use the same rule as both a constraint and a validatetrans,
 * pass a sepol_constraint_clone().
 */
extern int sepol_class_add_constraint(sepol_handle_t *handle,
				      sepol_class_t *cls,
				      sepol_constraint_t *constraint);
/*
 * Removes and frees exactly the constraint object passed in, matched by
 * pointer identity (i.e. it must be a value previously passed to
 * sepol_class_add_constraint() on this cls, such as one obtained from
 * sepol_class_get_constraints()), not by comparing field values. Two
 * structurally-identical but distinct constraint objects are never
 * conflated: adding both and deleting one leaves the other untouched.
 * Returns an error, without freeing anything, if constraint is not
 * currently stored in cls.
 */
extern int sepol_class_del_constraint(sepol_handle_t *handle,
				      sepol_class_t *cls,
				      const sepol_constraint_t *constraint);
/*
 * On success, cls takes ownership of validatetrans: it is stored by
 * reference (not copied) and will be freed when cls is freed or when
 * validatetrans is removed via sepol_class_del_validatetrans(). The
 * caller must not free or otherwise reuse validatetrans after a
 * successful call. On failure, ownership is not transferred and the
 * caller remains responsible for freeing validatetrans.
 */
extern int sepol_class_add_validatetrans(sepol_handle_t *handle,
					 sepol_class_t *cls,
					 sepol_constraint_t *validatetrans);
/*
 * Removes and frees exactly the validatetrans object passed in, matched
 * by pointer identity, not by comparing field values -- see
 * sepol_class_del_constraint()'s documentation for the rationale, which
 * applies identically here. Returns an error, without freeing anything,
 * if validatetrans is not currently stored in cls.
 */
extern int
sepol_class_del_validatetrans(sepol_handle_t *handle, sepol_class_t *cls,
			      const sepol_constraint_t *validatetrans);
extern int sepol_class_set_default_user(sepol_handle_t *handle,
					sepol_class_t *cls, int default_user);
extern int sepol_class_set_default_role(sepol_handle_t *handle,
					sepol_class_t *cls, int default_role);
extern int sepol_class_set_default_type(sepol_handle_t *handle,
					sepol_class_t *cls, int default_type);
extern int sepol_class_set_default_range(sepol_handle_t *handle,
					 sepol_class_t *cls, int default_range);
extern int sepol_class_create(sepol_handle_t *handle,
			      sepol_class_t **class_ptr);
extern int sepol_constraint_create(sepol_handle_t *handle,
				   sepol_constraint_t **constraint_ptr);
extern int sepol_constraint_add_perm(sepol_handle_t *handle,
				     sepol_constraint_t *constraint,
				     const char *perm);
extern int sepol_constraint_del_perm(sepol_handle_t *handle,
				     sepol_constraint_t *constraint,
				     const char *perm);
/*
 * Insert `expr` at `index`, shifting any later expressions up. `index`
 * may equal the current count, which appends.
 *
 * On success the constraint takes ownership of `expr`: it is stored by
 * reference, not copied, and sepol_constraint_free() will free it. An
 * expression may therefore belong to at most one constraint, and to only
 * one slot of it. A second insert of the same expression - into another
 * constraint, or again into this one - is rejected with SEPOL_ERR rather
 * than aliased, because both slots would later be freed. Use
 * sepol_constraint_expr_clone() to put an equivalent expression in two
 * places. On failure ownership stays with the caller.
 */
extern int sepol_constraint_insert_expr(sepol_handle_t *handle,
					sepol_constraint_t *constraint,
					uint32_t index,
					sepol_constraint_expr_t *expr);
/*
 * Remove and free the expression at `index`, shifting any later ones
 * down. The expression is destroyed, so any pointer the caller still
 * holds to it - including one returned by sepol_constraint_get_exprs() -
 * is dangling afterwards.
 */
extern int sepol_constraint_remove_expr(sepol_handle_t *handle,
					sepol_constraint_t *constraint,
					uint32_t index);
extern int sepol_constraint_expr_create(sepol_handle_t *handle,
					sepol_constraint_expr_t **expr_ptr);
extern int sepol_constraint_expr_set_type(sepol_handle_t *handle,
					  sepol_constraint_expr_t *expr,
					  uint32_t type);
extern int sepol_constraint_expr_set_attr(sepol_handle_t *handle,
					  sepol_constraint_expr_t *expr,
					  uint32_t attr);
extern int sepol_constraint_expr_unset_attr(sepol_handle_t *handle,
					    sepol_constraint_expr_t *expr,
					    uint32_t attr);
extern int sepol_constraint_expr_clear_attr(sepol_handle_t *handle,
					    sepol_constraint_expr_t *expr);
extern int sepol_constraint_expr_set_op(sepol_handle_t *handle,
					sepol_constraint_expr_t *expr,
					uint32_t op);
extern int sepol_constraint_expr_add_name(sepol_handle_t *handle,
					  sepol_constraint_expr_t *expr,
					  const char *name);
extern int sepol_constraint_expr_del_name(sepol_handle_t *handle,
					  sepol_constraint_expr_t *expr,
					  const char *name);

#endif
