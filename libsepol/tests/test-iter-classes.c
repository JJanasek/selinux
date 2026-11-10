#include "test-iter-classes.h"

#include <CUnit/CUnit.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/policydb.h>
#include <sepol/class_record.h>
#include <sepol/classes.h>
#include <sepol/policydb/constraint.h>
#include <sepol/policydb/hashtab.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/symtab.h>

#include "helpers.h"

extern sepol_handle_t *handle;
extern sepol_policydb_t *empty_policy;
extern sepol_policydb_t *iter_policy;
extern int mls;

/*
 * CLASS1's constraints, from policies/test-iter/iter.conf:
 *
 *   constrain CLASS1 { PERM1 } ( t1 == { TYPE1 } );
 *   constrain CLASS1 { PERM1 } ( ( r1 == ROLE1 ) or ( u2 == USER1 ) );
 *   mlsconstrain CLASS1 { PERM1 } ( h1 dom h2 );   -- MLS builds only
 *
 * The middle constraint's expression is a boolean combination (`or`),
 * which is represented as multiple constraint_expr nodes in an
 * unspecified (postfix) order, so it is not practical to assert its
 * exact expression list here. Instead, verify_class1_constraints()
 * below checks the one property shared by every CLASS1 constraint
 * (permissions == {PERM1}) plus the exact expression contents of the
 * single unambiguous, single-expression constraint (`t1 == TYPE1`).
 */

struct expected_class {
	int seen;

	const char *name;
	const char *common;
	uint32_t nperms;
	const char *perms[32];
	char default_user;
	char default_role;
	char default_type;
	char default_range;
};

struct expected_class expected_classes[] = {
	{ 0, "CLASS1", "COMMON1", 2, { "PERM1", "ioctl" }, 0, 0, 0, 0 },
	{ 0, "CLASS01", NULL, 1, { "PERM01" }, 0, 0, 0, 0 },
	{ 0, "CLASS02", NULL, 1, { "PERM02" }, 0, 0, 0, 0 },
	{ 0, "CLASS03", NULL, 1, { "PERM03" }, 0, 0, 0, 0 },
	{ 0, "CLASS04", NULL, 1, { "PERM04" }, 0, 0, 0, 0 },
	{ 0, "CLASS05", NULL, 1, { "PERM05" }, 0, 0, 0, 0 },
	{ 0, "CLASS06", NULL, 1, { "PERM06" }, 0, 0, 0, 0 },
	{ 0, NULL, NULL, 0, { NULL }, 0, 0, 0, 0 },
};

/*
 * iter.conf declares exactly one validatetrans, on CLASS1:
 *   validatetrans CLASS1 (t1 == TYPE1);
 * This is the only thing that exercises the validatetrans branch of
 * class_datum_to_record(), which is otherwise distinct code from the
 * constraint branch above it.
 */
static void verify_class1_validatetrans(const sepol_constraint_t **vt,
					uint32_t nvt)
{
	CU_ASSERT_EQUAL(nvt, 1u);
	if (nvt != 1)
		return;

	/* A validatetrans carries no permission list, unlike a constrain. */
	const char **perms = NULL;
	uint32_t nperms = 0;
	/* Non-fatal throughout: the caller's class iterator is still live. */
	int rc = sepol_constraint_get_perms(handle, vt[0], &perms, &nperms);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc)
		return;
	CU_ASSERT_EQUAL(nperms, 0);
	free(perms);

	const sepol_constraint_expr_t **exprs = NULL;
	uint32_t nexprs = 0;
	rc = sepol_constraint_get_exprs(handle, vt[0], &exprs, &nexprs);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc)
		return;
	CU_ASSERT_EQUAL(nexprs, 1u);
	if (nexprs != 1) {
		free(exprs);
		return;
	}

	const char **names = NULL;
	uint32_t nnames = 0;
	rc = sepol_constraint_expr_get_names(handle, exprs[0], &names, &nnames);
	CU_ASSERT_EQUAL(rc, 0);
	if (!rc) {
		CU_ASSERT_EQUAL(nnames, 1u);
		if (nnames == 1)
			CU_ASSERT_STRING_EQUAL(names[0], "TYPE1");
		free(names);
	}
	free(exprs);
}

static void verify_class1_constraints(const sepol_constraint_t **constraints,
				      uint32_t nconstraints)
{
	int found_type_names_constraint = 0;
	int found_role_names_constraint = 0;
	int found_user_names_constraint = 0;

	/* Two plain `constrain` statements always apply; the `mlsconstrain`
	 * only applies to MLS builds. */
	CU_ASSERT_EQUAL(nconstraints, mls ? 3u : 2u);

	for (uint32_t i = 0; i < nconstraints; i++) {
		const char **perms = NULL;
		uint32_t nperms = 0;
		/*
		 * Non-fatal throughout: the caller still owns the live
		 * class iterator and the current item, so a longjmp from
		 * here would skip their cleanup (see seen() below).
		 */
		int rc = sepol_constraint_get_perms(handle, constraints[i],
						    &perms, &nperms);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			return;
		CU_ASSERT_EQUAL(nperms, 1);
		if (nperms == 1)
			CU_ASSERT_STRING_EQUAL(perms[0], "PERM1");
		free(perms);

		const sepol_constraint_expr_t **exprs = NULL;
		uint32_t nexprs = 0;
		rc = sepol_constraint_get_exprs(handle, constraints[i], &exprs,
						&nexprs);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			return;

		if (nexprs == 1 &&
		    sepol_constraint_expr_get_type(exprs[0]) ==
			    SEPOL_CEXPR_TYPE_NAMES &&
		    sepol_constraint_expr_get_op(exprs[0]) ==
			    SEPOL_CEXPR_OP_EQ &&
		    sepol_constraint_expr_has_attr(exprs[0],
						   SEPOL_CEXPR_ATTR_TYPE)) {
			const char **names = NULL;
			uint32_t nnames = 0;
			rc = sepol_constraint_expr_get_names(handle, exprs[0],
							     &names, &nnames);
			CU_ASSERT_EQUAL(rc, 0);
			if (rc) {
				free(exprs);
				return;
			}
			if (nnames == 1 && names[0] &&
			    !strcmp(names[0], "TYPE1"))
				found_type_names_constraint = 1;
			free(names);
		}

		/*
		 * constraint_expr_datum_to_record() resolves CEXPR_NAMES
		 * through a different val_to_name array per attribute
		 * (p_user_val_to_name / p_role_val_to_name /
		 * p_type_val_to_name). Checking only the TYPE branch above
		 * would leave a swapped USER/ROLE array undetected, so scan
		 * for the role and user expressions of the second CLASS1
		 * constraint -- `(r1 == ROLE1) or (u2 == USER1)` -- and
		 * content-check them too. Done by scanning rather than by
		 * index because expression order within a constraint is not
		 * part of the API contract.
		 */
		for (uint32_t j = 0; j < nexprs; j++) {
			if (sepol_constraint_expr_get_type(exprs[j]) !=
			    SEPOL_CEXPR_TYPE_NAMES)
				continue;

			int is_role = sepol_constraint_expr_has_attr(
				exprs[j], SEPOL_CEXPR_ATTR_ROLE);
			int is_user = sepol_constraint_expr_has_attr(
				exprs[j], SEPOL_CEXPR_ATTR_USER);
			if (!is_role && !is_user)
				continue;

			const char **names = NULL;
			uint32_t nnames = 0;
			rc = sepol_constraint_expr_get_names(handle, exprs[j],
							     &names, &nnames);
			CU_ASSERT_EQUAL(rc, 0);
			if (rc)
				continue;
			if (nnames == 1 && names[0]) {
				if (is_role && !strcmp(names[0], "ROLE1"))
					found_role_names_constraint = 1;
				if (is_user && !strcmp(names[0], "USER1"))
					found_user_names_constraint = 1;
			}
			free(names);
		}
		free(exprs);
	}

	CU_ASSERT_TRUE(found_type_names_constraint);
	CU_ASSERT_TRUE(found_role_names_constraint);
	CU_ASSERT_TRUE(found_user_names_constraint);
}

static void unseen(void)
{
	for (struct expected_class *e = expected_classes; e->name; e++) {
		e->seen = 0;
	}
}

static void seen(const sepol_class_t *item)
{
	const char *actual_name = sepol_class_get_name(item);
	const char *actual_common = sepol_class_get_common(item);
	uint32_t nactual_perms;
	const char **actual_perms;
	/*
	 * Deliberately non-fatal, for the same reason as seen() in
	 * test-iter-types.c: this runs inside the walk loop of
	 * test_iter_classes_non_empty(), which still owns the live
	 * iterator and the current item, so a CU_ASSERT_*_FATAL here would
	 * longjmp past sepol_class_free(item) and
	 * sepol_class_iter_destroy().
	 */
	int rc = sepol_class_get_perms(handle, item, &actual_perms,
				       &nactual_perms);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc)
		return;
	uint32_t nactual_constraints;
	const sepol_constraint_t **actual_constraints;
	rc = sepol_class_get_constraints(handle, item, &actual_constraints,
					 &nactual_constraints);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc) {
		free(actual_perms);
		return;
	}
	uint32_t nactual_vt;
	const sepol_constraint_t **actual_vt;
	rc = sepol_class_get_validatetrans(handle, item, &actual_vt,
					   &nactual_vt);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc) {
		free(actual_perms);
		free(actual_constraints);
		return;
	}
	char actual_default_user = sepol_class_get_default_user(item);
	char actual_default_role = sepol_class_get_default_role(item);
	char actual_default_type = sepol_class_get_default_type(item);
	char actual_default_range = sepol_class_get_default_range(item);

	struct expected_class *e;
	for (e = expected_classes; e->name; e++) {
		if (strcmp(actual_name, e->name) == 0)
			break;
	}
	CU_ASSERT_PTR_NOT_NULL(e->name);
	if (!e->name) {
		free(actual_perms);
		free(actual_constraints);
		free(actual_vt);
		return;
	}
	e->seen = 1;

	if (e->common) {
		CU_ASSERT_STRING_EQUAL(actual_common, e->common);
	} else {
		CU_ASSERT_PTR_NULL(actual_common);
	}

	CU_ASSERT_EQUAL(nactual_perms, e->nperms);
	/* qsort()'s base is declared nonnull; skip the call entirely for
	 * an empty (possibly NULL) array rather than relying on nmemb==0
	 * making the NULL harmless. */
	if (nactual_perms > 0)
		qsort(actual_perms, nactual_perms, sizeof(char *), qstrcmp);
	for (size_t i = 0; i < nactual_perms && i < e->nperms; i++) {
		CU_ASSERT_STRING_EQUAL(actual_perms[i], e->perms[i]);
	}

	if (strcmp(e->name, "CLASS1") == 0) {
		verify_class1_constraints(actual_constraints,
					  nactual_constraints);
		verify_class1_validatetrans(actual_vt, nactual_vt);
	} else {
		CU_ASSERT_EQUAL(nactual_constraints, 0);
		CU_ASSERT_EQUAL(nactual_vt, 0);
	}

	CU_ASSERT_EQUAL(actual_default_user, e->default_user);
	CU_ASSERT_EQUAL(actual_default_role, e->default_role);
	CU_ASSERT_EQUAL(actual_default_type, e->default_type);
	CU_ASSERT_EQUAL(actual_default_range, e->default_range);

	free(actual_perms);
	free(actual_constraints);
	free(actual_vt);
}

void test_iter_classes_empty(void)
{
	sepol_class_iter_t *class_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_class_iter_create(handle, empty_policy, &class_iter), 0);

	sepol_class_t *item;
	int has_next;
	CU_ASSERT_EQUAL(
		sepol_class_iter_next(handle, class_iter, &item, &has_next), 0);
	CU_ASSERT_PTR_NULL(item);
	CU_ASSERT_EQUAL(has_next, 0);
	CU_ASSERT_EQUAL(
		sepol_class_iter_next(handle, class_iter, &item, &has_next), 0);
	CU_ASSERT_PTR_NULL(item);
	CU_ASSERT_EQUAL(has_next, 0);

	sepol_class_iter_destroy(class_iter);
}

void test_iter_classes_non_empty(void)
{
	unseen();
	sepol_class_t *item;
	int has_next;
	sepol_class_iter_t *class_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_class_iter_create(handle, iter_policy, &class_iter), 0);
	CU_ASSERT_EQUAL(sepol_class_iter_get_count(NULL), 0);
	size_t expected = sepol_class_iter_get_count(class_iter);
	CU_ASSERT(expected > 0);

	size_t walked = 0;
	while (1) {
		CU_ASSERT_EQUAL(sepol_class_iter_next(handle, class_iter, &item,
						      &has_next),
				0);
		if (!has_next)
			break;
		CU_ASSERT_PTR_NOT_NULL(item);
		walked++;
		seen(item);
		sepol_class_free(item);
	}
	CU_ASSERT_EQUAL(walked, expected);
	CU_ASSERT_EQUAL(
		sepol_class_iter_next(handle, class_iter, &item, &has_next), 0);
	CU_ASSERT_PTR_NULL(item);
	CU_ASSERT_EQUAL(has_next, 0);

	for (struct expected_class *e = expected_classes; e->name; e++) {
		CU_ASSERT_TRUE(e->seen);
	}

	sepol_class_iter_destroy(class_iter);
}
