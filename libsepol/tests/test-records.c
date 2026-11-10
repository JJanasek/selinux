#include "test-records.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include <CUnit/CUnit.h>

#include <sepol/boolean_record.h>
#include <sepol/booleans.h>
#include <sepol/class_record.h>
#include <sepol/classes.h>
#include <sepol/handle.h>
#include <sepol/policydb.h>
#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/hashtab.h>
#include <sepol/policydb/link.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/util.h>
#include <sepol/role_record.h>
#include <sepol/roles.h>
#include <sepol/context.h>
#include <sepol/context_record.h>
#include <sepol/type_record.h>
#include <sepol/types.h>
#include <sepol/user_record.h>
#include <sepol/users.h>

#include "parse_util.h"

extern int mls;

static sepol_handle_t *handle;
static sepol_policydb_t *policy;
static policydb_t basemod;

int records_test_init(void)
{
	char filename[PATH_MAX];
	int basemod_inited = 0;

	handle = sepol_handle_create();
	if (!handle)
		return -1;

	if (sepol_policydb_create(&policy)) {
		sepol_handle_destroy(handle);
		handle = NULL;
		return -1;
	}

	if (policydb_init(&basemod))
		goto err;
	basemod_inited = 1;

	basemod.policy_type = POLICY_BASE;
	basemod.policyvers = MOD_POLICYDB_VERSION_MAX;
	basemod.mls = mls;

	if (snprintf(filename, PATH_MAX, "policies/test-iter/%s%s", "iter.conf",
		     mls ? ".mls" : ".std") < 0)
		goto err;

	if (read_source_policy(&basemod, filename, "test-records"))
		goto err;

	if (link_modules(NULL, &basemod, NULL, 0, 0))
		goto err;

	if (expand_module(NULL, &basemod, &policy->p, 0, 0))
		goto err;

	return 0;

err:
	if (basemod_inited)
		policydb_destroy(&basemod);
	sepol_policydb_free(policy);
	policy = NULL;
	sepol_handle_destroy(handle);
	handle = NULL;
	return -1;
}

int records_test_cleanup(void)
{
	sepol_policydb_free(policy);
	policydb_destroy(&basemod);
	sepol_handle_destroy(handle);
	return 0;
}

/*
 * Helpers to look up a symbol's internal numeric value by name, needed
 * to exercise the _query_by_value()/_value_to_name() public API below:
 * there is no public "get value" accessor (by design -- callers are only
 * ever meant to obtain a value from a value-returning API, such as an
 * iterator or another query_by_value() call, not to mint one from a
 * name), so tests reach into the internal, already fully-expanded
 * (POLICY_KERN) `policy` fixture directly to get a known-good value to
 * round-trip through the public API.
 */
static uint32_t role_value(const char *name)
{
	role_datum_t *d = hashtab_search(policy->p.p_roles.table, name);
	CU_ASSERT_PTR_NOT_NULL_FATAL(d);
	return d->s.value;
}

static uint32_t type_value(const char *name)
{
	type_datum_t *d = hashtab_search(policy->p.p_types.table, name);
	CU_ASSERT_PTR_NOT_NULL_FATAL(d);
	return d->s.value;
}

static uint32_t class_value(const char *name)
{
	class_datum_t *d = hashtab_search(policy->p.p_classes.table, name);
	CU_ASSERT_PTR_NOT_NULL_FATAL(d);
	return d->s.value;
}

static uint32_t user_value(const char *name)
{
	user_datum_t *d = hashtab_search(policy->p.p_users.table, name);
	CU_ASSERT_PTR_NOT_NULL_FATAL(d);
	return d->s.value;
}

static void test_class_clone_deep_copy(void)
{
	int has_next;
	sepol_class_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(sepol_class_iter_create(handle, policy, &iter),
			      0);

	/*
	 * Nothing below may be fatal: `iter` is live from here to the
	 * destroy at the bottom, and `orig`/`clone` join it. A longjmp
	 * would skip all three and bury the real assertion failure under
	 * unrelated leak reports.
	 */
	sepol_class_t *orig;
	int rc = sepol_class_iter_next(handle, iter, &orig, &has_next);
	CU_ASSERT_EQUAL(rc, 0);
	CU_ASSERT_EQUAL(has_next, 1);
	CU_ASSERT_PTR_NOT_NULL(orig);
	if (rc || !has_next || !orig) {
		sepol_class_iter_destroy(iter);
		return;
	}

	sepol_class_t *clone;

	rc = sepol_class_clone(handle, orig, &clone);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc) {
		sepol_class_free(orig);
		sepol_class_iter_destroy(iter);
		return;
	}

	CU_ASSERT_STRING_EQUAL(sepol_class_get_name(orig),
			       sepol_class_get_name(clone));

	const char **orig_perms = NULL, **clone_perms = NULL;
	uint32_t orig_nperms = 0, clone_nperms = 0;

	if (sepol_class_get_perms(handle, orig, &orig_perms, &orig_nperms) ==
		    0 &&
	    sepol_class_get_perms(handle, clone, &clone_perms, &clone_nperms) ==
		    0) {
		CU_ASSERT_EQUAL(orig_nperms, clone_nperms);
		/*
		 * Compare contents, not just the count: a clone that
		 * copies the right number of the wrong permissions would
		 * otherwise pass.
		 */
		for (uint32_t i = 0; i < orig_nperms; i++)
			CU_ASSERT(sepol_class_has_perm(clone, orig_perms[i]));
	} else {
		CU_FAIL("sepol_class_get_perms failed");
	}
	free(orig_perms);
	free(clone_perms);

	sepol_class_free(clone);
	sepol_class_free(orig);
	sepol_class_iter_destroy(iter);
}

static void test_class_free_no_leak(void)
{
	sepol_class_t *class;
	CU_ASSERT_EQUAL_FATAL(sepol_class_create(handle, &class), 0);

	CU_ASSERT_EQUAL(sepol_class_set_name(handle, class, "testclass"), 0);
	CU_ASSERT_EQUAL(sepol_class_add_perm(handle, class, "perm1"), 0);
	CU_ASSERT_EQUAL(sepol_class_add_perm(handle, class, "perm2"), 0);
	CU_ASSERT_EQUAL(sepol_class_add_perm(handle, class, "perm3"), 0);

	const char **perms = NULL;
	uint32_t nperms = 0;
	/*
	 * Non-fatal: `class` is live from the create above to the free
	 * below, so a longjmp from here would leak it and bury the real
	 * assertion failure under an unrelated leak report. The same applies
	 * to every converted assert in this file.
	 */
	if (sepol_class_get_perms(handle, class, &perms, &nperms) == 0) {
		CU_ASSERT_EQUAL(nperms, 3);
		free(perms);
	} else {
		CU_FAIL("sepol_class_get_perms failed");
	}

	sepol_class_free(class);
}

static void test_type_set_alias_of_null(void)
{
	sepol_type_t *type;
	CU_ASSERT_EQUAL_FATAL(sepol_type_create(handle, &type), 0);

	CU_ASSERT_EQUAL(sepol_type_set_alias_of(handle, type, "primary"), 0);
	CU_ASSERT_STRING_EQUAL(sepol_type_get_alias_of(type), "primary");

	CU_ASSERT_EQUAL(sepol_type_set_alias_of(handle, type, NULL), 0);
	CU_ASSERT_PTR_NULL(sepol_type_get_alias_of(type));

	sepol_type_free(type);
}

static void test_type_set_bounds_null(void)
{
	sepol_type_t *type;
	CU_ASSERT_EQUAL_FATAL(sepol_type_create(handle, &type), 0);

	CU_ASSERT_EQUAL(sepol_type_set_bounds(handle, type, "parent"), 0);
	CU_ASSERT_STRING_EQUAL(sepol_type_get_bounds(type), "parent");

	CU_ASSERT_EQUAL(sepol_type_set_bounds(handle, type, NULL), 0);
	CU_ASSERT_PTR_NULL(sepol_type_get_bounds(type));

	sepol_type_free(type);
}

static void test_type_get_subtypes_empty(void)
{
	sepol_type_t *type;
	CU_ASSERT_EQUAL_FATAL(sepol_type_create(handle, &type), 0);

	const char **subtypes = NULL;
	uint32_t nsub = 0;
	CU_ASSERT_EQUAL(sepol_type_get_subtypes(handle, type, &subtypes, &nsub),
			0);
	CU_ASSERT_EQUAL(nsub, 0);
	CU_ASSERT_PTR_NULL(subtypes);

	sepol_type_free(type);
}

static void test_type_del_subtype_no_skip(void)
{
	sepol_type_t *type;
	CU_ASSERT_EQUAL_FATAL(sepol_type_create(handle, &type), 0);

	CU_ASSERT_EQUAL(sepol_type_add_subtype(handle, type, "dup"), 0);
	CU_ASSERT_EQUAL(sepol_type_add_subtype(handle, type, "other"), 0);

	CU_ASSERT_EQUAL(sepol_type_del_subtype(handle, type, "dup"), 0);
	CU_ASSERT_FALSE(sepol_type_has_subtype(type, "dup"));
	CU_ASSERT_TRUE(sepol_type_has_subtype(type, "other"));

	/*
	 * Initialized and guarded: the assert above is non-fatal, so a
	 * failing sepol_type_get_subtypes() falls through to here, and
	 * free()ing an indeterminate pointer would turn a reported failure
	 * into a crash.
	 */
	const char **subtypes = NULL;
	uint32_t nsub = 0;
	CU_ASSERT_EQUAL(sepol_type_get_subtypes(handle, type, &subtypes, &nsub),
			0);
	CU_ASSERT_EQUAL(nsub, 1);
	if (subtypes && nsub == 1)
		CU_ASSERT_STRING_EQUAL(subtypes[0], "other");
	free(subtypes);

	sepol_type_free(type);
}

static void test_type_clone(void)
{
	sepol_type_t *type;
	CU_ASSERT_EQUAL_FATAL(sepol_type_create(handle, &type), 0);

	CU_ASSERT_EQUAL(sepol_type_set_name(handle, type, "mytype"), 0);
	CU_ASSERT_EQUAL(sepol_type_add_subtype(handle, type, "sub1"), 0);
	CU_ASSERT_EQUAL(sepol_type_add_subtype(handle, type, "sub2"), 0);
	CU_ASSERT_EQUAL(sepol_type_set_alias_of(handle, type, "primary"), 0);
	CU_ASSERT_EQUAL(sepol_type_set_bounds(handle, type, "parent"), 0);

	sepol_type_t *clone = NULL;
	int rc = sepol_type_clone(handle, type, &clone);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc) {
		sepol_type_free(type);
		return;
	}

	CU_ASSERT_STRING_EQUAL(sepol_type_get_name(type),
			       sepol_type_get_name(clone));
	CU_ASSERT_STRING_EQUAL(sepol_type_get_alias_of(type),
			       sepol_type_get_alias_of(clone));
	CU_ASSERT_STRING_EQUAL(sepol_type_get_bounds(type),
			       sepol_type_get_bounds(clone));

	/* Initialised: the accessors below are checked non-fatally, and on
	 * failure they leave the out-parameters untouched -- free()ing an
	 * indeterminate pointer would turn a reported failure into a crash. */
	const char **orig_sub = NULL, **clone_sub = NULL;
	uint32_t orig_nsub = 0, clone_nsub = 0;
	CU_ASSERT_EQUAL(sepol_type_get_subtypes(handle, type, &orig_sub,
						&orig_nsub),
			0);
	CU_ASSERT_EQUAL(sepol_type_get_subtypes(handle, clone, &clone_sub,
						&clone_nsub),
			0);
	CU_ASSERT_EQUAL(orig_nsub, clone_nsub);
	free(orig_sub);
	free(clone_sub);

	sepol_type_free(clone);
	sepol_type_free(type);
}

static void test_role_clone_with_subroles(void)
{
	sepol_role_t *role;
	CU_ASSERT_EQUAL_FATAL(sepol_role_create(handle, &role), 0);

	CU_ASSERT_EQUAL(sepol_role_set_name(handle, role, "myrole"), 0);
	CU_ASSERT_EQUAL(sepol_role_add_subrole(handle, role, "sub_r1"), 0);
	CU_ASSERT_EQUAL(sepol_role_add_subrole(handle, role, "sub_r2"), 0);

	sepol_role_t *clone = NULL;
	int rc = sepol_role_clone(handle, role, &clone);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc) {
		sepol_role_free(role);
		return;
	}

	CU_ASSERT_STRING_EQUAL(sepol_role_get_name(role),
			       sepol_role_get_name(clone));

	const char **orig_sub = NULL, **clone_sub = NULL;
	uint32_t orig_nsub = 0, clone_nsub = 0;
	CU_ASSERT_EQUAL(sepol_role_get_subroles(handle, role, &orig_sub,
						&orig_nsub),
			0);
	CU_ASSERT_EQUAL(sepol_role_get_subroles(handle, clone, &clone_sub,
						&clone_nsub),
			0);
	CU_ASSERT_EQUAL(orig_nsub, clone_nsub);
	CU_ASSERT_EQUAL(orig_nsub, 2);
	free(orig_sub);
	free(clone_sub);

	sepol_role_free(clone);
	sepol_role_free(role);
}

static void test_constraint_clone_deep(void)
{
	sepol_constraint_t *con;
	CU_ASSERT_EQUAL_FATAL(sepol_constraint_create(handle, &con), 0);

	CU_ASSERT_EQUAL(sepol_constraint_add_perm(handle, con, "read"), 0);
	CU_ASSERT_EQUAL(sepol_constraint_add_perm(handle, con, "write"), 0);

	sepol_constraint_expr_t *expr = NULL;
	if (sepol_constraint_expr_create(handle, &expr) != 0) {
		CU_FAIL("sepol_constraint_expr_create failed");
		sepol_constraint_free(con);
		return;
	}
	CU_ASSERT_EQUAL(sepol_constraint_expr_set_type(handle, expr,
						       SEPOL_CEXPR_TYPE_ATTR),
			0);
	CU_ASSERT_EQUAL(sepol_constraint_expr_set_attr(handle, expr,
						       SEPOL_CEXPR_ATTR_USER),
			0);
	CU_ASSERT_EQUAL(sepol_constraint_expr_set_op(handle, expr,
						     SEPOL_CEXPR_OP_EQ),
			0);
	/* Takes ownership of `expr` on success; on failure the test still
	 * owns it and must free it itself. */
	if (sepol_constraint_insert_expr(handle, con, 0, expr) != 0) {
		CU_FAIL("sepol_constraint_insert_expr failed");
		sepol_constraint_expr_free(expr);
		sepol_constraint_free(con);
		return;
	}

	sepol_constraint_t *clone = NULL;
	if (sepol_constraint_clone(handle, con, &clone) != 0) {
		CU_FAIL("sepol_constraint_clone failed");
		sepol_constraint_free(con);
		return;
	}

	CU_ASSERT_TRUE(sepol_constraint_has_perm(clone, "read"));
	CU_ASSERT_TRUE(sepol_constraint_has_perm(clone, "write"));

	const sepol_constraint_expr_t **exprs = NULL;
	uint32_t nexprs = 0;
	CU_ASSERT_EQUAL(
		sepol_constraint_get_exprs(handle, clone, &exprs, &nexprs), 0);
	CU_ASSERT_EQUAL(nexprs, 1);
	/* Guarded: the assert above is non-fatal, so a failed get_exprs()
	 * must not fall through into a NULL dereference below. */
	if (exprs && nexprs == 1) {
		CU_ASSERT_EQUAL(sepol_constraint_expr_get_type(
					(sepol_constraint_expr_t *)exprs[0]),
				SEPOL_CEXPR_TYPE_ATTR);
		CU_ASSERT_TRUE(sepol_constraint_expr_has_attr(
			(sepol_constraint_expr_t *)exprs[0],
			SEPOL_CEXPR_ATTR_USER));
	}
	free(exprs);

	sepol_constraint_free(clone);
	sepol_constraint_free(con);
}

/*
 * sepol_class_del_constraint() must match by pointer identity, not by
 * deep value equality: two distinct sepol_constraint_t objects that
 * happen to have identical perms/exprs are legitimate (add_constraint()
 * never deduplicates by value), so deleting one must never also delete
 * or otherwise disturb an unrelated, merely value-equal sibling -- doing
 * so would silently weaken the policy (fewer constraints than the
 * caller asked to keep) and risks a use-after-free/double-free if the
 * caller still holds a pointer to that sibling.
 */
static void test_constraint_del_uses_identity(void)
{
	sepol_class_t *class = NULL;
	/*
	 * Fatal only here: nothing is allocated yet, so a longjmp leaks
	 * nothing. Everything after this point is non-fatal and exits
	 * through the single `out:` path, which owns the cleanup.
	 */
	CU_ASSERT_EQUAL_FATAL(sepol_class_create(handle, &class), 0);
	CU_ASSERT_EQUAL(sepol_class_set_name(handle, class, "testcls"), 0);

	/*
	 * `unowned` holds any constraint this test still owns: one that was
	 * created but whose sepol_class_add_constraint() has not (yet)
	 * succeeded. (`not_added`, which is deliberately never added, is
	 * tracked by its own variable and freed separately below.)
	 * Everything handed to the class is owned by the class and freed by
	 * sepol_class_free() below -- except c2a, which the class frees when
	 * it is deleted, hence the NULLing after each successful delete.
	 */
	sepol_constraint_t *unowned = NULL;
	sepol_constraint_t *c1 = NULL, *c2a = NULL, *c2b = NULL;
	sepol_constraint_t *not_added = NULL;
	const sepol_constraint_t **cons = NULL;
	uint32_t ncons = 0;

	/* c1 and c2b are distinct objects with identical content ("read") */
	if (sepol_constraint_create(handle, &c1) != 0) {
		CU_FAIL("sepol_constraint_create failed");
		goto out;
	}
	unowned = c1;
	CU_ASSERT_EQUAL(sepol_constraint_add_perm(handle, c1, "read"), 0);
	if (sepol_class_add_constraint(handle, class, c1) != 0) {
		CU_FAIL("sepol_class_add_constraint failed");
		goto out;
	}
	unowned = NULL;

	if (sepol_constraint_create(handle, &c2a) != 0) {
		CU_FAIL("sepol_constraint_create failed");
		goto out;
	}
	unowned = c2a;
	CU_ASSERT_EQUAL(sepol_constraint_add_perm(handle, c2a, "write"), 0);
	if (sepol_class_add_constraint(handle, class, c2a) != 0) {
		CU_FAIL("sepol_class_add_constraint failed");
		goto out;
	}
	unowned = NULL;

	if (sepol_constraint_create(handle, &c2b) != 0) {
		CU_FAIL("sepol_constraint_create failed");
		goto out;
	}
	unowned = c2b;
	CU_ASSERT_EQUAL(sepol_constraint_add_perm(handle, c2b, "write"), 0);
	if (sepol_class_add_constraint(handle, class, c2b) != 0) {
		CU_FAIL("sepol_class_add_constraint failed");
		goto out;
	}
	unowned = NULL;

	CU_ASSERT_EQUAL(
		sepol_class_get_constraints(handle, class, &cons, &ncons), 0);
	CU_ASSERT_EQUAL(ncons, 3);
	free(cons);
	cons = NULL;

	/* A freshly-created, never-added, but value-equal object must not
	 * be found (and must not delete anything) purely on content match.
	 */
	if (sepol_constraint_create(handle, &not_added) != 0) {
		CU_FAIL("sepol_constraint_create failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_constraint_add_perm(handle, not_added, "read"),
			0);
	CU_ASSERT_NOT_EQUAL(
		sepol_class_del_constraint(handle, class, not_added), 0);

	CU_ASSERT_EQUAL(
		sepol_class_get_constraints(handle, class, &cons, &ncons), 0);
	CU_ASSERT_EQUAL(ncons, 3);
	free(cons);
	cons = NULL;

	/* Deleting c2a (by identity) must remove exactly c2a, leaving its
	 * value-equal sibling c2b (and unrelated c1) untouched.
	 */
	if (sepol_class_del_constraint(handle, class, c2a) == 0)
		c2a = NULL; /* freed by the class */
	else
		CU_FAIL("sepol_class_del_constraint(c2a) failed");

	CU_ASSERT_EQUAL(
		sepol_class_get_constraints(handle, class, &cons, &ncons), 0);
	CU_ASSERT_EQUAL(ncons, 2);
	int seen_c1 = 0, seen_c2b = 0;
	for (uint32_t i = 0; cons && i < ncons; i++) {
		if (cons[i] == c1)
			seen_c1 = 1;
		else if (cons[i] == c2b)
			seen_c2b = 1;
	}
	CU_ASSERT_TRUE(seen_c1);
	CU_ASSERT_TRUE(seen_c2b);
	free(cons);
	cons = NULL;

	/* Delete the two remaining constraints (by identity) */
	CU_ASSERT_EQUAL(sepol_class_del_constraint(handle, class, c1), 0);
	CU_ASSERT_EQUAL(sepol_class_del_constraint(handle, class, c2b), 0);

	CU_ASSERT_EQUAL(
		sepol_class_get_constraints(handle, class, &cons, &ncons), 0);
	CU_ASSERT_EQUAL(ncons, 0);
	CU_ASSERT_PTR_NULL(cons);

out:
	free(cons);
	sepol_constraint_free(not_added);
	sepol_constraint_free(unowned);
	sepol_class_free(class);
}

static void test_constraint_clone_null_args(void)
{
	sepol_constraint_t *con = NULL, *con_clone = NULL;
	CU_ASSERT_EQUAL_FATAL(sepol_constraint_create(handle, &con), 0);
	CU_ASSERT(sepol_constraint_clone(handle, NULL, &con_clone) != 0);
	CU_ASSERT_PTR_NULL(con_clone);
	CU_ASSERT(sepol_constraint_clone(handle, con, NULL) != 0);
	sepol_constraint_free(con);

	sepol_constraint_expr_t *expr = NULL, *expr_clone = NULL;
	CU_ASSERT_EQUAL_FATAL(sepol_constraint_expr_create(handle, &expr), 0);
	CU_ASSERT(sepol_constraint_expr_clone(handle, NULL, &expr_clone) != 0);
	CU_ASSERT_PTR_NULL(expr_clone);
	CU_ASSERT(sepol_constraint_expr_clone(handle, expr, NULL) != 0);
	sepol_constraint_expr_free(expr);
}

static void test_type_modify_add_and_modify(void)
{
	sepol_policydb_t *p = NULL;
	sepol_type_key_t *key = NULL, *akey = NULL, *alkey = NULL;
	sepol_type_t *data = NULL, *adata = NULL, *adata2 = NULL,
		     *aldata = NULL;
	sepol_type_t *queried = NULL, *aqueried = NULL, *aqueried2 = NULL;
	const char **subtypes = NULL;
	uint32_t nsub = 0;

	/*
	 * Fatal only while nothing is allocated. From the create below on,
	 * every failure exits through `out:`, which frees whatever is live;
	 * a longjmp would instead leak the policydb and every record still
	 * held here, drowning the real failure in leak reports.
	 */
	CU_ASSERT_EQUAL_FATAL(sepol_policydb_create(&p), 0);
	/* sepol_type_modify only supports source-format (base/module)
	 * policydbs; a freshly created policydb defaults to POLICY_KERN. */
	p->p.policy_type = POLICY_BASE;

	/* Add a new regular type */
	if (sepol_type_key_create(handle, "member_t", &key) != 0) {
		CU_FAIL("sepol_type_key_create failed");
		goto out;
	}

	if (sepol_type_create(handle, &data) != 0) {
		CU_FAIL("sepol_type_create failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_type_set_name(handle, data, "member_t"), 0);
	CU_ASSERT_EQUAL(sepol_type_set_flavor(handle, data, SEPOL_TYPE_TYPE),
			0);
	CU_ASSERT_EQUAL(sepol_type_set_flag(handle, data,
					    SEPOL_TYPE_FLAGS_PERMISSIVE),
			0);

	if (sepol_type_modify(handle, p, key, data) != 0) {
		CU_FAIL("sepol_type_modify failed");
		goto out;
	}
	sepol_type_free(data);
	data = NULL;

	int exists = 0;
	CU_ASSERT_EQUAL(sepol_type_exists(handle, p, key, &exists), 0);
	CU_ASSERT_TRUE(exists);

	if (sepol_type_query(handle, p, key, &queried) != 0 || !queried) {
		CU_FAIL("sepol_type_query failed");
		goto out;
	}
	CU_ASSERT_STRING_EQUAL(sepol_type_get_name(queried), "member_t");
	CU_ASSERT_EQUAL(sepol_type_get_flavor(queried), SEPOL_TYPE_TYPE);
	CU_ASSERT_TRUE(
		sepol_type_has_flag(queried, SEPOL_TYPE_FLAGS_PERMISSIVE));
	sepol_type_free(queried);
	queried = NULL;
	sepol_type_key_free(key);
	key = NULL;

	/* Add an attribute with "member_t" as a member type */
	if (sepol_type_key_create(handle, "myattr_t", &akey) != 0) {
		CU_FAIL("sepol_type_key_create failed");
		goto out;
	}

	if (sepol_type_create(handle, &adata) != 0) {
		CU_FAIL("sepol_type_create failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_type_set_name(handle, adata, "myattr_t"), 0);
	CU_ASSERT_EQUAL(sepol_type_set_flavor(handle, adata, SEPOL_TYPE_ATTRIB),
			0);
	CU_ASSERT_EQUAL(sepol_type_add_subtype(handle, adata, "member_t"), 0);

	if (sepol_type_modify(handle, p, akey, adata) != 0) {
		CU_FAIL("sepol_type_modify failed");
		goto out;
	}
	sepol_type_free(adata);
	adata = NULL;

	if (sepol_type_query(handle, p, akey, &aqueried) != 0 || !aqueried) {
		CU_FAIL("sepol_type_query failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_type_get_flavor(aqueried), SEPOL_TYPE_ATTRIB);

	CU_ASSERT_EQUAL(
		sepol_type_get_subtypes(handle, aqueried, &subtypes, &nsub), 0);
	CU_ASSERT_EQUAL(nsub, 1);
	if (subtypes && nsub == 1)
		CU_ASSERT_STRING_EQUAL(subtypes[0], "member_t");
	free(subtypes);
	subtypes = NULL;
	sepol_type_free(aqueried);
	aqueried = NULL;

	/* Modifying the attribute replaces its membership entirely */
	if (sepol_type_create(handle, &adata2) != 0) {
		CU_FAIL("sepol_type_create failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_type_set_name(handle, adata2, "myattr_t"), 0);
	CU_ASSERT_EQUAL(
		sepol_type_set_flavor(handle, adata2, SEPOL_TYPE_ATTRIB), 0);

	if (sepol_type_modify(handle, p, akey, adata2) != 0) {
		CU_FAIL("sepol_type_modify failed");
		goto out;
	}
	sepol_type_free(adata2);
	adata2 = NULL;

	if (sepol_type_query(handle, p, akey, &aqueried2) != 0 || !aqueried2) {
		CU_FAIL("sepol_type_query failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_type_get_subtypes(handle, aqueried2, &subtypes,
						&nsub),
			0);
	CU_ASSERT_EQUAL(nsub, 0);
	CU_ASSERT_PTR_NULL(subtypes);
	sepol_type_free(aqueried2);
	aqueried2 = NULL;
	sepol_type_key_free(akey);
	akey = NULL;

	/* Aliases are not supported */
	if (sepol_type_key_create(handle, "alias_t", &alkey) != 0) {
		CU_FAIL("sepol_type_key_create failed");
		goto out;
	}
	if (sepol_type_create(handle, &aldata) != 0) {
		CU_FAIL("sepol_type_create failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_type_set_name(handle, aldata, "alias_t"), 0);
	CU_ASSERT_EQUAL(sepol_type_set_flavor(handle, aldata, SEPOL_TYPE_ALIAS),
			0);
	CU_ASSERT(sepol_type_modify(handle, p, alkey, aldata) != 0);

out:
	free(subtypes);
	sepol_type_free(aldata);
	sepol_type_free(aqueried2);
	sepol_type_free(adata2);
	sepol_type_free(aqueried);
	sepol_type_free(adata);
	sepol_type_free(queried);
	sepol_type_free(data);
	sepol_type_key_free(alkey);
	sepol_type_key_free(akey);
	sepol_type_key_free(key);
	sepol_policydb_free(p);
}

static void test_type_modify_registers_declared_survives_expand(void)
{
	sepol_policydb_t spdb;
	policydb_t expanded;
	sepol_type_t *type = NULL;
	sepol_type_key_t *key = NULL;
	scope_datum_t *scope;
	type_datum_t *tdatum;
	avrule_decl_t *decl;
	const char *tname = "api_added_t";
	uint32_t expect_decl = 1;
	char filename[PATH_MAX];
	int expanded_init = 0;

	memset(&spdb, 0, sizeof(spdb));
	/*
	 * Fatal only here: nothing is allocated yet. Everything after this
	 * point leaves `spdb.p` (and later `type`, `key` and `expanded`)
	 * live, so it exits through `out:` instead of longjmp-ing past the
	 * destroys.
	 */
	CU_ASSERT_EQUAL_FATAL(policydb_init(&spdb.p), 0);
	spdb.p.policy_type = POLICY_BASE;
	spdb.p.policyvers = MOD_POLICYDB_VERSION_MAX;
	spdb.p.mls = mls;

	CU_ASSERT(snprintf(filename, PATH_MAX, "policies/test-iter/%s%s",
			   "iter.conf", mls ? ".mls" : ".std") > 0);
	if (read_source_policy(&spdb.p, filename, "test-records") != 0) {
		CU_FAIL("read_source_policy failed");
		goto out;
	}

	if (spdb.p.global && spdb.p.global->branch_list)
		expect_decl = spdb.p.global->branch_list->decl_id;

	if (sepol_type_create(handle, &type) != 0) {
		CU_FAIL("sepol_type_create failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_type_set_name(handle, type, tname), 0);
	CU_ASSERT_EQUAL(sepol_type_set_flavor(handle, type, SEPOL_TYPE_TYPE),
			0);
	if (sepol_type_key_create(handle, tname, &key) != 0) {
		CU_FAIL("sepol_type_key_create failed");
		goto out;
	}
	if (sepol_type_modify(handle, &spdb, key, type) != 0) {
		CU_FAIL("sepol_type_modify failed");
		goto out;
	}

	scope = hashtab_search(spdb.p.scope[SYM_TYPES].table, tname);
	CU_ASSERT_PTR_NOT_NULL(scope);
	if (!scope)
		goto out;
	CU_ASSERT_EQUAL(scope->scope, SCOPE_DECL);
	CU_ASSERT_EQUAL(scope->decl_ids_len, 1);
	CU_ASSERT_EQUAL(scope->decl_ids[0], expect_decl);

	tdatum = hashtab_search(spdb.p.p_types.table, tname);
	CU_ASSERT_PTR_NOT_NULL(tdatum);
	if (!tdatum)
		goto out;

	decl = NULL;
	if (spdb.p.decl_val_to_struct && expect_decl >= 1)
		decl = spdb.p.decl_val_to_struct[expect_decl - 1];
	if (!decl && spdb.p.global && spdb.p.global->branch_list &&
	    spdb.p.global->branch_list->decl_id == expect_decl)
		decl = spdb.p.global->branch_list;
	CU_ASSERT_PTR_NOT_NULL(decl);
	if (!decl)
		goto out;
	CU_ASSERT_TRUE(ebitmap_get_bit(&decl->declared.scope[SYM_TYPES],
				       tdatum->s.value - 1));

	if (policydb_init(&expanded) != 0) {
		CU_FAIL("policydb_init failed");
		goto out;
	}
	expanded_init = 1;
	if (link_modules(NULL, &spdb.p, NULL, 0, 0) != 0) {
		CU_FAIL("link_modules failed");
		goto out;
	}
	if (expand_module(NULL, &spdb.p, &expanded, 0, 0) != 0) {
		CU_FAIL("expand_module failed");
		goto out;
	}
	CU_ASSERT_PTR_NOT_NULL(hashtab_search(expanded.p_types.table, tname));

out:
	if (expanded_init)
		policydb_destroy(&expanded);
	policydb_destroy(&spdb.p);
	sepol_type_key_free(key);
	sepol_type_free(type);
}

static void test_type_modify_rejects_kernel_maps(void)
{
	/* `policy` has already been through expand_module(), which builds
	 * the kernel-format attr_type_map/type_attr_map cross-reference
	 * tables; sepol_type_modify must refuse to mutate it. */
	sepol_type_key_t *key;
	CU_ASSERT_EQUAL_FATAL(sepol_type_key_create(handle, "some_new_t", &key),
			      0);

	/* Non-fatal: `key` is live and freed below. */
	sepol_type_t *data = NULL;
	if (sepol_type_create(handle, &data) != 0) {
		CU_FAIL("sepol_type_create failed");
		sepol_type_key_free(key);
		return;
	}
	CU_ASSERT_EQUAL(sepol_type_set_name(handle, data, "some_new_t"), 0);
	CU_ASSERT_EQUAL(sepol_type_set_flavor(handle, data, SEPOL_TYPE_TYPE),
			0);

	CU_ASSERT(sepol_type_modify(handle, policy, key, data) != 0);

	sepol_type_free(data);
	sepol_type_key_free(key);
}

static int context_check(const char *user, const char *role, const char *type,
			 const char *mls_level)
{
	sepol_context_t *con = NULL;
	int ret;

	/*
	 * Non-fatal even though nothing is allocated *here*: this helper is
	 * called from tests that still own a user record, a key and a
	 * roles array, so a longjmp out of it would skip their cleanup.
	 */
	if (sepol_context_create(handle, &con) != 0) {
		CU_FAIL("sepol_context_create failed");
		return -1;
	}
	CU_ASSERT_EQUAL(sepol_context_set_user(handle, con, user), 0);
	CU_ASSERT_EQUAL(sepol_context_set_role(handle, con, role), 0);
	CU_ASSERT_EQUAL(sepol_context_set_type(handle, con, type), 0);
	if (mls_level)
		CU_ASSERT_EQUAL(sepol_context_set_mls(handle, con, mls_level),
				0);

	ret = sepol_context_check(handle, policy, con);
	sepol_context_free(con);
	return ret;
}

static void test_user_modify_preserves_existing_on_validation_failure(void)
{
	sepol_user_key_t *key = NULL;
	sepol_user_t *orig = NULL, *broken = NULL, *after = NULL;
	const char **orig_roles = NULL, **after_roles = NULL;
	unsigned int orig_num_roles = 0, after_num_roles = 0;

	/*
	 * Fatal only here: nothing is allocated yet. Everything after this
	 * exits through `out:`, which frees the key, the two queried user
	 * records and both roles arrays.
	 */
	CU_ASSERT_EQUAL_FATAL(sepol_user_key_create(handle, "USER1", &key), 0);

	if (sepol_user_query(handle, policy, key, &orig) != 0 || !orig) {
		CU_FAIL("sepol_user_query(USER1) failed");
		goto out;
	}

	if (sepol_user_get_roles(handle, orig, &orig_roles, &orig_num_roles) !=
	    0) {
		CU_FAIL("sepol_user_get_roles failed");
		goto out;
	}
	CU_ASSERT_EQUAL(orig_num_roles, 1);

	if (sepol_user_clone(handle, orig, &broken) != 0) {
		CU_FAIL("sepol_user_clone failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_user_add_role(handle, broken, "NO_SUCH_ROLE"), 0);

	/* Modification must fail, and -- unlike the pre-fix behavior, which
	 * destroyed/reinitialized the user_datum before validating role
	 * names -- must leave the existing user completely untouched. */
	CU_ASSERT(sepol_user_modify(handle, policy, key, broken) != 0);
	sepol_user_free(broken);
	broken = NULL;

	if (sepol_user_query(handle, policy, key, &after) != 0 || !after) {
		CU_FAIL("sepol_user_query(USER1) failed");
		goto out;
	}

	if (sepol_user_get_roles(handle, after, &after_roles,
				 &after_num_roles) != 0) {
		CU_FAIL("sepol_user_get_roles failed");
		goto out;
	}
	CU_ASSERT_EQUAL(after_num_roles, orig_num_roles);
	if (after_num_roles == orig_num_roles && orig_num_roles > 0)
		CU_ASSERT_STRING_EQUAL(after_roles[0], orig_roles[0]);

	const char *orig_mlslevel = sepol_user_get_mlslevel(orig);
	const char *after_mlslevel = sepol_user_get_mlslevel(after);
	if (orig_mlslevel) {
		CU_ASSERT_STRING_EQUAL(after_mlslevel, orig_mlslevel);
	} else {
		CU_ASSERT_PTR_NULL(after_mlslevel);
	}

	/* USER1's role cache must still validate exactly as before. */
	CU_ASSERT_EQUAL(context_check("USER1", "ROLE1", "TYPE1", orig_mlslevel),
			0);

out:
	free(orig_roles);
	free(after_roles);
	sepol_user_free(broken);
	sepol_user_free(orig);
	sepol_user_free(after);
	sepol_user_key_free(key);
}

static void test_user_modify_rebuilds_role_cache(void)
{
	sepol_user_key_t *key = NULL;
	sepol_user_t *orig = NULL, *modified = NULL;
	const char *mls_level = NULL;
	int applied = 0;

	/* Fatal only here: nothing is allocated yet. */
	CU_ASSERT_EQUAL_FATAL(sepol_user_key_create(handle, "USER1", &key), 0);

	if (sepol_user_query(handle, policy, key, &orig) != 0 || !orig) {
		CU_FAIL("sepol_user_query(USER1) failed");
		goto out;
	}

	mls_level = sepol_user_get_mlslevel(orig);

	/* Baseline: USER1 is only authorized for ROLE1/TYPE1 before the
	 * modify below. */
	CU_ASSERT_EQUAL(context_check("USER1", "ROLE1", "TYPE1", mls_level), 0);
	CU_ASSERT(context_check("USER1", "ROLE2", "TYPE2", mls_level) != 0);

	if (sepol_user_clone(handle, orig, &modified) != 0) {
		CU_FAIL("sepol_user_clone failed");
		goto out;
	}

	const char *new_roles[] = { "ROLE2" };
	CU_ASSERT_EQUAL(sepol_user_set_roles(handle, modified, new_roles, 1),
			0);

	if (sepol_user_modify(handle, policy, key, modified) != 0) {
		CU_FAIL("sepol_user_modify failed");
		goto out;
	}
	applied = 1;
	sepol_user_free(modified);
	modified = NULL;

	/*
	 * After modifying an *existing* user, the expanded role cache used
	 * by sepol_context_check()/context_is_valid() must reflect the new
	 * role set -- not the empty cache left behind by
	 * user_datum_init(), and not the stale pre-modify cache.
	 */
	CU_ASSERT_EQUAL(context_check("USER1", "ROLE2", "TYPE2", mls_level), 0);
	CU_ASSERT(context_check("USER1", "ROLE1", "TYPE1", mls_level) != 0);

out:
	/*
	 * Restore USER1 to its original role set: this suite's `policy`
	 * fixture is shared across all tests in this file. This runs on
	 * every exit path, and non-fatally -- a FATAL assert on the
	 * *restore* would longjmp past the frees below and leave USER1
	 * permanently pointing at ROLE2, so every later test touching USER1
	 * would fail with an unrelated symptom that masks the real
	 * regression this test just caught.
	 */
	if (applied) {
		CU_ASSERT_EQUAL(sepol_user_modify(handle, policy, key, orig),
				0);
		CU_ASSERT_EQUAL(
			context_check("USER1", "ROLE1", "TYPE1", mls_level), 0);
	}

	sepol_user_free(modified);
	sepol_user_free(orig);
	sepol_user_key_free(key);
}

static void test_user_clone_unnamed(void)
{
	sepol_user_t *user;
	CU_ASSERT_EQUAL_FATAL(sepol_user_create(handle, &user), 0);

	/* A freshly created user has no name yet; cloning it must fail
	 * cleanly instead of calling strdup(NULL). */
	sepol_user_t *cloned = NULL;
	CU_ASSERT(sepol_user_clone(handle, user, &cloned) != 0);
	CU_ASSERT_PTR_NULL(cloned);

	sepol_user_free(user);
}

static void test_bool_clone_unnamed(void)
{
	sepol_bool_t *boolean;
	CU_ASSERT_EQUAL_FATAL(sepol_bool_create(handle, &boolean), 0);

	/* A freshly created boolean has no name yet; cloning it must fail
	 * cleanly instead of calling strdup(NULL). */
	sepol_bool_t *cloned = NULL;
	CU_ASSERT(sepol_bool_clone(handle, boolean, &cloned) != 0);
	CU_ASSERT_PTR_NULL(cloned);

	sepol_bool_free(boolean);
}

static void test_class_exists_query_key_compare(void)
{
	sepol_class_key_t *key = NULL, *extracted = NULL, *missing_key = NULL;
	sepol_class_t *queried = NULL, *clone = NULL, *missing_queried = NULL;

	/* Fatal only here: nothing is allocated yet. */
	CU_ASSERT_EQUAL_FATAL(sepol_class_key_create(handle, "CLASS1", &key),
			      0);

	const char *keyname = NULL;
	sepol_class_key_unpack(key, &keyname);
	CU_ASSERT_STRING_EQUAL(keyname, "CLASS1");

	int exists = 0;
	CU_ASSERT_EQUAL(sepol_class_exists(handle, policy, key, &exists), 0);
	CU_ASSERT_TRUE(exists);

	if (sepol_class_query(handle, policy, key, &queried) != 0 || !queried) {
		CU_FAIL("sepol_class_query(CLASS1) failed");
		goto out;
	}
	CU_ASSERT_STRING_EQUAL(sepol_class_get_name(queried), "CLASS1");
	CU_ASSERT_EQUAL(sepol_class_compare(queried, key), 0);

	if (sepol_class_key_extract(handle, queried, &extracted) != 0) {
		CU_FAIL("sepol_class_key_extract failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_class_compare(queried, extracted), 0);
	sepol_class_key_free(extracted);
	extracted = NULL;

	if (sepol_class_clone(handle, queried, &clone) != 0) {
		CU_FAIL("sepol_class_clone failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_class_compare2(queried, clone), 0);
	sepol_class_free(clone);
	clone = NULL;

	/* A non-existent key must report exists=0 and query=>NULL, not an
	 * error, and must not compare equal to CLASS1. */
	if (sepol_class_key_create(handle, "NO_SUCH_CLASS", &missing_key) !=
	    0) {
		CU_FAIL("sepol_class_key_create failed");
		goto out;
	}

	exists = 1;
	CU_ASSERT_EQUAL(
		sepol_class_exists(handle, policy, missing_key, &exists), 0);
	CU_ASSERT_FALSE(exists);

	missing_queried = (void *)0xdeadbeef;
	CU_ASSERT_EQUAL(sepol_class_query(handle, policy, missing_key,
					  &missing_queried),
			0);
	CU_ASSERT_PTR_NULL(missing_queried);
	if (missing_queried == (void *)0xdeadbeef)
		missing_queried = NULL;

	CU_ASSERT(sepol_class_compare(queried, missing_key) != 0);

out:
	sepol_class_free(missing_queried);
	sepol_class_free(clone);
	sepol_class_key_free(extracted);
	sepol_class_key_free(missing_key);
	sepol_class_key_free(key);
	sepol_class_free(queried);
}

static void test_class_query_by_value_and_value_to_name(void)
{
	uint32_t value = class_value("CLASS1");

	const char *name = NULL;
	CU_ASSERT_EQUAL(sepol_class_value_to_name(handle, policy, value, &name),
			0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(name);
	CU_ASSERT_STRING_EQUAL(name, "CLASS1");

	sepol_class_t *queried = NULL;
	CU_ASSERT_EQUAL(
		sepol_class_query_by_value(handle, policy, value, &queried), 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(queried);
	CU_ASSERT_STRING_EQUAL(sepol_class_get_name(queried), "CLASS1");
	sepol_class_free(queried);

	/* Out-of-range values: value_to_name is an error; query_by_value
	 * succeeds and reports "not found" via a NULL response. */
	name = (void *)0xdeadbeef;
	CU_ASSERT_NOT_EQUAL(sepol_class_value_to_name(handle, policy, 0, &name),
			    0);
	CU_ASSERT_PTR_NULL(name);
	name = (void *)0xdeadbeef;
	CU_ASSERT_NOT_EQUAL(sepol_class_value_to_name(handle, policy,
						      UINT32_MAX, &name),
			    0);
	CU_ASSERT_PTR_NULL(name);

	queried = (void *)0xdeadbeef;
	CU_ASSERT_EQUAL(sepol_class_query_by_value(handle, policy, 0, &queried),
			0);
	CU_ASSERT_PTR_NULL(queried);
	queried = (void *)0xdeadbeef;
	CU_ASSERT_EQUAL(sepol_class_query_by_value(handle, policy, UINT32_MAX,
						   &queried),
			0);
	CU_ASSERT_PTR_NULL(queried);

	/* NULL-argument handling */
	CU_ASSERT_NOT_EQUAL(
		sepol_class_value_to_name(handle, NULL, value, &name), 0);
	CU_ASSERT_NOT_EQUAL(
		sepol_class_value_to_name(handle, policy, value, NULL), 0);
	/* Re-arm the sentinel so the NULL check below is load-bearing. */
	queried = (void *)0xdeadbeef;
	CU_ASSERT_NOT_EQUAL(
		sepol_class_query_by_value(handle, NULL, value, &queried), 0);
	CU_ASSERT_PTR_NULL(queried);
	CU_ASSERT_NOT_EQUAL(
		sepol_class_query_by_value(handle, policy, value, NULL), 0);
}

static void test_class_set_default_roundtrip(void)
{
	sepol_class_t *cls;
	CU_ASSERT_EQUAL_FATAL(sepol_class_create(handle, &cls), 0);
	CU_ASSERT_EQUAL(sepol_class_set_name(handle, cls, "testclass"), 0);

	/* Freshly created class defaults to all-zero defaults. */
	CU_ASSERT_EQUAL(sepol_class_get_default_user(cls), 0);
	CU_ASSERT_EQUAL(sepol_class_get_default_role(cls), 0);
	CU_ASSERT_EQUAL(sepol_class_get_default_type(cls), 0);
	CU_ASSERT_EQUAL(sepol_class_get_default_range(cls), 0);

	CU_ASSERT_EQUAL(sepol_class_set_default_user(
				handle, cls, SEPOL_CLASS_DEFAULT_SOURCE),
			0);
	CU_ASSERT_EQUAL(sepol_class_get_default_user(cls),
			SEPOL_CLASS_DEFAULT_SOURCE);

	CU_ASSERT_EQUAL(sepol_class_set_default_role(
				handle, cls, SEPOL_CLASS_DEFAULT_TARGET),
			0);
	CU_ASSERT_EQUAL(sepol_class_get_default_role(cls),
			SEPOL_CLASS_DEFAULT_TARGET);

	CU_ASSERT_EQUAL(sepol_class_set_default_type(
				handle, cls, SEPOL_CLASS_DEFAULT_SOURCE),
			0);
	CU_ASSERT_EQUAL(sepol_class_get_default_type(cls),
			SEPOL_CLASS_DEFAULT_SOURCE);

	CU_ASSERT_EQUAL(sepol_class_set_default_range(
				handle, cls,
				SEPOL_CLASS_DEFAULT_SOURCE_LOW_HIGH),
			0);
	CU_ASSERT_EQUAL(sepol_class_get_default_range(cls),
			SEPOL_CLASS_DEFAULT_SOURCE_LOW_HIGH);

	sepol_class_free(cls);
}

static void test_class_has_perm_and_del_perm(void)
{
	sepol_class_t *cls;
	CU_ASSERT_EQUAL_FATAL(sepol_class_create(handle, &cls), 0);
	CU_ASSERT_EQUAL(sepol_class_set_name(handle, cls, "testclass"), 0);

	CU_ASSERT_FALSE(sepol_class_has_perm(cls, "read"));
	CU_ASSERT_EQUAL(sepol_class_add_perm(handle, cls, "read"), 0);
	CU_ASSERT_EQUAL(sepol_class_add_perm(handle, cls, "write"), 0);
	CU_ASSERT_TRUE(sepol_class_has_perm(cls, "read"));
	CU_ASSERT_TRUE(sepol_class_has_perm(cls, "write"));
	CU_ASSERT_FALSE(sepol_class_has_perm(cls, "execute"));

	CU_ASSERT_EQUAL(sepol_class_del_perm(handle, cls, "read"), 0);
	CU_ASSERT_FALSE(sepol_class_has_perm(cls, "read"));
	CU_ASSERT_TRUE(sepol_class_has_perm(cls, "write"));

	/* Non-fatal, and the out-parameters are pre-initialised: `cls` is
	 * live, and a failed accessor leaves them untouched. */
	const char **perms = NULL;
	uint32_t nperms = 0;
	CU_ASSERT_EQUAL(sepol_class_get_perms(handle, cls, &perms, &nperms), 0);
	CU_ASSERT_EQUAL(nperms, 1);
	if (perms && nperms == 1)
		CU_ASSERT_STRING_EQUAL(perms[0], "write");
	free(perms);

	sepol_class_free(cls);
}

static void test_class_validatetrans_roundtrip(void)
{
	sepol_class_t *cls;
	CU_ASSERT_EQUAL_FATAL(sepol_class_create(handle, &cls), 0);
	CU_ASSERT_EQUAL(sepol_class_set_name(handle, cls, "testclass"), 0);

	/*
	 * Non-fatal from here on: `cls` is live and freed at the bottom.
	 * The sentinel keeps the CU_ASSERT_PTR_NULL load-bearing -- the
	 * accessor is required to overwrite it, and the empty case has
	 * nothing to free, so the sentinel can never reach free().
	 */
	const sepol_constraint_t **vtrans =
		(const sepol_constraint_t **)(uintptr_t)0xdeadbeef;
	uint32_t nvtrans = 1;
	CU_ASSERT_EQUAL(sepol_class_get_validatetrans(handle, cls, &vtrans,
						      &nvtrans),
			0);
	CU_ASSERT_EQUAL(nvtrans, 0);
	CU_ASSERT_PTR_NULL(vtrans);

	sepol_constraint_t *vt = NULL;
	if (sepol_constraint_create(handle, &vt) != 0) {
		CU_FAIL("sepol_constraint_create failed");
		sepol_class_free(cls);
		return;
	}
	CU_ASSERT_EQUAL(sepol_constraint_add_perm(handle, vt, "transition"), 0);
	/* Takes ownership of `vt` on success; on failure the test still owns
	 * it, and sepol_class_free() below would not cover it. */
	if (sepol_class_add_validatetrans(handle, cls, vt) != 0) {
		CU_FAIL("sepol_class_add_validatetrans failed");
		sepol_constraint_free(vt);
		sepol_class_free(cls);
		return;
	}

	vtrans = NULL;
	nvtrans = 0;
	CU_ASSERT_EQUAL(sepol_class_get_validatetrans(handle, cls, &vtrans,
						      &nvtrans),
			0);
	CU_ASSERT_EQUAL(nvtrans, 1);
	CU_ASSERT_PTR_NOT_NULL(vtrans);
	if (vtrans && nvtrans == 1)
		CU_ASSERT_TRUE(
			sepol_constraint_has_perm(vtrans[0], "transition"));
	free(vtrans);

	/*
	 * Like sepol_class_add_constraint()/del_constraint(), add_validatetrans()
	 * takes ownership of `vt` and del_validatetrans() matches by pointer
	 * identity and frees the internally-stored object itself -- `vt` must
	 * not be freed again here.
	 */
	CU_ASSERT_EQUAL(sepol_class_del_validatetrans(handle, cls, vt), 0);
	vtrans = (const sepol_constraint_t **)(uintptr_t)0xdeadbeef;
	nvtrans = 1;
	CU_ASSERT_EQUAL(sepol_class_get_validatetrans(handle, cls, &vtrans,
						      &nvtrans),
			0);
	CU_ASSERT_EQUAL(nvtrans, 0);
	CU_ASSERT_PTR_NULL(vtrans);

	sepol_class_free(cls);
}

static void test_constraint_get_perms_del_perm_remove_expr(void)
{
	sepol_constraint_t *con;
	CU_ASSERT_EQUAL_FATAL(sepol_constraint_create(handle, &con), 0);

	CU_ASSERT_EQUAL(sepol_constraint_add_perm(handle, con, "read"), 0);
	CU_ASSERT_EQUAL(sepol_constraint_add_perm(handle, con, "write"), 0);

	/*
	 * Non-fatal from here on, with every out-parameter pre-initialised:
	 * `con` is live until the free at the bottom, and a failed accessor
	 * leaves its out-parameters untouched.
	 */
	const char **perms = NULL;
	uint32_t nperms = 0;
	CU_ASSERT_EQUAL(
		sepol_constraint_get_perms(handle, con, &perms, &nperms), 0);
	CU_ASSERT_EQUAL(nperms, 2);
	free(perms);

	CU_ASSERT_EQUAL(sepol_constraint_del_perm(handle, con, "read"), 0);
	CU_ASSERT_FALSE(sepol_constraint_has_perm(con, "read"));
	CU_ASSERT_TRUE(sepol_constraint_has_perm(con, "write"));

	perms = NULL;
	nperms = 0;
	CU_ASSERT_EQUAL(
		sepol_constraint_get_perms(handle, con, &perms, &nperms), 0);
	CU_ASSERT_EQUAL(nperms, 1);
	free(perms);

	sepol_constraint_expr_t *e0 = NULL, *e1 = NULL;
	if (sepol_constraint_expr_create(handle, &e0) != 0) {
		CU_FAIL("sepol_constraint_expr_create failed");
		sepol_constraint_free(con);
		return;
	}
	CU_ASSERT_EQUAL(sepol_constraint_expr_set_type(handle, e0,
						       SEPOL_CEXPR_TYPE_ATTR),
			0);
	if (sepol_constraint_expr_create(handle, &e1) != 0) {
		CU_FAIL("sepol_constraint_expr_create failed");
		sepol_constraint_expr_free(e0);
		sepol_constraint_free(con);
		return;
	}
	CU_ASSERT_EQUAL(sepol_constraint_expr_set_type(handle, e1,
						       SEPOL_CEXPR_TYPE_NOT),
			0);
	/* Each insert transfers ownership on success only. */
	if (sepol_constraint_insert_expr(handle, con, 0, e0) != 0) {
		CU_FAIL("sepol_constraint_insert_expr failed");
		sepol_constraint_expr_free(e0);
		sepol_constraint_expr_free(e1);
		sepol_constraint_free(con);
		return;
	}
	if (sepol_constraint_insert_expr(handle, con, 1, e1) != 0) {
		CU_FAIL("sepol_constraint_insert_expr failed");
		sepol_constraint_expr_free(e1);
		sepol_constraint_free(con);
		return;
	}

	const sepol_constraint_expr_t **exprs = NULL;
	uint32_t nexprs = 0;
	CU_ASSERT_EQUAL(
		sepol_constraint_get_exprs(handle, con, &exprs, &nexprs), 0);
	CU_ASSERT_EQUAL(nexprs, 2);
	free(exprs);

	/* Removing index 0 must shift the remaining expr down, not leave a
	 * gap or remove the wrong one. */
	CU_ASSERT_EQUAL(sepol_constraint_remove_expr(handle, con, 0), 0);
	exprs = NULL;
	nexprs = 0;
	CU_ASSERT_EQUAL(
		sepol_constraint_get_exprs(handle, con, &exprs, &nexprs), 0);
	CU_ASSERT_EQUAL(nexprs, 1);
	if (exprs && nexprs == 1)
		CU_ASSERT_EQUAL(sepol_constraint_expr_get_type(exprs[0]),
				SEPOL_CEXPR_TYPE_NOT);
	free(exprs);

	/* Out-of-range index must fail without side effects. */
	CU_ASSERT(sepol_constraint_remove_expr(handle, con, 5) != 0);
	exprs = NULL;
	nexprs = 0;
	CU_ASSERT_EQUAL(
		sepol_constraint_get_exprs(handle, con, &exprs, &nexprs), 0);
	CU_ASSERT_EQUAL(nexprs, 1);
	free(exprs);

	sepol_constraint_free(con);
}

static void test_constraint_expr_names_and_attr_accessors(void)
{
	sepol_constraint_expr_t *expr;
	CU_ASSERT_EQUAL_FATAL(sepol_constraint_expr_create(handle, &expr), 0);
	CU_ASSERT_EQUAL(sepol_constraint_expr_set_type(handle, expr,
						       SEPOL_CEXPR_TYPE_NAMES),
			0);
	CU_ASSERT_EQUAL(sepol_constraint_expr_set_op(handle, expr,
						     SEPOL_CEXPR_OP_EQ),
			0);
	CU_ASSERT_EQUAL(sepol_constraint_expr_get_op(expr), SEPOL_CEXPR_OP_EQ);

	CU_ASSERT_FALSE(sepol_constraint_expr_has_name(expr, "TYPE1"));
	CU_ASSERT_EQUAL(sepol_constraint_expr_add_name(handle, expr, "TYPE1"),
			0);
	CU_ASSERT_EQUAL(sepol_constraint_expr_add_name(handle, expr, "TYPE2"),
			0);
	CU_ASSERT_TRUE(sepol_constraint_expr_has_name(expr, "TYPE1"));
	CU_ASSERT_TRUE(sepol_constraint_expr_has_name(expr, "TYPE2"));
	CU_ASSERT_FALSE(sepol_constraint_expr_has_name(expr, "TYPE3"));

	/* Non-fatal: `expr` is live and freed at the bottom. */
	const char **names = NULL;
	uint32_t nnames = 0;
	CU_ASSERT_EQUAL(sepol_constraint_expr_get_names(handle, expr, &names,
							&nnames),
			0);
	CU_ASSERT_EQUAL(nnames, 2);
	free(names);

	CU_ASSERT_EQUAL(sepol_constraint_expr_del_name(handle, expr, "TYPE1"),
			0);
	CU_ASSERT_FALSE(sepol_constraint_expr_has_name(expr, "TYPE1"));
	CU_ASSERT_TRUE(sepol_constraint_expr_has_name(expr, "TYPE2"));

	/* Attribute bitmask accessors */
	CU_ASSERT_EQUAL(sepol_constraint_expr_set_attr(handle, expr,
						       SEPOL_CEXPR_ATTR_TYPE),
			0);
	CU_ASSERT_EQUAL(sepol_constraint_expr_set_attr(handle, expr,
						       SEPOL_CEXPR_ATTR_TARGET),
			0);
	CU_ASSERT_TRUE(
		sepol_constraint_expr_has_attr(expr, SEPOL_CEXPR_ATTR_TYPE));
	CU_ASSERT_TRUE(
		sepol_constraint_expr_has_attr(expr, SEPOL_CEXPR_ATTR_TARGET));

	CU_ASSERT_EQUAL(sepol_constraint_expr_unset_attr(
				handle, expr, SEPOL_CEXPR_ATTR_TARGET),
			0);
	CU_ASSERT_TRUE(
		sepol_constraint_expr_has_attr(expr, SEPOL_CEXPR_ATTR_TYPE));
	CU_ASSERT_FALSE(
		sepol_constraint_expr_has_attr(expr, SEPOL_CEXPR_ATTR_TARGET));

	CU_ASSERT_EQUAL(sepol_constraint_expr_clear_attr(handle, expr), 0);
	CU_ASSERT_FALSE(
		sepol_constraint_expr_has_attr(expr, SEPOL_CEXPR_ATTR_TYPE));

	sepol_constraint_expr_free(expr);
}

static void test_role_exists_query_key_compare(void)
{
	sepol_role_key_t *key = NULL, *extracted = NULL, *missing_key = NULL;
	sepol_role_t *queried = NULL, *clone = NULL, *missing_queried = NULL;

	/* Fatal only here: nothing is allocated yet. */
	CU_ASSERT_EQUAL_FATAL(sepol_role_key_create(handle, "ROLE1", &key), 0);

	const char *keyname = NULL;
	sepol_role_key_unpack(key, &keyname);
	CU_ASSERT_STRING_EQUAL(keyname, "ROLE1");

	int exists = 0;
	CU_ASSERT_EQUAL(sepol_role_exists(handle, policy, key, &exists), 0);
	CU_ASSERT_TRUE(exists);

	if (sepol_role_query(handle, policy, key, &queried) != 0 || !queried) {
		CU_FAIL("sepol_role_query(ROLE1) failed");
		goto out;
	}
	CU_ASSERT_STRING_EQUAL(sepol_role_get_name(queried), "ROLE1");
	CU_ASSERT_EQUAL(sepol_role_compare(queried, key), 0);

	if (sepol_role_key_extract(handle, queried, &extracted) != 0) {
		CU_FAIL("sepol_role_key_extract failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_role_compare(queried, extracted), 0);
	sepol_role_key_free(extracted);
	extracted = NULL;

	if (sepol_role_clone(handle, queried, &clone) != 0) {
		CU_FAIL("sepol_role_clone failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_role_compare2(queried, clone), 0);
	sepol_role_free(clone);
	clone = NULL;

	if (sepol_role_key_create(handle, "NO_SUCH_ROLE", &missing_key) != 0) {
		CU_FAIL("sepol_role_key_create failed");
		goto out;
	}

	exists = 1;
	CU_ASSERT_EQUAL(sepol_role_exists(handle, policy, missing_key, &exists),
			0);
	CU_ASSERT_FALSE(exists);

	missing_queried = (void *)0xdeadbeef;
	CU_ASSERT_EQUAL(sepol_role_query(handle, policy, missing_key,
					 &missing_queried),
			0);
	CU_ASSERT_PTR_NULL(missing_queried);
	if (missing_queried == (void *)0xdeadbeef)
		missing_queried = NULL;

	CU_ASSERT(sepol_role_compare(queried, missing_key) != 0);

out:
	sepol_role_free(missing_queried);
	sepol_role_free(clone);
	sepol_role_key_free(extracted);
	sepol_role_key_free(missing_key);
	sepol_role_key_free(key);
	sepol_role_free(queried);
}

static void test_role_query_by_value_and_value_to_name(void)
{
	uint32_t value = role_value("ROLE1");

	const char *name = NULL;
	CU_ASSERT_EQUAL(sepol_role_value_to_name(handle, policy, value, &name),
			0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(name);
	CU_ASSERT_STRING_EQUAL(name, "ROLE1");

	sepol_role_t *queried = NULL;
	CU_ASSERT_EQUAL(
		sepol_role_query_by_value(handle, policy, value, &queried), 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(queried);
	CU_ASSERT_STRING_EQUAL(sepol_role_get_name(queried), "ROLE1");
	sepol_role_free(queried);

	/* Out-of-range values: value_to_name is an error; query_by_value
	 * succeeds and reports "not found" via a NULL response. */
	name = (void *)0xdeadbeef;
	CU_ASSERT_NOT_EQUAL(sepol_role_value_to_name(handle, policy, 0, &name),
			    0);
	CU_ASSERT_PTR_NULL(name);
	name = (void *)0xdeadbeef;
	CU_ASSERT_NOT_EQUAL(
		sepol_role_value_to_name(handle, policy, UINT32_MAX, &name), 0);
	CU_ASSERT_PTR_NULL(name);

	queried = (void *)0xdeadbeef;
	CU_ASSERT_EQUAL(sepol_role_query_by_value(handle, policy, 0, &queried),
			0);
	CU_ASSERT_PTR_NULL(queried);
	queried = (void *)0xdeadbeef;
	CU_ASSERT_EQUAL(sepol_role_query_by_value(handle, policy, UINT32_MAX,
						  &queried),
			0);
	CU_ASSERT_PTR_NULL(queried);

	/* NULL-argument handling */
	CU_ASSERT_NOT_EQUAL(
		sepol_role_value_to_name(handle, NULL, value, &name), 0);
	CU_ASSERT_NOT_EQUAL(
		sepol_role_value_to_name(handle, policy, value, NULL), 0);
	/* Re-arm the sentinel so the NULL check below is load-bearing. */
	queried = (void *)0xdeadbeef;
	CU_ASSERT_NOT_EQUAL(
		sepol_role_query_by_value(handle, NULL, value, &queried), 0);
	CU_ASSERT_PTR_NULL(queried);
	CU_ASSERT_NOT_EQUAL(
		sepol_role_query_by_value(handle, policy, value, NULL), 0);
}

static void test_role_type_membership(void)
{
	sepol_role_t *role;
	CU_ASSERT_EQUAL_FATAL(sepol_role_create(handle, &role), 0);
	CU_ASSERT_EQUAL(sepol_role_set_name(handle, role, "testrole"), 0);

	CU_ASSERT_FALSE(sepol_role_has_type(role, "type_a"));
	CU_ASSERT_EQUAL(sepol_role_add_type(handle, role, "type_a"), 0);
	CU_ASSERT_EQUAL(sepol_role_add_type(handle, role, "type_b"), 0);
	CU_ASSERT_TRUE(sepol_role_has_type(role, "type_a"));
	CU_ASSERT_TRUE(sepol_role_has_type(role, "type_b"));

	/* Non-fatal, out-parameters pre-initialised: `role` is live. */
	const char **types = NULL;
	uint32_t ntypes = 0;
	CU_ASSERT_EQUAL(sepol_role_get_types(handle, role, &types, &ntypes), 0);
	CU_ASSERT_EQUAL(ntypes, 2);
	free(types);

	CU_ASSERT_EQUAL(sepol_role_del_type(handle, role, "type_a"), 0);
	CU_ASSERT_FALSE(sepol_role_has_type(role, "type_a"));
	CU_ASSERT_TRUE(sepol_role_has_type(role, "type_b"));

	types = NULL;
	ntypes = 0;
	CU_ASSERT_EQUAL(sepol_role_get_types(handle, role, &types, &ntypes), 0);
	CU_ASSERT_EQUAL(ntypes, 1);
	if (types && ntypes == 1)
		CU_ASSERT_STRING_EQUAL(types[0], "type_b");
	free(types);

	sepol_role_free(role);
}

static void test_role_bounds_and_flavor(void)
{
	sepol_role_t *role;
	CU_ASSERT_EQUAL_FATAL(sepol_role_create(handle, &role), 0);
	CU_ASSERT_EQUAL(sepol_role_set_name(handle, role, "testrole"), 0);

	CU_ASSERT_PTR_NULL(sepol_role_get_bounds(role));
	CU_ASSERT_EQUAL(sepol_role_set_bounds(handle, role, "parent_role"), 0);
	CU_ASSERT_STRING_EQUAL(sepol_role_get_bounds(role), "parent_role");
	CU_ASSERT_EQUAL(sepol_role_set_bounds(handle, role, NULL), 0);
	CU_ASSERT_PTR_NULL(sepol_role_get_bounds(role));

	CU_ASSERT_EQUAL(sepol_role_get_flavor(role), SEPOL_ROLE_ROLE);
	CU_ASSERT_EQUAL(sepol_role_set_flavor(handle, role, SEPOL_ROLE_ATTRIB),
			0);
	CU_ASSERT_EQUAL(sepol_role_get_flavor(role), SEPOL_ROLE_ATTRIB);

	sepol_role_free(role);
}

static void test_role_del_subrole(void)
{
	sepol_role_t *role;
	CU_ASSERT_EQUAL_FATAL(sepol_role_create(handle, &role), 0);
	CU_ASSERT_EQUAL(sepol_role_set_name(handle, role, "testattr"), 0);

	CU_ASSERT_EQUAL(sepol_role_add_subrole(handle, role, "sub_a"), 0);
	CU_ASSERT_EQUAL(sepol_role_add_subrole(handle, role, "sub_b"), 0);

	CU_ASSERT_EQUAL(sepol_role_del_subrole(handle, role, "sub_a"), 0);

	/* Non-fatal, out-parameters pre-initialised: `role` is live. */
	const char **subroles = NULL;
	uint32_t nsub = 0;
	CU_ASSERT_EQUAL(sepol_role_get_subroles(handle, role, &subroles, &nsub),
			0);
	CU_ASSERT_EQUAL(nsub, 1);
	if (subroles && nsub == 1)
		CU_ASSERT_STRING_EQUAL(subroles[0], "sub_b");
	free(subroles);

	sepol_role_free(role);
}

static void test_type_key_unpack_extract_and_compare(void)
{
	sepol_type_key_t *key = NULL, *extracted = NULL;
	sepol_type_t *type = NULL, *other = NULL, *clone = NULL;

	/* Fatal only here: nothing is allocated yet. */
	CU_ASSERT_EQUAL_FATAL(sepol_type_key_create(handle, "TYPE1", &key), 0);

	const char *keyname = NULL;
	sepol_type_key_unpack(key, &keyname);
	CU_ASSERT_STRING_EQUAL(keyname, "TYPE1");

	if (sepol_type_create(handle, &type) != 0) {
		CU_FAIL("sepol_type_create failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_type_set_name(handle, type, "TYPE1"), 0);

	CU_ASSERT_EQUAL(sepol_type_compare(type, key), 0);

	if (sepol_type_key_extract(handle, type, &extracted) != 0) {
		CU_FAIL("sepol_type_key_extract failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_type_compare(type, extracted), 0);
	sepol_type_key_free(extracted);
	extracted = NULL;

	if (sepol_type_create(handle, &other) != 0) {
		CU_FAIL("sepol_type_create failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_type_set_name(handle, other, "TYPE2"), 0);
	CU_ASSERT(sepol_type_compare(other, key) != 0);
	CU_ASSERT(sepol_type_compare2(type, other) != 0);

	if (sepol_type_clone(handle, type, &clone) != 0) {
		CU_FAIL("sepol_type_clone failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_type_compare2(type, clone), 0);

out:
	sepol_type_free(clone);
	sepol_type_free(other);
	sepol_type_free(type);
	sepol_type_key_free(extracted);
	sepol_type_key_free(key);
}

static void test_type_query_by_value_and_value_to_name(void)
{
	uint32_t value = type_value("TYPE1");

	const char *name = NULL;
	CU_ASSERT_EQUAL(sepol_type_value_to_name(handle, policy, value, &name),
			0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(name);
	CU_ASSERT_STRING_EQUAL(name, "TYPE1");

	sepol_type_t *queried = NULL;
	CU_ASSERT_EQUAL(
		sepol_type_query_by_value(handle, policy, value, &queried), 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(queried);
	CU_ASSERT_STRING_EQUAL(sepol_type_get_name(queried), "TYPE1");
	sepol_type_free(queried);

	/* Out-of-range values: value_to_name is an error; query_by_value
	 * succeeds and reports "not found" via a NULL response. */
	name = (void *)0xdeadbeef;
	CU_ASSERT_NOT_EQUAL(sepol_type_value_to_name(handle, policy, 0, &name),
			    0);
	CU_ASSERT_PTR_NULL(name);
	name = (void *)0xdeadbeef;
	CU_ASSERT_NOT_EQUAL(
		sepol_type_value_to_name(handle, policy, UINT32_MAX, &name), 0);
	CU_ASSERT_PTR_NULL(name);

	queried = (void *)0xdeadbeef;
	CU_ASSERT_EQUAL(sepol_type_query_by_value(handle, policy, 0, &queried),
			0);
	CU_ASSERT_PTR_NULL(queried);
	queried = (void *)0xdeadbeef;
	CU_ASSERT_EQUAL(sepol_type_query_by_value(handle, policy, UINT32_MAX,
						  &queried),
			0);
	CU_ASSERT_PTR_NULL(queried);

	/* NULL-argument handling */
	CU_ASSERT_NOT_EQUAL(
		sepol_type_value_to_name(handle, NULL, value, &name), 0);
	CU_ASSERT_NOT_EQUAL(
		sepol_type_value_to_name(handle, policy, value, NULL), 0);
	/* Re-arm the sentinel so the NULL check below is load-bearing. */
	queried = (void *)0xdeadbeef;
	CU_ASSERT_NOT_EQUAL(
		sepol_type_query_by_value(handle, NULL, value, &queried), 0);
	CU_ASSERT_PTR_NULL(queried);
	CU_ASSERT_NOT_EQUAL(
		sepol_type_query_by_value(handle, policy, value, NULL), 0);
}

static void test_type_unset_flag(void)
{
	sepol_type_t *type;
	CU_ASSERT_EQUAL_FATAL(sepol_type_create(handle, &type), 0);

	CU_ASSERT_EQUAL(sepol_type_set_flag(handle, type,
					    SEPOL_TYPE_FLAGS_PERMISSIVE),
			0);
	CU_ASSERT_EQUAL(sepol_type_set_flag(handle, type,
					    SEPOL_TYPE_FLAGS_EXPAND_ATTR_TRUE),
			0);
	CU_ASSERT_TRUE(sepol_type_has_flag(type, SEPOL_TYPE_FLAGS_PERMISSIVE));
	CU_ASSERT_TRUE(
		sepol_type_has_flag(type, SEPOL_TYPE_FLAGS_EXPAND_ATTR_TRUE));

	CU_ASSERT_EQUAL(sepol_type_unset_flag(handle, type,
					      SEPOL_TYPE_FLAGS_PERMISSIVE),
			0);
	CU_ASSERT_FALSE(sepol_type_has_flag(type, SEPOL_TYPE_FLAGS_PERMISSIVE));
	CU_ASSERT_TRUE(
		sepol_type_has_flag(type, SEPOL_TYPE_FLAGS_EXPAND_ATTR_TRUE));

	sepol_type_free(type);
}

static void test_user_key_unpack_extract_and_compare(void)
{
	sepol_user_key_t *key = NULL, *extracted = NULL, *missing_key = NULL;
	sepol_user_t *queried = NULL, *clone = NULL;

	/* Fatal only here: nothing is allocated yet. */
	CU_ASSERT_EQUAL_FATAL(sepol_user_key_create(handle, "USER1", &key), 0);

	const char *keyname = NULL;
	sepol_user_key_unpack(key, &keyname);
	CU_ASSERT_PTR_NOT_NULL(keyname);
	if (keyname)
		CU_ASSERT_STRING_EQUAL(keyname, "USER1");

	if (sepol_user_query(handle, policy, key, &queried) != 0 || !queried) {
		CU_FAIL("sepol_user_query(USER1) failed");
		goto out;
	}
	CU_ASSERT_STRING_EQUAL(sepol_user_get_name(queried), "USER1");
	CU_ASSERT_EQUAL(sepol_user_compare(queried, key), 0);

	/* iter.conf declares USER1 with exactly one role, ROLE1. */
	CU_ASSERT_EQUAL(sepol_user_get_num_roles(queried), 1);
	CU_ASSERT_TRUE(sepol_user_has_role(queried, "ROLE1"));

	if (sepol_user_key_extract(handle, queried, &extracted) != 0) {
		CU_FAIL("sepol_user_key_extract failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_user_compare(queried, extracted), 0);

	if (sepol_user_clone(handle, queried, &clone) != 0 || !clone) {
		CU_FAIL("sepol_user_clone failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_user_compare2(queried, clone), 0);

	/* Deleting the role from the clone must not disturb the original. */
	sepol_user_del_role(clone, "ROLE1");
	CU_ASSERT_EQUAL(sepol_user_get_num_roles(clone), 0);
	CU_ASSERT_FALSE(sepol_user_has_role(clone, "ROLE1"));
	CU_ASSERT_EQUAL(sepol_user_get_num_roles(queried), 1);
	CU_ASSERT_TRUE(sepol_user_has_role(queried, "ROLE1"));

	if (sepol_user_key_create(handle, "NO_SUCH_USER", &missing_key) != 0) {
		CU_FAIL("sepol_user_key_create failed");
		goto out;
	}
	CU_ASSERT(sepol_user_compare(queried, missing_key) != 0);

out:
	sepol_user_free(clone);
	sepol_user_key_free(extracted);
	sepol_user_key_free(missing_key);
	sepol_user_key_free(key);
	sepol_user_free(queried);
}

static void test_user_exists(void)
{
	sepol_user_key_t *key;
	CU_ASSERT_EQUAL_FATAL(sepol_user_key_create(handle, "USER1", &key), 0);

	/* Non-fatal: `key` is live until the free below. */
	int exists = 0;
	CU_ASSERT_EQUAL(sepol_user_exists(handle, policy, key, &exists), 0);
	CU_ASSERT_TRUE(exists);
	sepol_user_key_free(key);

	sepol_user_key_t *missing_key;
	CU_ASSERT_EQUAL_FATAL(
		sepol_user_key_create(handle, "NO_SUCH_USER", &missing_key), 0);
	exists = 1;
	CU_ASSERT_EQUAL(sepol_user_exists(handle, policy, missing_key, &exists),
			0);
	CU_ASSERT_FALSE(exists);
	sepol_user_key_free(missing_key);
}

static void test_user_query_by_value_and_value_to_name(void)
{
	uint32_t value = user_value("USER1");

	const char *name = NULL;
	CU_ASSERT_EQUAL(sepol_user_value_to_name(handle, policy, value, &name),
			0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(name);
	CU_ASSERT_STRING_EQUAL(name, "USER1");

	sepol_user_t *queried = NULL;
	CU_ASSERT_EQUAL(
		sepol_user_query_by_value(handle, policy, value, &queried), 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(queried);
	CU_ASSERT_STRING_EQUAL(sepol_user_get_name(queried), "USER1");
	sepol_user_free(queried);

	/* Out-of-range values: value_to_name is an error; query_by_value
	 * succeeds and reports "not found" via a NULL response. */
	name = (void *)0xdeadbeef;
	CU_ASSERT_NOT_EQUAL(sepol_user_value_to_name(handle, policy, 0, &name),
			    0);
	CU_ASSERT_PTR_NULL(name);
	name = (void *)0xdeadbeef;
	CU_ASSERT_NOT_EQUAL(
		sepol_user_value_to_name(handle, policy, UINT32_MAX, &name), 0);
	CU_ASSERT_PTR_NULL(name);

	queried = (void *)0xdeadbeef;
	CU_ASSERT_EQUAL(sepol_user_query_by_value(handle, policy, 0, &queried),
			0);
	CU_ASSERT_PTR_NULL(queried);
	queried = (void *)0xdeadbeef;
	CU_ASSERT_EQUAL(sepol_user_query_by_value(handle, policy, UINT32_MAX,
						  &queried),
			0);
	CU_ASSERT_PTR_NULL(queried);

	/* NULL-argument handling */
	CU_ASSERT_NOT_EQUAL(
		sepol_user_value_to_name(handle, NULL, value, &name), 0);
	CU_ASSERT_NOT_EQUAL(
		sepol_user_value_to_name(handle, policy, value, NULL), 0);
	/* Re-arm the sentinel so the NULL check below is load-bearing. */
	queried = (void *)0xdeadbeef;
	CU_ASSERT_NOT_EQUAL(
		sepol_user_query_by_value(handle, NULL, value, &queried), 0);
	CU_ASSERT_PTR_NULL(queried);
	CU_ASSERT_NOT_EQUAL(
		sepol_user_query_by_value(handle, policy, value, NULL), 0);
}

static void test_context_values_null_args(void)
{
	CU_ASSERT(sepol_values_to_context_string(handle, NULL, 1, 1, 1, NULL,
						 NULL, NULL) != 0);
	CU_ASSERT(sepol_values_to_context_record(handle, NULL, 1, 1, 1, NULL,
						 NULL) != 0);
}

static void test_null_args(void)
{
	int has_next;
	/* _iter_create: NULL policydb must fail and clear *iter, even
	 * when the pointer previously held a bogus/stale value. */
	sepol_type_iter_t *titer = (void *)0xdeadbeef;
	CU_ASSERT(sepol_type_iter_create(handle, NULL, &titer) != 0);
	CU_ASSERT_PTR_NULL(titer);
	CU_ASSERT(sepol_type_iter_create(handle, policy, NULL) != 0);

	sepol_role_iter_t *riter = (void *)0xdeadbeef;
	CU_ASSERT(sepol_role_iter_create(handle, NULL, &riter) != 0);
	CU_ASSERT_PTR_NULL(riter);
	CU_ASSERT(sepol_role_iter_create(handle, policy, NULL) != 0);

	sepol_class_iter_t *citer = (void *)0xdeadbeef;
	CU_ASSERT(sepol_class_iter_create(handle, NULL, &citer) != 0);
	CU_ASSERT_PTR_NULL(citer);
	CU_ASSERT(sepol_class_iter_create(handle, policy, NULL) != 0);

	/* _iter_next: any NULL output parameter must be rejected rather
	 * than dereferenced. has_next is mandatory too - it is the only
	 * exhaustion signal every iterator in the library supports. */
	sepol_type_t *titem;
	sepol_role_t *ritem;
	sepol_class_t *citem;
	CU_ASSERT_EQUAL_FATAL(sepol_type_iter_create(handle, policy, &titer),
			      0);
	CU_ASSERT(sepol_type_iter_next(handle, titer, NULL, &has_next) != 0);
	CU_ASSERT(sepol_type_iter_next(handle, titer, &titem, NULL) != 0);
	sepol_type_iter_destroy(titer);

	CU_ASSERT_EQUAL_FATAL(sepol_role_iter_create(handle, policy, &riter),
			      0);
	CU_ASSERT(sepol_role_iter_next(handle, riter, NULL, &has_next) != 0);
	CU_ASSERT(sepol_role_iter_next(handle, riter, &ritem, NULL) != 0);
	sepol_role_iter_destroy(riter);

	CU_ASSERT_EQUAL_FATAL(sepol_class_iter_create(handle, policy, &citer),
			      0);
	CU_ASSERT(sepol_class_iter_next(handle, citer, NULL, &has_next) != 0);
	CU_ASSERT(sepol_class_iter_next(handle, citer, &citem, NULL) != 0);
	sepol_class_iter_destroy(citer);
}

static void test_clone_null_args(void)
{
	sepol_type_t *type = NULL, *type_clone = NULL;
	CU_ASSERT_EQUAL_FATAL(sepol_type_create(handle, &type), 0);
	CU_ASSERT(sepol_type_clone(handle, NULL, &type_clone) != 0);
	CU_ASSERT_PTR_NULL(type_clone);
	CU_ASSERT(sepol_type_clone(handle, type, NULL) != 0);
	sepol_type_free(type);

	sepol_role_t *role = NULL, *role_clone = NULL;
	CU_ASSERT_EQUAL_FATAL(sepol_role_create(handle, &role), 0);
	CU_ASSERT(sepol_role_clone(handle, NULL, &role_clone) != 0);
	CU_ASSERT_PTR_NULL(role_clone);
	CU_ASSERT(sepol_role_clone(handle, role, NULL) != 0);
	sepol_role_free(role);

	sepol_class_t *cls = NULL, *class_clone = NULL;
	CU_ASSERT_EQUAL_FATAL(sepol_class_create(handle, &cls), 0);
	CU_ASSERT(sepol_class_clone(handle, NULL, &class_clone) != 0);
	CU_ASSERT_PTR_NULL(class_clone);
	CU_ASSERT(sepol_class_clone(handle, cls, NULL) != 0);
	sepol_class_free(cls);
}

static void test_class_constraint_single_ownership(void)
{
	sepol_class_t *cls = NULL, *cls2 = NULL;
	sepol_constraint_t *c = NULL;

	/* Fatal only here: nothing is allocated yet. */
	CU_ASSERT_EQUAL_FATAL(sepol_class_create(handle, &cls), 0);
	CU_ASSERT_EQUAL(sepol_class_set_name(handle, cls, "ownedcls"), 0);
	if (sepol_constraint_create(handle, &c) != 0) {
		CU_FAIL("sepol_constraint_create failed");
		sepol_class_free(cls);
		return;
	}

	/*
	 * sepol_class_add_constraint() and sepol_class_add_validatetrans()
	 * each take ownership, and sepol_class_free() frees every element of
	 * both arrays. Accepting the same constraint twice would therefore
	 * free it twice, so every add after the first must be refused.
	 */
	if (sepol_class_add_constraint(handle, cls, c) != 0) {
		CU_FAIL("sepol_class_add_constraint failed");
		sepol_constraint_free(c);
		sepol_class_free(cls);
		return;
	}
	/* `cls` owns `c` from here on. */
	CU_ASSERT(sepol_class_add_validatetrans(handle, cls, c) != 0);
	CU_ASSERT(sepol_class_add_constraint(handle, cls, c) != 0);

	/* Nor may a second class claim an already-owned constraint. */
	if (sepol_class_create(handle, &cls2) == 0) {
		CU_ASSERT_EQUAL(sepol_class_set_name(handle, cls2, "othercls"),
				0);
		CU_ASSERT(sepol_class_add_constraint(handle, cls2, c) != 0);
		sepol_class_free(cls2);
	} else {
		CU_FAIL("sepol_class_create failed");
	}

	/* Must not double-free `c`. */
	sepol_class_free(cls);
}

static void test_type_modify_rejects_alias_entry(void)
{
	sepol_policydb_t *p = NULL;
	sepol_type_key_t *key = NULL, *akey = NULL;
	sepol_type_t *data = NULL, *adata = NULL;
	type_datum_t *prim, *alias = NULL;
	/* Mirrors `alias`/`alias_key` while this test still owns them; both
	 * are cleared once symtab_insert() has taken ownership. */
	type_datum_t *alias_owned = NULL;
	char *alias_key = NULL;

	/* Fatal only here: nothing is allocated yet. */
	CU_ASSERT_EQUAL_FATAL(sepol_policydb_create(&p), 0);
	p->p.policy_type = POLICY_BASE;

	if (sepol_type_key_create(handle, "prim_t", &key) != 0) {
		CU_FAIL("sepol_type_key_create failed");
		goto out;
	}
	if (sepol_type_create(handle, &data) != 0) {
		CU_FAIL("sepol_type_create failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_type_set_name(handle, data, "prim_t"), 0);
	CU_ASSERT_EQUAL(sepol_type_set_flavor(handle, data, SEPOL_TYPE_TYPE),
			0);
	if (sepol_type_modify(handle, p, key, data) != 0) {
		CU_FAIL("sepol_type_modify failed");
		goto out;
	}
	sepol_type_free(data);
	data = NULL;

	prim = hashtab_search(p->p.p_types.table, "prim_t");
	CU_ASSERT_PTR_NOT_NULL(prim);
	if (!prim)
		goto out;

	/*
	 * Insert an alias the way define_typealias() does: it shares its
	 * target's s.value and is marked primary == 0. Repurposing such an
	 * entry as a primary type would leave two primaries claiming one
	 * value, which type_index() then rejects -- long after this call
	 * returned success -- so sepol_type_modify() must refuse it.
	 */
	alias = malloc(sizeof(*alias));
	CU_ASSERT_PTR_NOT_NULL(alias);
	if (!alias)
		goto out;
	alias_owned = alias;
	type_datum_init(alias);
	alias->primary = 0;
	alias->flavor = TYPE_TYPE;
	alias->s.value = prim->s.value;
	alias_key = strdup("alias_t");
	CU_ASSERT_PTR_NOT_NULL(alias_key);
	if (!alias_key)
		goto out;
	/* On success the symtab owns both the key and the datum. */
	if (symtab_insert(&p->p, SYM_TYPES, alias_key, alias, SCOPE_DECL, 1,
			  NULL) != 0) {
		CU_FAIL("symtab_insert failed");
		goto out;
	}
	alias_key = NULL;
	alias_owned = NULL;

	if (sepol_type_key_create(handle, "alias_t", &akey) != 0) {
		CU_FAIL("sepol_type_key_create failed");
		goto out;
	}
	if (sepol_type_create(handle, &adata) != 0) {
		CU_FAIL("sepol_type_create failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_type_set_name(handle, adata, "alias_t"), 0);
	CU_ASSERT_EQUAL(sepol_type_set_flavor(handle, adata, SEPOL_TYPE_TYPE),
			0);

	CU_ASSERT(sepol_type_modify(handle, p, akey, adata) != 0);

	/* The alias is untouched, and the policydb still indexes cleanly. */
	CU_ASSERT_EQUAL(alias->primary, 0);
	CU_ASSERT_EQUAL(alias->s.value, prim->s.value);
	CU_ASSERT_EQUAL(policydb_index_others(NULL, &p->p, 0), 0);

out:
	free(alias_key);
	if (alias_owned) {
		type_datum_destroy(alias_owned);
		free(alias_owned);
	}
	sepol_type_free(adata);
	sepol_type_free(data);
	sepol_type_key_free(akey);
	sepol_type_key_free(key);
	sepol_policydb_free(p);
}

static void test_type_modify_promotes_required_scope(void)
{
	sepol_policydb_t *p = NULL;
	sepol_type_key_t *key = NULL;
	sepol_type_t *data = NULL;
	type_datum_t *req = NULL, *req_owned = NULL;
	char *req_key = NULL;
	scope_datum_t *scope;
	uint32_t value = 0;

	/* Fatal only here: nothing is allocated yet. */
	CU_ASSERT_EQUAL_FATAL(sepol_policydb_create(&p), 0);
	p->p.policy_type = POLICY_BASE;

	/*
	 * Simulate `require { type req_t; }`: a type_datum with a real value
	 * but only a SCOPE_REQ scope entry and no bit in the declaration
	 * bitmap, exactly what require_type_or_attribute() leaves behind.
	 */
	req = malloc(sizeof(*req));
	CU_ASSERT_PTR_NOT_NULL(req);
	if (!req)
		goto out;
	req_owned = req;
	type_datum_init(req);
	req->primary = 1;
	req->flavor = TYPE_TYPE;
	req_key = strdup("req_t");
	CU_ASSERT_PTR_NOT_NULL(req_key);
	if (!req_key)
		goto out;
	uint32_t decl_id = p->p.global->branch_list->decl_id;
	/* On success the symtab owns both the key and the datum. */
	if (symtab_insert(&p->p, SYM_TYPES, req_key, req, SCOPE_REQ, decl_id,
			  &value) != 0) {
		CU_FAIL("symtab_insert failed");
		goto out;
	}
	req_key = NULL;
	req_owned = NULL;
	req->s.value = value;

	scope = hashtab_search(p->p.scope[SYM_TYPES].table, "req_t");
	CU_ASSERT_PTR_NOT_NULL(scope);
	if (!scope)
		goto out;
	CU_ASSERT_EQUAL(scope->scope, SCOPE_REQ);

	/*
	 * Another block requires the type too, after the global one, so the
	 * global block's id is not last. The declaring block's id must end up
	 * last after promotion, because readers take the last id as the
	 * declaration. The other id is never dereferenced here.
	 */
	const uint32_t other_id = decl_id + 1;

	if (add_i_to_a(other_id, &scope->decl_ids_len, &scope->decl_ids) != 0) {
		CU_FAIL("add_i_to_a failed");
		goto out;
	}
	CU_ASSERT_EQUAL(scope->decl_ids_len, 2);

	if (sepol_type_key_create(handle, "req_t", &key) != 0) {
		CU_FAIL("sepol_type_key_create failed");
		goto out;
	}
	if (sepol_type_create(handle, &data) != 0) {
		CU_FAIL("sepol_type_create failed");
		goto out;
	}
	CU_ASSERT_EQUAL(sepol_type_set_name(handle, data, "req_t"), 0);
	CU_ASSERT_EQUAL(sepol_type_set_flavor(handle, data, SEPOL_TYPE_TYPE),
			0);
	if (sepol_type_modify(handle, p, key, data) != 0) {
		CU_FAIL("sepol_type_modify failed");
		goto out;
	}

	/*
	 * Writing a type through this API is a declaration. Without both the
	 * promotion to SCOPE_DECL and the declared bit, is_id_enabled() keeps
	 * reporting the type as undeclared and link/expand silently drop it,
	 * making the call above a no-op that still reported success.
	 */
	scope = hashtab_search(p->p.scope[SYM_TYPES].table, "req_t");
	CU_ASSERT_PTR_NOT_NULL(scope);
	if (!scope)
		goto out;
	CU_ASSERT_EQUAL(scope->scope, SCOPE_DECL);
	CU_ASSERT_EQUAL(scope->decl_ids_len, 2);
	if (scope->decl_ids_len == 2) {
		CU_ASSERT_EQUAL(scope->decl_ids[0], other_id);
		CU_ASSERT_EQUAL(scope->decl_ids[1], decl_id);
	}
	CU_ASSERT_TRUE(ebitmap_get_bit(
		&p->p.global->branch_list->declared.scope[SYM_TYPES],
		req->s.value - 1));

out:
	free(req_key);
	if (req_owned) {
		type_datum_destroy(req_owned);
		free(req_owned);
	}
	sepol_type_free(data);
	sepol_type_key_free(key);
	sepol_policydb_free(p);
}

int records_add_tests(CU_pSuite suite)
{
	if (CU_add_test(suite, "class_clone_deep_copy",
			test_class_clone_deep_copy) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "class_free_no_leak", test_class_free_no_leak) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "type_set_alias_of_null",
			test_type_set_alias_of_null) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "type_set_bounds_null",
			test_type_set_bounds_null) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "type_get_subtypes_empty",
			test_type_get_subtypes_empty) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "type_del_subtype_no_skip",
			test_type_del_subtype_no_skip) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "type_clone", test_type_clone) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "role_clone_with_subroles",
			test_role_clone_with_subroles) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "constraint_clone_deep",
			test_constraint_clone_deep) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "constraint_del_uses_identity",
			test_constraint_del_uses_identity) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "context_values_null_args",
			test_context_values_null_args) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "null_args", test_null_args) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "clone_null_args", test_clone_null_args) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "constraint_clone_null_args",
			test_constraint_clone_null_args) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "type_modify_add_and_modify",
			test_type_modify_add_and_modify) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "type_modify_rejects_kernel_maps",
			test_type_modify_rejects_kernel_maps) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "type_modify_registers_declared_survives_expand",
			test_type_modify_registers_declared_survives_expand) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(
		    suite,
		    "user_modify_preserves_existing_on_validation_failure",
		    test_user_modify_preserves_existing_on_validation_failure) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "user_modify_rebuilds_role_cache",
			test_user_modify_rebuilds_role_cache) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "user_clone_unnamed", test_user_clone_unnamed) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "bool_clone_unnamed", test_bool_clone_unnamed) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "class_exists_query_key_compare",
			test_class_exists_query_key_compare) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "class_query_by_value_and_value_to_name",
			test_class_query_by_value_and_value_to_name) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "class_set_default_roundtrip",
			test_class_set_default_roundtrip) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "class_has_perm_and_del_perm",
			test_class_has_perm_and_del_perm) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "class_validatetrans_roundtrip",
			test_class_validatetrans_roundtrip) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "constraint_get_perms_del_perm_remove_expr",
			test_constraint_get_perms_del_perm_remove_expr) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "constraint_expr_names_and_attr_accessors",
			test_constraint_expr_names_and_attr_accessors) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "role_exists_query_key_compare",
			test_role_exists_query_key_compare) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "role_query_by_value_and_value_to_name",
			test_role_query_by_value_and_value_to_name) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "role_type_membership",
			test_role_type_membership) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "role_bounds_and_flavor",
			test_role_bounds_and_flavor) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "role_del_subrole", test_role_del_subrole) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "type_key_unpack_extract_and_compare",
			test_type_key_unpack_extract_and_compare) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "type_query_by_value_and_value_to_name",
			test_type_query_by_value_and_value_to_name) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "type_unset_flag", test_type_unset_flag) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "user_key_unpack_extract_and_compare",
			test_user_key_unpack_extract_and_compare) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "user_exists", test_user_exists) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "user_query_by_value_and_value_to_name",
			test_user_query_by_value_and_value_to_name) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "class_constraint_single_ownership",
			test_class_constraint_single_ownership) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "type_modify_rejects_alias_entry",
			test_type_modify_rejects_alias_entry) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "type_modify_promotes_required_scope",
			test_type_modify_promotes_required_scope) == NULL)
		return CU_get_error();
	return 0;
}
