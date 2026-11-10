#include "test-iter-roles.h"

#include <CUnit/CUnit.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/policydb.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>
#include <sepol/policydb/policydb.h>
#include <sepol/role_record.h>
#include <sepol/roles.h>

#include "helpers.h"
#include "parse_util.h"

extern int mls;

extern sepol_handle_t *handle;
extern sepol_policydb_t *empty_policy;
extern sepol_policydb_t *iter_policy;

struct expected_role {
	int seen;

	const char *name;
	uint32_t ntypes;
	const char *types[32]; /* authorized types */
	char *bounds; /* bounded role */
	uint32_t flavor; /* role or attribute */
	uint32_t nsubroles;
	const char *subroles[32]; /* roles within attribute */
};

struct expected_role expected_roles[] = {
	{ 0, "ROLE1", 1, { "TYPE1" }, NULL, SEPOL_ROLE_ROLE, 0, {} },
	{ 0, "ROLE2", 1, { "TYPE2" }, NULL, SEPOL_ROLE_ROLE, 0, {} },
	/*
	 * ROLE3's types are declared as "{ ATTR1 -TYPE3 }" (iter.conf), where
	 * ATTR1 itself has members { TYPE2, TYPE3 }. This only resolves to
	 * the correct authorized type set, { TYPE2 }, if the attribute
	 * membership is expanded and the negset subtraction is applied;
	 * naively reading type_set_t.types verbatim would instead report a single bogus "type" named "ATTR1".
	 */
	{ 0, "ROLE3", 1, { "TYPE2" }, NULL, SEPOL_ROLE_ROLE, 0, {} },
	{ 0,
	  "ATTR_ROLE1",
	  0,
	  {},
	  NULL,
	  SEPOL_ROLE_ATTRIB,
	  2,
	  { "ROLE1", "ROLE2" } },
	{ 0, "object_r", 0, {}, NULL, SEPOL_ROLE_ROLE, 0, {} },
	{ 0, NULL, 0, {}, NULL, 0, 0, {} },
};

static void unseen(void)
{
	for (struct expected_role *e = expected_roles; e->name; e++) {
		e->seen = 0;
	}
}

static void seen(const sepol_role_t *item)
{
	const char *actual_name = sepol_role_get_name(item);
	uint32_t nactual_types;
	const char **actual_types;
	/*
	 * Deliberately non-fatal, for the same reason as seen() in
	 * test-iter-types.c: this runs inside the walk loop of
	 * test_iter_roles_non_empty(), which still owns the live iterator
	 * and the current item, so a CU_ASSERT_*_FATAL here would longjmp
	 * past sepol_role_free(item) and sepol_role_iter_destroy().
	 */
	int rc = sepol_role_get_types(handle, item, &actual_types,
				      &nactual_types);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc)
		return;
	uint32_t actual_flavor = sepol_role_get_flavor(item);
	const char *actual_bounds = sepol_role_get_bounds(item);
	uint32_t nactual_subroles;
	const char **actual_subroles;
	rc = sepol_role_get_subroles(handle, item, &actual_subroles,
				     &nactual_subroles);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc) {
		free(actual_types);
		return;
	}

	struct expected_role *e;
	for (e = expected_roles; e->name; e++) {
		if (strcmp(actual_name, e->name) == 0)
			break;
	}
	CU_ASSERT_PTR_NOT_NULL(e->name);
	if (!e->name) {
		free(actual_types);
		free(actual_subroles);
		return;
	}
	e->seen = 1;

	CU_ASSERT_EQUAL(nactual_types, e->ntypes);
	/* qsort()'s base is declared nonnull; skip the call entirely for
	 * an empty (possibly NULL) array rather than relying on nmemb==0
	 * making the NULL harmless. */
	if (nactual_types > 0)
		qsort(actual_types, nactual_types, sizeof(char *), qstrcmp);
	for (size_t i = 0; i < nactual_types && i < e->ntypes; i++) {
		CU_ASSERT_STRING_EQUAL(actual_types[i], e->types[i]);
	}

	CU_ASSERT_EQUAL(actual_flavor, e->flavor);

	CU_ASSERT_EQUAL(nactual_subroles, e->nsubroles);
	/* qsort()'s base is declared nonnull; skip the call entirely for
	 * an empty (possibly NULL) array rather than relying on nmemb==0
	 * making the NULL harmless. */
	if (nactual_subroles > 0)
		qsort(actual_subroles, nactual_subroles, sizeof(char *),
		      qstrcmp);
	for (size_t i = 0; i < nactual_subroles && i < e->nsubroles; i++) {
		CU_ASSERT_STRING_EQUAL(actual_subroles[i], e->subroles[i]);
	}

	if (e->bounds) {
		CU_ASSERT_STRING_EQUAL(actual_bounds, e->bounds);
	} else {
		CU_ASSERT_PTR_NULL(actual_bounds);
	}

	free(actual_types);
	free(actual_subroles);
}

void test_iter_roles_empty(void)
{
	sepol_role_iter_t *role_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_role_iter_create(handle, empty_policy, &role_iter), 0);

	/*
	 * The empty policydb is indexed, and object_r is always implicitly
	 * defined, so it is the one and only role.
	 */
	sepol_role_t *item;
	int has_next;
	int count = 0;
	while (1) {
		int rc = sepol_role_iter_next(handle, role_iter, &item,
					      &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc || !has_next)
			break;
		CU_ASSERT_PTR_NOT_NULL(item);
		sepol_role_free(item);
		count++;
	}
	CU_ASSERT_EQUAL(count, 1);
	CU_ASSERT_EQUAL(sepol_role_iter_get_count(role_iter), 1);

	sepol_role_iter_destroy(role_iter);
}

void test_iter_roles_non_empty(void)
{
	unseen();
	sepol_role_t *item;
	sepol_role_iter_t *role_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_role_iter_create(handle, iter_policy, &role_iter), 0);
	CU_ASSERT_EQUAL(sepol_role_iter_get_count(NULL), 0);
	size_t expected = sepol_role_iter_get_count(role_iter);
	CU_ASSERT(expected > 0);

	size_t walked = 0;
	int has_next;
	while (1) {
		CU_ASSERT_EQUAL(sepol_role_iter_next(handle, role_iter, &item,
						     &has_next),
				0);
		if (!has_next)
			break;
		CU_ASSERT_PTR_NOT_NULL(item);
		walked++;
		seen(item);
		sepol_role_free(item);
	}
	CU_ASSERT_EQUAL(walked, expected);
	CU_ASSERT_EQUAL(
		sepol_role_iter_next(handle, role_iter, &item, &has_next), 0);
	CU_ASSERT_PTR_NULL(item);
	CU_ASSERT_EQUAL(has_next, 0);

	for (struct expected_role *e = expected_roles; e->name; e++) {
		CU_ASSERT_TRUE(e->seen);
	}

	sepol_role_iter_destroy(role_iter);
}

/*
 * Check that role `name` resolves to exactly the types in `want` (a
 * NULL-terminated list). Non-fatal, so the caller always gets to free
 * its policydbs.
 */
static void check_role_types(sepol_policydb_t *p, const char *name,
			     const char *const *want)
{
	sepol_role_key_t *key = NULL;
	sepol_role_t *role = NULL;
	const char **types = NULL;
	uint32_t ntypes = 0, nwant = 0;

	while (want[nwant])
		nwant++;

	CU_ASSERT_EQUAL(sepol_role_key_create(handle, name, &key), 0);
	if (!key)
		return;
	CU_ASSERT_EQUAL(sepol_role_query(handle, p, key, &role), 0);
	sepol_role_key_free(key);
	CU_ASSERT_PTR_NOT_NULL(role);
	if (!role)
		return;

	CU_ASSERT_EQUAL(sepol_role_get_types(handle, role, &types, &ntypes), 0);
	CU_ASSERT_EQUAL(ntypes, nwant);
	for (uint32_t i = 0; i < nwant; i++) {
		bool found = false;
		for (uint32_t j = 0; j < ntypes; j++)
			if (!strcmp(types[j], want[i]))
				found = true;
		CU_ASSERT_TRUE(found);
	}
	free(types);
	sepol_role_free(role);
}

/*
 * nested-attr.conf: OUTER contains ATTR1, which contains TYPE2 and
 * TYPE3. The base policy keeps that nesting; expand_module() flattens
 * it. A role record must report the same resolved types on both.
 */
void test_iter_roles_nested_attributes(void)
{
	static const char *const nested[] = { "TYPE2", NULL };
	static const char *const nested_neg[] = { "TYPE1", NULL };
	sepol_policydb_t *base = NULL, *expanded = NULL;
	char filename[PATH_MAX];

	CU_ASSERT_FATAL(snprintf(filename, sizeof(filename),
				 "policies/test-iter/nested-attr.conf%s",
				 mls ? ".mls" : ".std") > 0);

	CU_ASSERT_EQUAL_FATAL(sepol_policydb_create(&base), 0);
	base->p.policy_type = POLICY_BASE;
	base->p.policyvers = MOD_POLICYDB_VERSION_MAX;
	base->p.mls = mls;
	if (read_source_policy(&base->p, filename, "test")) {
		CU_FAIL("could not read nested-attr.conf");
		goto out;
	}

	check_role_types(base, "ROLE_NESTED", nested);
	check_role_types(base, "ROLE_NESTED_NEG", nested_neg);

	if (sepol_policydb_create(&expanded)) {
		CU_FAIL("sepol_policydb_create failed");
		goto out;
	}
	if (link_modules(NULL, &base->p, NULL, 0, 0) ||
	    expand_module(NULL, &base->p, &expanded->p, 0, 0)) {
		CU_FAIL("could not link and expand nested-attr.conf");
		goto out;
	}

	check_role_types(expanded, "ROLE_NESTED", nested);
	check_role_types(expanded, "ROLE_NESTED_NEG", nested_neg);

out:
	sepol_policydb_free(expanded);
	sepol_policydb_free(base);
}

/*
 * nested-cycle.conf: CYC1 and CYC2 contain each other, and CYC1 contains
 * TYPE1. Resolving a role over the cycle must terminate with { TYPE1 }.
 * expand_module() rejects the cycle, so only the base policy is checked.
 */
void test_iter_roles_attribute_cycle(void)
{
	static const char *const want[] = { "TYPE1", NULL };
	sepol_policydb_t *base = NULL;
	char filename[PATH_MAX];

	CU_ASSERT_FATAL(snprintf(filename, sizeof(filename),
				 "policies/test-iter/nested-cycle.conf%s",
				 mls ? ".mls" : ".std") > 0);

	CU_ASSERT_EQUAL_FATAL(sepol_policydb_create(&base), 0);
	base->p.policy_type = POLICY_BASE;
	base->p.policyvers = MOD_POLICYDB_VERSION_MAX;
	base->p.mls = mls;
	if (read_source_policy(&base->p, filename, "test")) {
		CU_FAIL("could not read nested-cycle.conf");
	} else {
		check_role_types(base, "ROLE_CYCLE", want);
	}
	sepol_policydb_free(base);
}
