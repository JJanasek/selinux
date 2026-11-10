#include "test-iter-types.h"

#include <CUnit/CUnit.h>
#include <limits.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/policydb.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>
#include <sepol/policydb/policydb.h>
#include <sepol/type_record.h>
#include <sepol/types.h>

#include "helpers.h"

extern sepol_handle_t *handle;
extern int mls;
extern sepol_policydb_t *empty_policy;
extern sepol_policydb_t *iter_policy;

struct expected_type {
	int seen;

	const char *name;
	const char *alias_of;
	uint32_t flavor;
	uint32_t flags;
	size_t nsubtypes;
	const char *subtypes[32];
};

static struct expected_type expected_types[] = {
	{ 0, "TYPE1", NULL, SEPOL_TYPE_TYPE, SEPOL_TYPE_FLAGS_PERMISSIVE, 0, {} },
	{ 0, "TYPE2", NULL, SEPOL_TYPE_TYPE, 0, 0, {} },
	{ 0, "TYPE3", NULL, SEPOL_TYPE_TYPE, 0, 0, {} },
	/* An alias reports the flags of its primary type. */
	{ 0,
	  "ALIAS1",
	  "TYPE1",
	  SEPOL_TYPE_ALIAS,
	  SEPOL_TYPE_FLAGS_PERMISSIVE,
	  0,
	  {} },
	{ 0, "ALIAS2", "TYPE3", SEPOL_TYPE_ALIAS, 0, 0, {} },
	{ 0, "ATTR1", NULL, SEPOL_TYPE_ATTRIB, 0, 2, { "TYPE2", "TYPE3" } },
	{ 0, NULL, NULL, 0, 0, 0, {} },
};

static void unseen(void)
{
	for (struct expected_type *e = expected_types; e->name; e++) {
		e->seen = 0;
	}
}

void test_iter_types_empty(void)
{
	int has_next;
	sepol_type_iter_t *type_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_type_iter_create(handle, empty_policy, &type_iter), 0);

	sepol_type_t *item;
	CU_ASSERT_EQUAL(
		sepol_type_iter_next(handle, type_iter, &item, &has_next), 0);
	CU_ASSERT_PTR_NULL(item);
	CU_ASSERT_EQUAL(has_next, 0);
	/* all values after end should return NULL as item */
	CU_ASSERT_EQUAL(
		sepol_type_iter_next(handle, type_iter, &item, &has_next), 0);
	CU_ASSERT_PTR_NULL(item);
	CU_ASSERT_EQUAL(has_next, 0);

	sepol_type_iter_destroy(type_iter);
}

static void seen(const sepol_type_t *item)
{
	const char *actual_name = sepol_type_get_name(item);
	uint32_t actual_flavor = sepol_type_get_flavor(item);
	uint32_t nactual_subtypes;
	const char **actual_subtypes;
	/*
	 * Deliberately non-fatal. seen() runs inside the walk loop of
	 * test_iter_types_non_empty(), which still owns the live iterator
	 * and the current item; a CU_ASSERT_*_FATAL here would longjmp out
	 * of the whole test function, past sepol_type_free(item) and
	 * sepol_type_iter_destroy(). That turns one real assertion failure
	 * into that failure plus unrelated leak reports pointing here.
	 */
	int rc = sepol_type_get_subtypes(handle, item, &actual_subtypes,
					 &nactual_subtypes);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc)
		return;
	const char *actual_alias_of = sepol_type_get_alias_of(item);

	struct expected_type *e;
	for (e = expected_types; e->name; e++) {
		if (strcmp(actual_name, e->name) == 0)
			break;
	}
	CU_ASSERT_PTR_NOT_NULL(e->name);
	if (!e->name) {
		free(actual_subtypes);
		return;
	}
	e->seen = 1;

	CU_ASSERT_EQUAL(actual_flavor, e->flavor);

	for (size_t i = 0; i < sizeof(uint32_t) * CHAR_BIT; i++) {
		if ((1u << i) & e->flags) {
			CU_ASSERT_TRUE(sepol_type_has_flag(item, 1u << i));
		} else {
			CU_ASSERT_FALSE(sepol_type_has_flag(item, 1u << i));
		}
	}

	CU_ASSERT_EQUAL(nactual_subtypes, e->nsubtypes);
	/* qsort()'s base is declared nonnull; skip the call entirely for
	 * an empty (possibly NULL) array rather than relying on nmemb==0
	 * making the NULL harmless. */
	if (nactual_subtypes > 0)
		qsort(actual_subtypes, nactual_subtypes, sizeof(char *),
		      qstrcmp);
	for (size_t i = 0; i < nactual_subtypes && i < e->nsubtypes; i++) {
		CU_ASSERT_STRING_EQUAL(actual_subtypes[i], e->subtypes[i]);
	}

	if (e->alias_of) {
		CU_ASSERT_STRING_EQUAL(actual_alias_of, e->alias_of);
	} else {
		CU_ASSERT_PTR_NULL(actual_alias_of);
	}

	free(actual_subtypes);
}

void test_iter_types_non_empty(void)
{
	int has_next;
	unseen();
	sepol_type_t *item;
	sepol_type_iter_t *type_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_type_iter_create(handle, iter_policy, &type_iter), 0);
	CU_ASSERT_EQUAL(sepol_type_iter_get_count(NULL), 0);
	size_t expected = sepol_type_iter_get_count(type_iter);
	CU_ASSERT(expected > 0);

	size_t walked = 0;
	while (1) {
		CU_ASSERT_EQUAL(sepol_type_iter_next(handle, type_iter, &item,
						     &has_next),
				0);
		if (!has_next)
			break;
		CU_ASSERT_PTR_NOT_NULL(item);
		walked++;
		seen(item);
		sepol_type_free(item);
	}
	CU_ASSERT_EQUAL(walked, expected);
	CU_ASSERT_EQUAL(
		sepol_type_iter_next(handle, type_iter, &item, &has_next), 0);
	CU_ASSERT_PTR_NULL(item);
	CU_ASSERT_EQUAL(has_next, 0);

	for (struct expected_type *e = expected_types; e->name; e++) {
		CU_ASSERT_TRUE(e->seen);
	}

	sepol_type_iter_destroy(type_iter);
}

static int query_type_flag(sepol_policydb_t *p, const char *name, uint32_t flag)
{
	sepol_type_key_t *key = NULL;
	sepol_type_t *type = NULL;
	int ret = -1;

	if (sepol_type_key_create(handle, name, &key))
		return -1;
	if (!sepol_type_query(handle, p, key, &type) && type)
		ret = sepol_type_has_flag(type, flag);
	sepol_type_free(type);
	sepol_type_key_free(key);
	return ret;
}

/*
 * The base policy and the kernel policy expanded from it give an alias the
 * same flags: those of its primary type.
 */
void test_iter_types_alias_flags_kernel(void)
{
	sepol_policydb_t base, *kern = NULL;

	CU_ASSERT_EQUAL(query_type_flag(iter_policy, "ALIAS1",
					SEPOL_TYPE_FLAGS_PERMISSIVE),
			1);
	CU_ASSERT_EQUAL(query_type_flag(iter_policy, "ALIAS2",
					SEPOL_TYPE_FLAGS_PERMISSIVE),
			0);

	/* A private copy: linking changes the base. */
	memset(&base, 0, sizeof(base));
	CU_ASSERT_EQUAL_FATAL(test_load_policy(&base.p, POLICY_BASE, mls,
					       "test-iter", "iter.conf"),
			      0);
	CU_ASSERT_EQUAL_FATAL(link_modules(handle, &base.p, NULL, 0, 0), 0);
	CU_ASSERT_EQUAL_FATAL(sepol_policydb_create(&kern), 0);
	CU_ASSERT_EQUAL_FATAL(expand_module(handle, &base.p, &kern->p, 0, 0),
			      0);
	CU_ASSERT_EQUAL(query_type_flag(kern, "ALIAS1",
					SEPOL_TYPE_FLAGS_PERMISSIVE),
			1);
	CU_ASSERT_EQUAL(query_type_flag(kern, "ALIAS2",
					SEPOL_TYPE_FLAGS_PERMISSIVE),
			0);
	CU_ASSERT_EQUAL(
		query_type_flag(kern, "TYPE1", SEPOL_TYPE_FLAGS_PERMISSIVE), 1);
	sepol_policydb_free(kern);
	policydb_destroy(&base.p);
}

/*
 * An alias reports the flags of its primary type and its own: a checkmodule
 * from before the permissive statement honored optional blocks set the flag
 * of "permissive ALIAS;" on the alias.
 */
void test_iter_types_alias_own_flags(void)
{
	type_datum_t *alias2 =
		hashtab_search(iter_policy->p.p_types.table, "ALIAS2");

	CU_ASSERT_PTR_NOT_NULL_FATAL(alias2);
	CU_ASSERT_EQUAL(query_type_flag(iter_policy, "ALIAS2",
					SEPOL_TYPE_FLAGS_PERMISSIVE),
			0);
	alias2->flags |= TYPE_FLAGS_PERMISSIVE;
	CU_ASSERT_EQUAL(query_type_flag(iter_policy, "ALIAS2",
					SEPOL_TYPE_FLAGS_PERMISSIVE),
			1);
	CU_ASSERT_EQUAL(query_type_flag(iter_policy, "TYPE3",
					SEPOL_TYPE_FLAGS_PERMISSIVE),
			0);
	alias2->flags &= ~TYPE_FLAGS_PERMISSIVE;
}

/* In a module, an alias declared for a required type is a TYPE_ALIAS datum. */
void test_iter_types_module_alias(void)
{
	sepol_policydb_t mod;
	type_datum_t *xa, *type1;
	sepol_type_key_t *key = NULL;
	sepol_type_t *rec = NULL;

	memset(&mod, 0, sizeof(mod));
	CU_ASSERT_EQUAL_FATAL(test_load_policy(&mod.p, POLICY_MOD, mls,
					       "test-iter", "alias-mod.conf"),
			      0);
	xa = hashtab_search(mod.p.p_types.table, "XA");
	type1 = hashtab_search(mod.p.p_types.table, "TYPE1");
	CU_ASSERT_PTR_NOT_NULL_FATAL(xa);
	CU_ASSERT_PTR_NOT_NULL_FATAL(type1);
	CU_ASSERT_EQUAL(xa->flavor, TYPE_ALIAS);

	CU_ASSERT_EQUAL_FATAL(sepol_type_key_create(handle, "XA", &key), 0);
	CU_ASSERT_EQUAL(sepol_type_query(handle, &mod, key, &rec), 0);
	CU_ASSERT_PTR_NOT_NULL(rec);
	if (rec) {
		CU_ASSERT_EQUAL(sepol_type_get_flavor(rec), SEPOL_TYPE_ALIAS);
		CU_ASSERT_STRING_EQUAL(sepol_type_get_alias_of(rec), "TYPE1");
		CU_ASSERT_FALSE(
			sepol_type_has_flag(rec, SEPOL_TYPE_FLAGS_PERMISSIVE));
		sepol_type_free(rec);
		rec = NULL;
	}

	/* The flags of the primary type. */
	type1->flags |= TYPE_FLAGS_PERMISSIVE;
	CU_ASSERT_EQUAL(sepol_type_query(handle, &mod, key, &rec), 0);
	CU_ASSERT_PTR_NOT_NULL(rec);
	if (rec) {
		CU_ASSERT_TRUE(
			sepol_type_has_flag(rec, SEPOL_TYPE_FLAGS_PERMISSIVE));
		sepol_type_free(rec);
	}
	sepol_type_key_free(key);
	policydb_destroy(&mod.p);
}

/* An alias without bounds of its own reports those of its primary type. */
void test_iter_types_alias_bounds(void)
{
	type_datum_t *type1 =
		hashtab_search(iter_policy->p.p_types.table, "TYPE1");
	type_datum_t *type2 =
		hashtab_search(iter_policy->p.p_types.table, "TYPE2");
	sepol_type_key_t *key = NULL;
	sepol_type_t *rec = NULL;

	CU_ASSERT_PTR_NOT_NULL_FATAL(type1);
	CU_ASSERT_PTR_NOT_NULL_FATAL(type2);
	CU_ASSERT_EQUAL_FATAL(type1->bounds, 0);
	type1->bounds = type2->s.value;

	CU_ASSERT_EQUAL_FATAL(sepol_type_key_create(handle, "ALIAS1", &key), 0);
	CU_ASSERT_EQUAL(sepol_type_query(handle, iter_policy, key, &rec), 0);
	CU_ASSERT_PTR_NOT_NULL(rec);
	if (rec) {
		CU_ASSERT_PTR_NOT_NULL(sepol_type_get_bounds(rec));
		if (sepol_type_get_bounds(rec))
			CU_ASSERT_STRING_EQUAL(sepol_type_get_bounds(rec),
					       "TYPE2");
		sepol_type_free(rec);
	}
	sepol_type_key_free(key);
	type1->bounds = 0;
}
