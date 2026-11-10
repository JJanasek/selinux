#include "test-iter-users.h"
#include "helpers.h"
#include <sepol/handle.h>
#include <sepol/policydb.h>
#include <sepol/types.h>
#include <sepol/user_record.h>
#include <sepol/users.h>
#include <CUnit/CUnit.h>
#include <stdint.h>
#include <stdlib.h>

extern sepol_handle_t *handle;
extern sepol_policydb_t *empty_policy;
extern sepol_policydb_t *iter_policy;

struct expected_user {
	int seen;

	const char *name;
	const char *mls_level;
	const char *mls_range;
	size_t nroles;
	const char *roles[32];
};

struct expected_user expected_users[] = {
	{ 0, "USER1", "s0", "s0-s0:c0.c3", 1, { "ROLE1" } },
	{ 0, NULL, NULL, NULL, 0, {} },
};

static void unseen(void)
{
	for (struct expected_user *e = expected_users; e->name; e++) {
		e->seen = 0;
	}
}

static void seen(sepol_user_t *item)
{
	const char *actual_name = sepol_user_get_name(item);
	const char *actual_mls_level = sepol_user_get_mlslevel(item);
	const char *actual_mls_range = sepol_user_get_mlsrange(item);
	uint32_t nactual_roles;
	const char **actual_roles;
	/*
	 * Deliberately non-fatal, for the same reason as seen() in
	 * test-iter-types.c: this runs inside the walk loop of
	 * test_iter_users_non_empty(), which still owns the live iterator
	 * and the current item, so a CU_ASSERT_*_FATAL here would longjmp
	 * past sepol_user_free(item) and sepol_user_iter_destroy().
	 */
	int rc = sepol_user_get_roles(handle, item, &actual_roles,
				      &nactual_roles);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc)
		return;

	struct expected_user *e;
	for (e = expected_users; e->name; e++) {
		if (!strcmp(actual_name, e->name))
			break;
	}
	CU_ASSERT_PTR_NOT_NULL(e->name);
	if (!e->name) {
		free(actual_roles);
		return;
	}
	e->seen = 1;

	if (iter_policy->p.mls) {
		CU_ASSERT_STRING_EQUAL(actual_mls_level, e->mls_level);
		CU_ASSERT_STRING_EQUAL(actual_mls_range, e->mls_range);
	}

	CU_ASSERT_EQUAL(nactual_roles, e->nroles);
	/* qsort()'s base is declared nonnull; skip the call entirely for
	 * an empty (possibly NULL) array rather than relying on nmemb==0
	 * making the NULL harmless. */
	if (nactual_roles > 0)
		qsort(actual_roles, nactual_roles, sizeof(char *), qstrcmp);
	for (size_t i = 0; i < nactual_roles && i < e->nroles; i++) {
		CU_ASSERT_STRING_EQUAL(actual_roles[i], e->roles[i]);
	}

	free(actual_roles);
}

void test_iter_users_empty(void)
{
	int has_next;
	unseen();
	sepol_user_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_user_iter_create(handle, empty_policy, &iter), 0);

	sepol_user_t *item;
	CU_ASSERT_EQUAL(sepol_user_iter_next(handle, iter, &item, &has_next),
			0);
	CU_ASSERT_PTR_NULL(item);
	CU_ASSERT_EQUAL(has_next, 0);
	/* all values after end should return NULL as item */
	CU_ASSERT_EQUAL(sepol_user_iter_next(handle, iter, &item, &has_next),
			0);
	CU_ASSERT_PTR_NULL(item);
	CU_ASSERT_EQUAL(has_next, 0);

	sepol_user_iter_destroy(iter);
}

void test_iter_users_non_empty(void)
{
	int has_next;
	unseen();
	sepol_user_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_user_iter_create(handle, iter_policy, &iter), 0);
	CU_ASSERT_EQUAL(sepol_user_iter_get_count(NULL), 0);
	size_t expected = sepol_user_iter_get_count(iter);
	CU_ASSERT(expected > 0);

	sepol_user_t *item;
	size_t walked = 0;
	while (1) {
		CU_ASSERT_EQUAL(sepol_user_iter_next(handle, iter, &item,
						     &has_next),
				0);
		if (!has_next)
			break;
		CU_ASSERT_PTR_NOT_NULL(item);
		walked++;
		seen(item);
		sepol_user_free(item);
	}
	CU_ASSERT_EQUAL(walked, expected);
	CU_ASSERT_EQUAL(sepol_user_iter_next(handle, iter, &item, &has_next),
			0);
	CU_ASSERT_PTR_NULL(item);
	CU_ASSERT_EQUAL(has_next, 0);

	for (struct expected_user *e = expected_users; e->name; e++) {
		CU_ASSERT_TRUE(e->seen);
	}

	sepol_user_iter_destroy(iter);
}

/*
 * In a module every user, and in a base a user that the policy only
 * requires, has no expanded default level: exp_dfltlevel is zero. Such a
 * user is returned without MLS fields by sepol_user_query_by_value() and
 * sepol_user_iter_next(). In a kernel policydb, and for a level the policy
 * does not define, it is an error.
 */
void test_iter_users_unexpanded_mls(void)
{
	policydb_t *p = &iter_policy->p;
	user_datum_t *datum;
	sepol_user_t *rec = NULL;
	uint32_t saved_sens;
	uint32_t saved_type;

	if (!p->mls)
		return;

	CU_ASSERT_PTR_NOT_NULL_FATAL(p->user_val_to_struct);
	datum = p->user_val_to_struct[0];
	CU_ASSERT_PTR_NOT_NULL_FATAL(datum);
	saved_sens = datum->exp_dfltlevel.sens;
	saved_type = p->policy_type;

	/* Unexpanded module user: returned, with no MLS level or range. */
	datum->exp_dfltlevel.sens = 0;
	p->policy_type = POLICY_MOD;
	CU_ASSERT_EQUAL(sepol_user_query_by_value(handle, iter_policy, 1, &rec),
			0);
	CU_ASSERT_PTR_NOT_NULL(rec);
	if (rec) {
		CU_ASSERT_PTR_NULL(sepol_user_get_mlslevel(rec));
		CU_ASSERT_PTR_NULL(sepol_user_get_mlsrange(rec));
		sepol_user_free(rec);
		rec = NULL;
	}

	/*
	 * In a base policydb a user that the policy only requires has no
	 * level either; it is returned the same way.
	 */
	p->policy_type = POLICY_BASE;
	CU_ASSERT_EQUAL(sepol_user_query_by_value(handle, iter_policy, 1, &rec),
			0);
	CU_ASSERT_PTR_NOT_NULL(rec);
	if (rec) {
		CU_ASSERT_PTR_NULL(sepol_user_get_mlslevel(rec));
		CU_ASSERT_PTR_NULL(sepol_user_get_mlsrange(rec));
		sepol_user_free(rec);
		rec = NULL;
	}

	/* The same value in a kernel policydb is corrupt, not unexpanded. */
	p->policy_type = POLICY_KERN;
	CU_ASSERT_NOT_EQUAL(
		sepol_user_query_by_value(handle, iter_policy, 1, &rec), 0);
	CU_ASSERT_PTR_NULL(rec);

	/* A sensitivity past the end of the policy's table. */
	datum->exp_dfltlevel.sens = 1000000;
	CU_ASSERT_NOT_EQUAL(
		sepol_user_query_by_value(handle, iter_policy, 1, &rec), 0);
	CU_ASSERT_PTR_NULL(rec);

	datum->exp_dfltlevel.sens = saved_sens;
	p->policy_type = saved_type;
}
