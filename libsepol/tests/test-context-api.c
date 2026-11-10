#include "test-context-api.h"

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <CUnit/CUnit.h>

#include <sepol/context.h>
#include <sepol/context_record.h>
#include <sepol/handle.h>
#include <sepol/policydb.h>
#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/hashtab.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/services.h>

#include "parse_util.h"

extern int mls;

static sepol_handle_t *handle;
static sepol_policydb_t *policy;

int context_api_test_init(void)
{
	char filename[PATH_MAX];

	handle = sepol_handle_create();
	if (!handle)
		return -1;

	if (sepol_policydb_create(&policy)) {
		sepol_handle_destroy(handle);
		handle = NULL;
		return -1;
	}

	policydb_t *p = &policy->p;
	p->policy_type = POLICY_BASE;
	p->policyvers = MOD_POLICYDB_VERSION_MAX;
	p->mls = mls;

	if (snprintf(filename, PATH_MAX, "policies/test-iter/%s%s", "iter.conf",
		     mls ? ".mls" : ".std") < 0)
		goto err;

	if (read_source_policy(p, filename, "test-context-api"))
		goto err;

	return 0;

err:
	sepol_policydb_free(policy);
	policy = NULL;
	sepol_handle_destroy(handle);
	handle = NULL;
	return -1;
}

int context_api_test_cleanup(void)
{
	/*
	 * Tests in this suite install `policy` as the process-global active
	 * policydb via sepol_set_policydb(). Reset it before freeing the
	 * policydb so no dangling global pointer is left behind for other
	 * test suites (or later runs) to dereference.
	 */
	sepol_set_policydb(NULL);
	sepol_policydb_free(policy);
	sepol_handle_destroy(handle);
	return 0;
}

static void test_values_to_context_string(void)
{
	policydb_t *p = &policy->p;
	user_datum_t *u =
		hashtab_search(p->p_users.table, (hashtab_key_t) "USER1");
	role_datum_t *r =
		hashtab_search(p->p_roles.table, (hashtab_key_t) "ROLE1");
	type_datum_t *t =
		hashtab_search(p->p_types.table, (hashtab_key_t) "TYPE1");

	CU_ASSERT_PTR_NOT_NULL_FATAL(u);
	CU_ASSERT_PTR_NOT_NULL_FATAL(r);
	CU_ASSERT_PTR_NOT_NULL_FATAL(t);

	char *str = NULL;
	size_t len = 0;
	const char *mls_part = mls ? "s0" : NULL;

	CU_ASSERT_EQUAL(sepol_values_to_context_string(
				handle, policy, u->s.value, r->s.value,
				t->s.value, mls_part, &str, &len),
			0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(str);

	if (!mls) {
		CU_ASSERT_STRING_EQUAL(str, "USER1:ROLE1:TYPE1");
	} else {
		CU_ASSERT(strncmp(str, "USER1:ROLE1:TYPE1:", 18) == 0);
		CU_ASSERT(strlen(str) > 18);
	}

	free(str);
}

static void test_values_to_context_record(void)
{
	policydb_t *p = &policy->p;
	user_datum_t *u =
		hashtab_search(p->p_users.table, (hashtab_key_t) "USER1");
	role_datum_t *r =
		hashtab_search(p->p_roles.table, (hashtab_key_t) "ROLE1");
	type_datum_t *t =
		hashtab_search(p->p_types.table, (hashtab_key_t) "TYPE1");

	CU_ASSERT_PTR_NOT_NULL_FATAL(u);
	CU_ASSERT_PTR_NOT_NULL_FATAL(r);
	CU_ASSERT_PTR_NOT_NULL_FATAL(t);

	sepol_context_t *rec = NULL;
	const char *mls_part = mls ? "s0" : NULL;

	CU_ASSERT_EQUAL(sepol_values_to_context_record(
				handle, policy, u->s.value, r->s.value,
				t->s.value, mls_part, &rec),
			0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(rec);

	CU_ASSERT_STRING_EQUAL(sepol_context_get_user(rec), "USER1");
	CU_ASSERT_STRING_EQUAL(sepol_context_get_role(rec), "ROLE1");
	CU_ASSERT_STRING_EQUAL(sepol_context_get_type(rec), "TYPE1");
	if (mls) {
		CU_ASSERT_PTR_NOT_NULL(sepol_context_get_mls(rec));
		CU_ASSERT(strlen(sepol_context_get_mls(rec)) > 0);
	}

	sepol_context_free(rec);
}

/*
 * Read the SID of a declared initial SID from the policy itself;
 * sepol_context_to_sid() would mint a new dynamic SID instead.
 */
static sepol_security_id_t find_isid(const char *name)
{
	const ocontext_t *c;

	for (c = policy->p.ocontexts[OCON_ISID]; c; c = c->next) {
		if (!strcmp(c->u.name, name))
			return c->sid[0];
	}
	CU_FAIL_FATAL("initial SID not found in test policy");
	return 0;
}

static void test_policydb_sid_to_context_without_globals(void)
{
	/*
	 * Under MLS, resolve "isid_mls_cat", whose context has a non-empty
	 * category set, so the MLS part of the conversion is exercised.
	 */
	const char *ctxstr = mls ? "USER1:ROLE1:TYPE1:s0:c0,c1" :
				   "USER1:ROLE1:TYPE1";
	sepol_security_id_t sid = find_isid(mls ? "isid_mls_cat" : "kernel");
	char *str = NULL;
	size_t len = 0;
	sepol_context_t *rec = NULL;

	CU_ASSERT_EQUAL(sepol_policydb_sid_to_context_string(handle, policy,
							     sid, &str, &len),
			0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(str);
	CU_ASSERT_STRING_EQUAL(str, ctxstr);
	free(str);

	CU_ASSERT_EQUAL(sepol_policydb_sid_to_context_record(handle, policy,
							     sid, &rec),
			0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(rec);
	CU_ASSERT_STRING_EQUAL(sepol_context_get_user(rec), "USER1");
	if (mls) {
		CU_ASSERT_PTR_NOT_NULL(sepol_context_get_mls(rec));
		CU_ASSERT_STRING_EQUAL(sepol_context_get_mls(rec), "s0:c0,c1");
	}
	sepol_context_free(rec);
}

/*
 * The policydb-only resolvers must fail for a SID the policy does not
 * define, even when the policy defines the "unlabeled" initial SID, which the
 * kernel (and sepol_sidtab_search()) substitutes for an unknown SID. The
 * shared fixture defines no such initial SID, so one is added to the loaded
 * policy for the duration of this test.
 */
/* Kernel-fixed value of the unlabeled initial SID (src/flask.h is private). */
#define TEST_SECINITSID_UNLABELED 3

static void test_policydb_sid_to_context_unknown_sid(void)
{
	const sepol_security_id_t unknown[] = { 0, 100, 0xffffffffU };
	ocontext_t *unl;
	ocontext_t *first = policy->p.ocontexts[OCON_ISID];
	size_t i;

	CU_ASSERT_PTR_NOT_NULL_FATAL(first);
	unl = calloc(1, sizeof(*unl));
	CU_ASSERT_PTR_NOT_NULL_FATAL(unl);
	unl->u.name = strdup("unlabeled");
	CU_ASSERT_PTR_NOT_NULL_FATAL(unl->u.name);
	unl->sid[0] = TEST_SECINITSID_UNLABELED;
	CU_ASSERT_EQUAL_FATAL(context_cpy(&unl->context[0], &first->context[0]),
			      0);
	unl->next = first;
	policy->p.ocontexts[OCON_ISID] = unl;

	/* The defined unlabeled SID itself still resolves. */
	{
		char *str = NULL;
		size_t len = 0;

		CU_ASSERT_EQUAL(sepol_policydb_sid_to_context_string(
					NULL, policy, TEST_SECINITSID_UNLABELED,
					&str, &len),
				0);
		free(str);
	}

	for (i = 0; i < sizeof(unknown) / sizeof(unknown[0]); i++) {
		char *str = NULL;
		size_t len = 0;
		sepol_context_t *rec = NULL;

		CU_ASSERT_NOT_EQUAL(sepol_policydb_sid_to_context_string(
					    NULL, policy, unknown[i], &str,
					    &len),
				    0);
		CU_ASSERT_PTR_NULL(str);
		CU_ASSERT_NOT_EQUAL(sepol_policydb_sid_to_context_record(
					    NULL, policy, unknown[i], &rec),
				    0);
		CU_ASSERT_PTR_NULL(rec);
	}

	policy->p.ocontexts[OCON_ISID] = first;
	context_destroy(&unl->context[0]);
	free(unl->u.name);
	free(unl);
}

/*
 * A context whose MLS level names a sensitivity the policy does not define
 * must be refused, not formatted: the name lookup indexes
 * p_sens_val_to_name[sens - 1] unchecked, so sensitivity 0 (a SID table
 * loaded from a non-MLS policy, resolved against an MLS one) read before the
 * array and any value past the end read out of bounds.
 */
static void test_policydb_sid_to_context_bad_mls_level(void)
{
	const sepol_security_id_t sid = find_isid("isid_mls_cat");
	ocontext_t *c;
	const uint32_t bad[] = { 0, 1000000 };
	size_t i;
	int l;

	if (!mls)
		return;

	for (c = policy->p.ocontexts[OCON_ISID]; c; c = c->next) {
		if (c->sid[0] == sid)
			break;
	}
	CU_ASSERT_PTR_NOT_NULL_FATAL(c);

	for (l = 0; l < 2; l++) {
		for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
			const uint32_t saved =
				c->context[0].range.level[l].sens;
			char *str = NULL;
			size_t len = 0;
			sepol_context_t *rec = NULL;

			c->context[0].range.level[l].sens = bad[i];
			CU_ASSERT_NOT_EQUAL(
				sepol_policydb_sid_to_context_string(
					NULL, policy, sid, &str, &len),
				0);
			CU_ASSERT_PTR_NULL(str);
			CU_ASSERT_NOT_EQUAL(
				sepol_policydb_sid_to_context_record(
					NULL, policy, sid, &rec),
				0);
			CU_ASSERT_PTR_NULL(rec);
			c->context[0].range.level[l].sens = saved;
		}
	}

	/* Restored: the context resolves again. */
	{
		char *str = NULL;
		size_t len = 0;

		CU_ASSERT_EQUAL(sepol_policydb_sid_to_context_string(
					NULL, policy, sid, &str, &len),
				0);
		free(str);
	}
}

static void check_sid_fails(sepol_security_id_t sid)
{
	char *str = NULL;
	size_t len = 0;
	sepol_context_t *rec = NULL;

	CU_ASSERT_NOT_EQUAL(sepol_policydb_sid_to_context_string(
				    NULL, policy, sid, &str, &len),
			    0);
	CU_ASSERT_PTR_NULL(str);
	CU_ASSERT_NOT_EQUAL(sepol_policydb_sid_to_context_record(NULL, policy,
								 sid, &rec),
			    0);
	CU_ASSERT_PTR_NULL(rec);
}

/*
 * A value in range does not guarantee that its name is there: a name slot
 * that was never filled (a gap in a damaged or partly built index) makes
 * the lookup fail instead of crashing.
 */
static void test_policydb_sid_to_context_missing_name(void)
{
	ocontext_t *c = policy->p.ocontexts[OCON_ISID];
	char **slots[5];
	size_t i, n = 0;
	ebitmap_node_t *node;
	unsigned int bit;

	/* With MLS, use the initial SID whose context has categories. */
	if (mls) {
		const sepol_security_id_t sid = find_isid("isid_mls_cat");

		for (; c; c = c->next) {
			if (c->sid[0] == sid)
				break;
		}
	}
	CU_ASSERT_PTR_NOT_NULL_FATAL(c);
	slots[n++] = &policy->p.p_user_val_to_name[c->context[0].user - 1];
	slots[n++] = &policy->p.p_role_val_to_name[c->context[0].role - 1];
	slots[n++] = &policy->p.p_type_val_to_name[c->context[0].type - 1];
	if (mls) {
		slots[n++] = &policy->p.p_sens_val_to_name
				      [c->context[0].range.level[0].sens - 1];
		ebitmap_for_each_positive_bit(&c->context[0].range.level[1].cat,
					      node, bit) {
			slots[n++] = &policy->p.p_cat_val_to_name[bit];
			break;
		}
	}

	CU_ASSERT_EQUAL(n, mls ? 5 : 3);
	for (i = 0; i < n; i++) {
		char *saved = *slots[i];

		*slots[i] = NULL;
		check_sid_fails(c->sid[0]);
		*slots[i] = saved;
	}

	/* Restored: the context resolves again. */
	{
		char *str = NULL;
		size_t len = 0;
		sepol_context_t *rec = NULL;

		CU_ASSERT_EQUAL(sepol_policydb_sid_to_context_string(
					NULL, policy, c->sid[0], &str, &len),
				0);
		free(str);
		CU_ASSERT_EQUAL(sepol_policydb_sid_to_context_record(
					NULL, policy, c->sid[0], &rec),
				0);
		sepol_context_free(rec);
	}
}

int context_api_add_tests(CU_pSuite suite)
{
	if (CU_add_test(suite, "values_to_context_string",
			test_values_to_context_string) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "values_to_context_record",
			test_values_to_context_record) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "policydb_sid_to_context_without_globals",
			test_policydb_sid_to_context_without_globals) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "policydb_sid_to_context_unknown_sid",
			test_policydb_sid_to_context_unknown_sid) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "policydb_sid_to_context_bad_mls_level",
			test_policydb_sid_to_context_bad_mls_level) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "policydb_sid_to_context_missing_name",
			test_policydb_sid_to_context_missing_name) == NULL)
		return CU_get_error();
	return 0;
}
