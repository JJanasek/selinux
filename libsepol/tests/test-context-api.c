#include "test-context-api.h"

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <CUnit/CUnit.h>

#include <sepol/context.h>
#include <sepol/handle.h>
#include <sepol/policydb.h>
#include <sepol/policydb/hashtab.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/services.h>
#include <sepol/policydb/sidtab.h>
#include <sepol/sid_table.h>

#include "parse_util.h"

/*
 * Reinstalls the library's built-in default SID table; see src/private.h.
 * Used instead of sepol_set_sidtab(NULL) below, because the rest of
 * services.c relies on the process-global sidtab never being NULL.
 */
extern void sepol_reset_sidtab(void);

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

static void test_sid_to_context_record(void)
{
	sidtab_t sidtab;

	memset(&sidtab, 0, sizeof(sidtab));
	CU_ASSERT_EQUAL(policydb_load_isids(&policy->p, &sidtab), 0);

	sepol_set_policydb(&policy->p);
	sepol_set_sidtab(&sidtab);

	const char *ctxstr = mls ? "USER1:ROLE1:TYPE1:s0" : "USER1:ROLE1:TYPE1";
	sepol_security_id_t sid;

	/*
	 * Nothing from here to the cleanup below may be fatal: `sidtab` is
	 * a stack local that is currently installed as the process-global
	 * table, so a longjmp out of this function would skip the
	 * sepol_reset_sidtab() below and leave the global pointing into a
	 * popped stack frame for every later test to trip over.
	 */
	int rc = sepol_context_to_sid(ctxstr, strlen(ctxstr) + 1, &sid);
	CU_ASSERT_EQUAL(rc, 0);

	sepol_context_t *rec = NULL;

	if (rc == 0) {
		CU_ASSERT_EQUAL(sepol_sid_to_context_record(handle, sid, &rec),
				0);
		CU_ASSERT_PTR_NOT_NULL(rec);
	}

	if (rec) {
		CU_ASSERT_STRING_EQUAL(sepol_context_get_user(rec), "USER1");
		CU_ASSERT_STRING_EQUAL(sepol_context_get_role(rec), "ROLE1");
		CU_ASSERT_STRING_EQUAL(sepol_context_get_type(rec), "TYPE1");
	}

	sepol_context_free(rec);
	/*
	 * `sidtab` is a local, so it must not stay installed past this
	 * point -- but installing NULL instead would leave the process
	 * global in the state the rest of services.c is documented never
	 * to see (sepol_sidtab_init()/shutdown() dereference it). Put the
	 * library's own default back, the same thing sepol_sid_table_free()
	 * does.
	 */
	sepol_reset_sidtab();
	sepol_sidtab_destroy(&sidtab);
}

static void test_sid_table_activate(void)
{
	sepol_sid_table_t *st = sepol_sid_table_new();
	sepol_sid_table_t *st2;

	CU_ASSERT_PTR_NOT_NULL_FATAL(st);
	CU_ASSERT_EQUAL(sepol_sid_table_load_isids(st, policy), 0);

	sepol_set_policydb(&policy->p);
	CU_ASSERT_EQUAL(sepol_sid_table_activate(st), 0);

	st2 = sepol_sid_table_new();
	/*
	 * Non-fatal from here on: `st` is allocated and currently
	 * activated as the process-global table, so a longjmp would both
	 * leak it and leave the global installed past the end of the test.
	 */
	CU_ASSERT_PTR_NOT_NULL(st2);
	if (!st2) {
		sepol_sid_table_free(st);
		return;
	}
	CU_ASSERT_EQUAL(sepol_sid_table_load_isids(st2, policy), 0);
	CU_ASSERT_EQUAL(sepol_sid_table_activate(st2), 0);

	sepol_sid_table_free(st);

	const char *ctxstr = mls ? "USER1:ROLE1:TYPE1:s0" : "USER1:ROLE1:TYPE1";
	sepol_security_id_t sid;

	CU_ASSERT_EQUAL(sepol_context_to_sid(ctxstr, strlen(ctxstr) + 1, &sid),
			0);

	sepol_context_t *rec = NULL;
	CU_ASSERT_EQUAL(sepol_sid_to_context_record(handle, sid, &rec), 0);
	CU_ASSERT_PTR_NOT_NULL(rec);
	sepol_context_free(rec);

	sepol_sid_table_free(st2);
}

/*
 * Look up the numeric SID of a declared initial SID by name directly from
 * the policy's OCON_ISID ocontext list, rather than trying to (re)derive it
 * via sepol_context_to_sid(): that function resolves against whatever
 * sidtab happens to be globally installed at the time, and if the exact
 * context string isn't already present there, it *allocates a brand new,
 * dynamic SID* rather than an error. Since
 * sepol_policydb_sid_to_context_string()/_record() (via
 * policydb_sid_lookup_context()) only ever resolve SIDs against a sidtab
 * rebuilt strictly from the policy's *declared* initial SIDs
 * (policydb_load_isids()), a dynamically-minted SID that happens not to
 * match any declared initial SID's context would never be found there --
 * that's a test-construction bug, not a libsepol bug. Reading the SID
 * number straight out of the policy's own ocontexts list sidesteps that
 * mismatch entirely.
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
	 * Under MLS, resolve the dedicated "isid_mls_cat" initial SID, whose
	 * context carries an actual (non-empty) category set: policydb_sid_
	 * lookup_context() copies the resolved context's MLS range out of a
	 * temporary sidtab that it destroys before returning, and a category
	 * set is the only field of context_struct_t that owns its own heap
	 * allocation (an ebitmap). A context with an empty category set
	 * would not exercise that allocation at all and would silently pass
	 * even if the copy were a shallow one sharing (and thus later
	 * dangling into) the destroyed sidtab's freed ebitmap nodes.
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
 * define. sepol_sidtab_search() maps an unknown SID to the unlabeled SID, so
 * without an exact-match check a policy that defines "unlabeled" answered
 * every unknown SID with the unlabeled context. The shared fixture defines
 * no such initial SID, so one is added to the loaded policy for the
 * duration of this test.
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

/*
 * sepol_sid_table_activate() installs the global sidtab independently of
 * the global policydb, so the two can be mismatched. Resolving a SID
 * against a policydb whose reverse-lookup indexes were never built must
 * fail cleanly: before context_to_record() was given its index guard it
 * indexed p_user_val_to_name[] unconditionally and segfaulted here.
 */
static void test_sid_to_context_record_unindexed_policydb(void)
{
	sepol_policydb_t *fresh = NULL;
	sepol_sid_table_t *st = sepol_sid_table_new();

	CU_ASSERT_PTR_NOT_NULL_FATAL(st);

	/* Non-fatal from here: `st` is live. */
	CU_ASSERT_EQUAL(sepol_policydb_create(&fresh), 0);
	if (!fresh) {
		sepol_sid_table_free(st);
		return;
	}

	CU_ASSERT_EQUAL(sepol_sid_table_load_isids(st, policy), 0);

	sepol_set_policydb(&policy->p);
	CU_ASSERT_EQUAL(sepol_sid_table_activate(st), 0);

	const char *ctxstr = mls ? "USER1:ROLE1:TYPE1:s0" : "USER1:ROLE1:TYPE1";
	sepol_security_id_t sid;
	CU_ASSERT_EQUAL(sepol_context_to_sid(ctxstr, strlen(ctxstr) + 1, &sid),
			0);

	/*
	 * Now point the global policydb at a freshly created one, which has
	 * no name indexes, while leaving the populated sidtab active.
	 */
	sepol_set_policydb(&fresh->p);

	sepol_context_t *rec = (sepol_context_t *)(uintptr_t)0xdeadbeef;
	CU_ASSERT_NOT_EQUAL(sepol_sid_to_context_record(handle, sid, &rec), 0);
	CU_ASSERT_PTR_NULL(rec);

	sepol_set_policydb(&policy->p);
	sepol_sid_table_free(st);
	sepol_policydb_free(fresh);
}

int context_api_add_tests(CU_pSuite suite)
{
	if (CU_add_test(suite, "values_to_context_string",
			test_values_to_context_string) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "values_to_context_record",
			test_values_to_context_record) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "sid_to_context_record",
			test_sid_to_context_record) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "sid_table_activate", test_sid_table_activate) ==
	    NULL)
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
	if (CU_add_test(suite, "sid_to_context_record_unindexed_policydb",
			test_sid_to_context_record_unindexed_policydb) == NULL)
		return CU_get_error();
	return 0;
}
