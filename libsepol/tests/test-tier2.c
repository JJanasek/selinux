#include "test-tier2.h"

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

#include <CUnit/CUnit.h>

#include <sepol/av_rule.h>
#include <sepol/booleans.h>
#include <sepol/cat_set.h>
#include <sepol/classes.h>
#include <sepol/common_perm.h>
#include <sepol/context.h>
#include <sepol/context_record.h>
#include <sepol/filename_trans.h>
#include <sepol/users.h>
#include <sepol/constants.h>
#include <sepol/handle.h>
#include <sepol/mls_iter.h>
#include <sepol/ocontext.h>
#include <sepol/permissive.h>
#include <sepol/polcap.h>
#include <sepol/policydb.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/hashtab.h>
#include <sepol/policydb/link.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/sidtab.h>
#include <sepol/range_trans.h>
#include <sepol/role_record.h>
#include <sepol/role_rule.h>
#include <sepol/roles.h>
#include <sepol/sid_table.h>
#include <sepol/type_record.h>
#include <sepol/types.h>

#include "parse_util.h"

extern int mls;

static sepol_handle_t *handle;
static sepol_policydb_t *policy;
static policydb_t basemod;

/* Drains and destroys a category-set iterator returned by one of the
 * ocontext `_get_mls_range_{low,high}_cat()` getters, sanity-checking
 * that iteration itself is well-formed. The fixture's ocontext entries
 * all use a bare `s0` MLS level (no explicit category list), so the
 * iterator is expected to be empty; this only exercises the
 * create/next/destroy plumbing for the getter in question. */
static void drain_cat_iter(sepol_cat_set_iter_t *cat_iter)
{
	uint32_t cat_val;
	int has_next;

	/*
	 * Deliberately non-fatal: every caller invokes this while its own
	 * outer ocontext iterator is still open and destroyed only at the
	 * end of the test. A CU_ASSERT_*_FATAL() here would longjmp past
	 * that destroy and leak the outer iterator on top of the reported
	 * failure, which the ASan CI job would then flag as a second,
	 * unrelated-looking error. Report and return instead; the same
	 * reasoning is spelled out in test_range_trans_mls_cat() below.
	 */
	CU_ASSERT_PTR_NOT_NULL(cat_iter);
	if (!cat_iter)
		return;
	/*
	 * For the same reason, the _get_*_cat() call that produces
	 * `cat_iter` must itself be asserted non-fatally by the caller. A
	 * NULL here is handled above, so a failed getter costs one
	 * reported assertion and nothing else.
	 */

	CU_ASSERT_EQUAL(sepol_cat_set_iter_next(handle, cat_iter, &cat_val,
						&has_next),
			0);
	CU_ASSERT_EQUAL(has_next, 0);
	sepol_cat_set_iter_destroy(cat_iter);
}

int tier2_test_init(void)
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

	if (read_source_policy(&basemod, filename, "test-tier2"))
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

int tier2_test_cleanup(void)
{
	sepol_policydb_free(policy);
	policydb_destroy(&basemod);
	sepol_handle_destroy(handle);
	return 0;
}

/*
 * Non-fatal: several callers below look these values up after creating an
 * iterator, so a longjmp from in here would skip their *_iter_destroy()
 * and leak it. Symbol values are 1-based, so 0 is never a legitimate
 * answer -- returning it makes whichever comparison the caller was about
 * to perform fail and be reported, in addition to the assert here.
 */
static uint32_t role_value(const char *name)
{
	role_datum_t *d = hashtab_search(policy->p.p_roles.table, name);
	CU_ASSERT_PTR_NOT_NULL(d);
	return d ? d->s.value : 0;
}

static uint32_t type_value(const char *name)
{
	type_datum_t *d = hashtab_search(policy->p.p_types.table, name);
	CU_ASSERT_PTR_NOT_NULL(d);
	return d ? d->s.value : 0;
}

static uint32_t class_value(const char *name)
{
	class_datum_t *d = hashtab_search(policy->p.p_classes.table, name);
	CU_ASSERT_PTR_NOT_NULL(d);
	return d ? d->s.value : 0;
}

static uint32_t user_value(const char *name)
{
	user_datum_t *d = hashtab_search(policy->p.p_users.table, name);
	CU_ASSERT_PTR_NOT_NULL(d);
	return d ? d->s.value : 0;
}

static uint32_t perm_value(const class_datum_t *cls, const char *name)
{
	perm_datum_t *d = hashtab_search(cls->permissions.table, name);
	if (!d && cls->comdatum)
		d = hashtab_search(cls->comdatum->permissions.table, name);
	CU_ASSERT_PTR_NOT_NULL(d);
	return d ? d->s.value : 0;
}

static void test_role_allow_iter(void)
{
	sepol_role_allow_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_role_allow_iter_create(handle, policy, &iter), 0);

	uint32_t role1_val = role_value("ROLE1");
	uint32_t role2_val = role_value("ROLE2");
	uint32_t role, new_role;
	int count = 0, found = 0;

	while (1) {
		int has_next;
		int rc = sepol_role_allow_iter_next(handle, iter, &role,
						    &new_role, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		count++;
		if (role == role1_val && new_role == role2_val)
			found = 1;
	}
	CU_ASSERT(count >= 1);
	CU_ASSERT(found);

	sepol_role_allow_iter_destroy(iter);
}

static void test_role_trans_iter(void)
{
	sepol_role_trans_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_role_trans_iter_create(handle, policy, &iter), 0);

	uint32_t role1_val = role_value("ROLE1");
	uint32_t type1_val = type_value("TYPE1");
	uint32_t class01_val = class_value("CLASS01");
	uint32_t role2_val = role_value("ROLE2");
	uint32_t role, type, tclass, new_role;
	int count = 0, found = 0;

	while (1) {
		int has_next;
		int rc = sepol_role_trans_iter_next(handle, iter, &role, &type,
						    &tclass, &new_role,
						    &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		count++;
		if (role == role1_val && type == type1_val &&
		    tclass == class01_val && new_role == role2_val)
			found = 1;
	}
	CU_ASSERT(count >= 1);
	CU_ASSERT(found);

	sepol_role_trans_iter_destroy(iter);
}

static void test_filename_trans_iter(void)
{
	sepol_filename_trans_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_filename_trans_iter_create(handle, policy, &iter), 0);

	uint32_t type1_val = type_value("TYPE1");
	uint32_t type2_val = type_value("TYPE2");
	uint32_t type3_val = type_value("TYPE3");
	uint32_t class01_val = class_value("CLASS01");
	uint32_t source_type, target_type, target_class, default_type;
	const char *filename;
	int count = 0;
	int found_t1 = 0, found_t3 = 0, found_t2 = 0;

	/*
	 * iter.conf declares three named filename transitions, all sharing
	 * the same (target=TYPE3, class=CLASS01, name="testfile") key:
	 *   type_transition TYPE1 TYPE3 : CLASS01 TYPE2 "testfile";
	 *   type_transition TYPE3 TYPE3 : CLASS01 TYPE2 "testfile";
	 *   type_transition TYPE2 TYPE3 : CLASS01 TYPE1 "testfile";
	 * The first two have the same default type, so libsepol stores them
	 * as one filename_trans_datum_t whose stypes ebitmap has two bits
	 * set; the third has a different default type and so becomes a
	 * second datum reached through that datum's ->next pointer. Walking
	 * all three therefore exercises both the multi-bit ebitmap walk and
	 * the ->next chain in filename_trans.c, neither of which a
	 * single-entry fixture reaches.
	 *
	 * The other (unnamed) type_transition rules in the fixture are plain
	 * type-transition av rules, not filename transitions, and must not
	 * show up here.
	 */
	while (1) {
		int has_next;
		int rc = sepol_filename_trans_iter_next(
			handle, iter, &source_type, &target_type, &target_class,
			&filename, &default_type, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next) {
			CU_ASSERT_PTR_NULL(filename);
			break;
		}
		count++;
		/* iter is live; do not longjmp past its destroy. */
		CU_ASSERT_PTR_NOT_NULL(filename);
		if (!filename)
			break;
		/* Every entry shares the same target, class and name. */
		CU_ASSERT_EQUAL(target_type, type3_val);
		CU_ASSERT_EQUAL(target_class, class01_val);
		CU_ASSERT_STRING_EQUAL(filename, "testfile");
		if (source_type == type1_val && default_type == type2_val)
			found_t1 = 1;
		else if (source_type == type3_val && default_type == type2_val)
			found_t3 = 1;
		else if (source_type == type2_val && default_type == type1_val)
			found_t2 = 1;
	}
	CU_ASSERT_EQUAL(count, 3);
	CU_ASSERT_EQUAL(sepol_filename_trans_iter_get_count(iter), 3);
	/* Both bits of the shared datum's stypes ebitmap... */
	CU_ASSERT(found_t1);
	CU_ASSERT(found_t3);
	/* ...and the datum behind ->next. */
	CU_ASSERT(found_t2);

	sepol_filename_trans_iter_destroy(iter);
}

static void test_range_trans_iter(void)
{
	sepol_range_trans_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_range_trans_iter_create(handle, policy, &iter), 0);

	uint32_t source_type, target_type, target_class;
	int count = 0;

	while (1) {
		int has_next;
		int rc = sepol_range_trans_iter_next(handle, iter, &source_type,
						     &target_type,
						     &target_class, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		count++;

		uint32_t low_sens = sepol_range_trans_iter_get_low_sens(iter);
		uint32_t high_sens = sepol_range_trans_iter_get_high_sens(iter);
		CU_ASSERT(low_sens > 0);
		CU_ASSERT(high_sens > 0);
		CU_ASSERT(high_sens >= low_sens);
	}

	if (mls) {
		CU_ASSERT(count >= 1);
	} else {
		CU_ASSERT_EQUAL(count, 0);
	}

	sepol_range_trans_iter_destroy(iter);
}

static void test_isid_iter(void)
{
	sepol_isid_iter_t *iter;
	int has_next;
	CU_ASSERT_EQUAL_FATAL(sepol_isid_iter_create(handle, policy, &iter), 0);
	CU_ASSERT_EQUAL(sepol_isid_iter_get_count(NULL), 0);
	size_t expected = sepol_isid_iter_get_count(iter);
	CU_ASSERT(expected > 0);

	uint32_t sid;
	size_t count = 0;

	while (1) {
		sid = 0xffffffff;
		int rc = sepol_isid_iter_next(handle, iter, &sid, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next) {
			/*
			 * Pins the exhaustion contract: *sid is cleared, not
			 * left holding the sentinel written above. This used
			 * to be the one iterator that did not clear its
			 * output.
			 */
			CU_ASSERT_EQUAL(sid, 0);
			break;
		}
		count++;

		uint32_t user = sepol_isid_iter_get_context_user(iter);
		uint32_t role = sepol_isid_iter_get_context_role(iter);
		uint32_t type = sepol_isid_iter_get_context_type(iter);
		CU_ASSERT(user > 0);
		CU_ASSERT(role > 0);
		CU_ASSERT(type > 0);

		if (mls) {
			uint32_t low_sens =
				sepol_isid_iter_get_mls_range_low_sens(iter);
			CU_ASSERT(low_sens > 0);
		}
	}
	CU_ASSERT_EQUAL(count, expected);
	CU_ASSERT(count >= 1);

	sepol_isid_iter_destroy(iter);
}

static void test_fsuse_iter(void)
{
	int has_next;
	sepol_fsuse_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(sepol_fsuse_iter_create(handle, policy, &iter),
			      0);

	const char *name;
	uint32_t behavior;
	int found_ext3 = 0, found_devpts = 0;

	while (1) {
		int rc = sepol_fsuse_iter_next(handle, iter, &name, &behavior,
					       &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT_PTR_NOT_NULL(name);

		uint32_t user = sepol_fsuse_iter_get_context_user(iter);
		CU_ASSERT(user > 0);

		if (strcmp(name, "ext3") == 0) {
			found_ext3 = 1;
			CU_ASSERT_EQUAL(behavior, SEPOL_SECURITY_FS_USE_XATTR);
		}
		if (strcmp(name, "devpts") == 0) {
			found_devpts = 1;
			CU_ASSERT_EQUAL(behavior, SEPOL_SECURITY_FS_USE_TRANS);
		}
	}
	CU_ASSERT(found_ext3);
	CU_ASSERT(found_devpts);

	sepol_fsuse_iter_destroy(iter);
}

static void test_genfscon_iter(void)
{
	int has_next;
	sepol_genfscon_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(sepol_genfscon_iter_create(handle, policy, &iter),
			      0);

	const char *fstype, *path;
	uint32_t sclass;
	int found_root = 0, found_sys = 0;

	while (1) {
		int rc = sepol_genfscon_iter_next(handle, iter, &fstype, &path,
						  &sclass, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT_PTR_NOT_NULL(fstype);

		uint32_t user = sepol_genfscon_iter_get_context_user(iter);
		uint32_t type = sepol_genfscon_iter_get_context_type(iter);
		CU_ASSERT(user > 0);
		CU_ASSERT(type > 0);

		if (strcmp(fstype, "proc") == 0) {
			if (strcmp(path, "/") == 0)
				found_root = 1;
			if (strcmp(path, "/sys") == 0)
				found_sys = 1;
		}
	}
	CU_ASSERT(found_root);
	CU_ASSERT(found_sys);

	sepol_genfscon_iter_destroy(iter);
}

static void test_polcap_iter(void)
{
	sepol_polcap_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(sepol_polcap_iter_create(handle, policy, &iter),
			      0);

	uint32_t cap_num;
	const char *cap_name;
	int found_netpeer = 0;

	while (1) {
		int has_next;
		cap_num = 0xffffffff;
		cap_name = (const char *)(uintptr_t)0xdeadbeef;
		int rc = sepol_polcap_iter_next(handle, iter, &cap_num,
						&cap_name, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next) {
			/*
			 * Pins the exhaustion contract: both outputs are
			 * cleared rather than left holding the sentinels
			 * written above. This iterator used not to clear
			 * either one.
			 */
			CU_ASSERT_EQUAL(cap_num, 0);
			CU_ASSERT_PTR_NULL(cap_name);
			break;
		}
		/*
		 * cap_name is NULL for a capability bit this build has no
		 * name for -- documented in polcap.h as the forward-compat
		 * case -- so it must be tested before use.
		 */
		if (cap_name && strcmp(cap_name, "network_peer_controls") == 0)
			found_netpeer = 1;
	}
	CU_ASSERT(found_netpeer);

	sepol_polcap_iter_destroy(iter);
}

static void test_common_iter(void)
{
	sepol_common_iter_t *iter;
	int has_next;
	CU_ASSERT_EQUAL_FATAL(sepol_common_iter_create(handle, policy, &iter),
			      0);

	const char *name;
	uint32_t value;
	int found_common1 = 0;
	uint32_t common1_value = 0;

	while (1) {
		int rc = sepol_common_iter_next(handle, iter, &name, &value,
						&has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT(value > 0);
		if (strcmp(name, "COMMON1") == 0) {
			found_common1 = 1;
			common1_value = value;
		}
	}
	CU_ASSERT(found_common1);
	sepol_common_iter_destroy(iter);

	if (!found_common1)
		return;

	sepol_common_perm_iter_t *piter;
	CU_ASSERT_EQUAL_FATAL(sepol_common_perm_iter_create(
				      handle, policy, common1_value, &piter),
			      0);

	const char *perm_name;
	uint32_t perm_value;
	int found_commonperm1 = 0;

	while (1) {
		int rc = sepol_common_perm_iter_next(handle, piter, &perm_name,
						     &perm_value, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT(perm_value > 0);
		if (strcmp(perm_name, "COMMONPERM1") == 0)
			found_commonperm1 = 1;
	}
	CU_ASSERT(found_commonperm1);
	sepol_common_perm_iter_destroy(piter);
}

static void test_cat_iter(void)
{
	sepol_cat_iter_t *iter;
	int has_next;
	CU_ASSERT_EQUAL_FATAL(sepol_cat_iter_create(handle, policy, &iter), 0);

	const char *name;
	uint32_t value;
	int isalias;
	int count = 0;

	while (1) {
		int rc = sepol_cat_iter_next(handle, iter, &name, &value,
					     &isalias, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT(value > 0);
		count++;
	}

	if (mls) {
		CU_ASSERT(count >= 4);
	} else {
		CU_ASSERT_EQUAL(count, 0);
	}

	sepol_cat_iter_destroy(iter);
}

static void test_sens_iter(void)
{
	sepol_sens_iter_t *iter;
	int has_next;
	CU_ASSERT_EQUAL_FATAL(sepol_sens_iter_create(handle, policy, &iter), 0);

	const char *name;
	uint32_t sens_value;
	int isalias;
	int count = 0;

	while (1) {
		int rc = sepol_sens_iter_next(handle, iter, &name, &sens_value,
					      &isalias, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT(sens_value > 0);
		count++;

		sepol_cat_set_iter_t *cat_iter = NULL;
		/* iter is live; do not longjmp past its destroy. */
		CU_ASSERT_EQUAL(sepol_sens_iter_get_level_cat(handle, iter,
							      &cat_iter),
				0);
		CU_ASSERT_PTR_NOT_NULL(cat_iter);
		sepol_cat_set_iter_destroy(cat_iter);
	}

	if (mls) {
		CU_ASSERT(count >= 1);
	} else {
		CU_ASSERT_EQUAL(count, 0);
	}

	sepol_sens_iter_destroy(iter);
}

static void test_permissive_iter(void)
{
	sepol_permissive_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_permissive_iter_create(handle, policy, &iter), 0);

	uint32_t type1_val = type_value("TYPE1");
	uint32_t type2_val = type_value("TYPE2");
	uint32_t type_val;
	int found_type1 = 0;
	int found_type2 = 0;
	size_t count = 0;

	while (1) {
		int has_next;
		int rc = sepol_permissive_iter_next(handle, iter, &type_val,
						    &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		count++;
		if (type_val == type1_val)
			found_type1 = 1;
		if (type_val == type2_val)
			found_type2 = 1;
	}
	/* The fixture declares "permissive TYPE1;" and nothing else. */
	CU_ASSERT(found_type1);
	CU_ASSERT(!found_type2);
	CU_ASSERT_EQUAL(count, 1);
	CU_ASSERT_EQUAL(sepol_permissive_iter_get_count(iter), 1);

	sepol_permissive_iter_destroy(iter);
}

static void test_range_trans_mls_cat(void)
{
	if (!mls)
		return;

	sepol_range_trans_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_range_trans_iter_create(handle, policy, &iter), 0);

	uint32_t src, tgt, cls;
	int found_with_cats = 0;

	/*
	 * Asserts inside this loop are intentionally non-fatal: a
	 * CU_ASSERT_*_FATAL() here would longjmp out of the function on the
	 * first failure and skip both sepol_cat_set_iter_destroy() calls
	 * below and the final sepol_range_trans_iter_destroy(), leaking the
	 * iterator(s) on top of the reported assertion failure. Guard every
	 * subsequent dereference with an explicit check instead so the loop
	 * (and the destroys) can still terminate safely.
	 */
	while (1) {
		int has_next = 0;
		int rc = sepol_range_trans_iter_next(handle, iter, &src, &tgt,
						     &cls, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc != 0 || !has_next)
			break;

		sepol_cat_set_iter_t *high_cat = NULL;
		CU_ASSERT_EQUAL(sepol_range_trans_iter_get_high_cat(iter,
								    &high_cat),
				0);
		CU_ASSERT_PTR_NOT_NULL(high_cat);
		if (high_cat) {
			uint32_t cat_val;
			int cat_has_next = 0;
			CU_ASSERT_EQUAL(sepol_cat_set_iter_next(
						handle, high_cat, &cat_val,
						&cat_has_next),
					0);
			if (cat_has_next)
				found_with_cats = 1;
			sepol_cat_set_iter_destroy(high_cat);
		}

		sepol_cat_set_iter_t *low_cat = NULL;
		CU_ASSERT_EQUAL(
			sepol_range_trans_iter_get_low_cat(iter, &low_cat), 0);
		CU_ASSERT_PTR_NOT_NULL(low_cat);
		if (low_cat)
			sepol_cat_set_iter_destroy(low_cat);
	}
	CU_ASSERT(found_with_cats);

	sepol_range_trans_iter_destroy(iter);
}

static void test_fsuse_context_values(void)
{
	int has_next;
	sepol_fsuse_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(sepol_fsuse_iter_create(handle, policy, &iter),
			      0);

	uint32_t user1_val = hashtab_search(policy->p.p_users.table, "USER1") ?
				     ((user_datum_t *)hashtab_search(
					      policy->p.p_users.table, "USER1"))
					     ->s.value :
				     0;
	uint32_t role1_val = role_value("ROLE1");
	uint32_t type1_val = type_value("TYPE1");

	const char *name;
	uint32_t behavior;
	int found = 0;

	while (1) {
		int rc = sepol_fsuse_iter_next(handle, iter, &name, &behavior,
					       &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT_PTR_NOT_NULL(name);

		if (strcmp(name, "ext3") == 0) {
			found = 1;
			CU_ASSERT_EQUAL(sepol_fsuse_iter_get_context_user(iter),
					user1_val);
			CU_ASSERT_EQUAL(sepol_fsuse_iter_get_context_role(iter),
					role1_val);
			CU_ASSERT_EQUAL(sepol_fsuse_iter_get_context_type(iter),
					type1_val);

			if (mls) {
				uint32_t low_sens =
					sepol_fsuse_iter_get_mls_range_low_sens(
						iter);
				CU_ASSERT(low_sens > 0);
				CU_ASSERT_EQUAL(
					sepol_fsuse_iter_get_mls_range_high_sens(
						iter),
					low_sens);

				sepol_cat_set_iter_t *low_cat = NULL;
				CU_ASSERT_EQUAL(
					sepol_fsuse_iter_get_mls_range_low_cat(
						iter, &low_cat),
					0);
				drain_cat_iter(low_cat);

				sepol_cat_set_iter_t *high_cat = NULL;
				CU_ASSERT_EQUAL(
					sepol_fsuse_iter_get_mls_range_high_cat(
						iter, &high_cat),
					0);
				drain_cat_iter(high_cat);
			}
		}
	}
	CU_ASSERT(found);

	sepol_fsuse_iter_destroy(iter);
}

static void test_genfscon_context_values(void)
{
	int has_next;
	sepol_genfscon_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(sepol_genfscon_iter_create(handle, policy, &iter),
			      0);

	uint32_t type1_val = type_value("TYPE1");

	const char *fstype, *path;
	uint32_t sclass;
	int found = 0;

	while (1) {
		int rc = sepol_genfscon_iter_next(handle, iter, &fstype, &path,
						  &sclass, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT_PTR_NOT_NULL(fstype);

		if (strcmp(fstype, "proc") == 0 && strcmp(path, "/") == 0) {
			found = 1;
			CU_ASSERT_EQUAL(
				sepol_genfscon_iter_get_context_type(iter),
				type1_val);
			CU_ASSERT(sepol_genfscon_iter_get_context_user(iter) >
				  0);
			CU_ASSERT(sepol_genfscon_iter_get_context_role(iter) >
				  0);

			if (mls) {
				uint32_t low_sens =
					sepol_genfscon_iter_get_mls_range_low_sens(
						iter);
				CU_ASSERT(low_sens > 0);
				CU_ASSERT_EQUAL(
					sepol_genfscon_iter_get_mls_range_high_sens(
						iter),
					low_sens);

				sepol_cat_set_iter_t *low_cat = NULL;
				CU_ASSERT_EQUAL(
					sepol_genfscon_iter_get_mls_range_low_cat(
						iter, &low_cat),
					0);
				drain_cat_iter(low_cat);

				sepol_cat_set_iter_t *high_cat = NULL;
				CU_ASSERT_EQUAL(
					sepol_genfscon_iter_get_mls_range_high_cat(
						iter, &high_cat),
					0);
				drain_cat_iter(high_cat);
			}
		}
	}
	CU_ASSERT(found);

	sepol_genfscon_iter_destroy(iter);
}

static void test_sens_level_cat_bits(void)
{
	int has_next;
	if (!mls)
		return;

	sepol_sens_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(sepol_sens_iter_create(handle, policy, &iter), 0);

	const char *name;
	uint32_t sens_value;
	int isalias;
	int found_s0 = 0;

	/*
	 * As in test_range_trans_mls_cat() above, asserts in this loop are
	 * intentionally non-fatal so a failure can't skip
	 * sepol_cat_set_iter_destroy()/sepol_sens_iter_destroy() and leak
	 * the iterator(s).
	 */
	while (1) {
		int rc = sepol_sens_iter_next(handle, iter, &name, &sens_value,
					      &isalias, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc != 0 || !has_next)
			break;

		if (strcmp(name, "s0") == 0) {
			found_s0 = 1;
			CU_ASSERT(!isalias);

			sepol_cat_set_iter_t *cat_iter = NULL;
			CU_ASSERT_EQUAL(sepol_sens_iter_get_level_cat(
						handle, iter, &cat_iter),
					0);
			CU_ASSERT_PTR_NOT_NULL(cat_iter);

			if (cat_iter) {
				uint32_t cat_val;
				int cat_count = 0;
				int found_cats[4] = { 0, 0, 0, 0 };
				while (1) {
					int cat_has_next = 0;
					int cat_rc = sepol_cat_set_iter_next(
						handle, cat_iter, &cat_val,
						&cat_has_next);
					CU_ASSERT_EQUAL(cat_rc, 0);
					if (cat_rc != 0 || !cat_has_next)
						break;
					cat_count++;
					if (cat_val >= 1 && cat_val <= 4)
						found_cats[cat_val - 1] = 1;
				}
				CU_ASSERT(cat_count >= 4);
				CU_ASSERT(found_cats[0]);
				CU_ASSERT(found_cats[1]);
				CU_ASSERT(found_cats[2]);
				CU_ASSERT(found_cats[3]);

				sepol_cat_set_iter_destroy(cat_iter);
			}
		}
	}
	CU_ASSERT(found_s0);

	sepol_sens_iter_destroy(iter);
}

static void test_common_perm_iter_invalid(void)
{
	sepol_common_perm_iter_t *piter;
	int rc = sepol_common_perm_iter_create(handle, policy, 0, &piter);
	CU_ASSERT_NOT_EQUAL(rc, 0);

	rc = sepol_common_perm_iter_create(handle, policy, 9999, &piter);
	CU_ASSERT_NOT_EQUAL(rc, 0);
}

static void test_role_allow_no_self(void)
{
	sepol_role_allow_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_role_allow_iter_create(handle, policy, &iter), 0);

	uint32_t role, new_role;

	while (1) {
		int has_next;
		int rc = sepol_role_allow_iter_next(handle, iter, &role,
						    &new_role, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT(role > 0);
		CU_ASSERT(new_role > 0);
		CU_ASSERT(role != new_role);
	}

	sepol_role_allow_iter_destroy(iter);
}

static void test_cat_value_to_name(void)
{
	int has_next;
	if (!mls)
		return;

	sepol_cat_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(sepol_cat_iter_create(handle, policy, &iter), 0);

	const char *name;
	uint32_t value;
	int isalias;
	int resolved = 0;

	while (1) {
		int rc = sepol_cat_iter_next(handle, iter, &name, &value,
					     &isalias, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		if (isalias)
			continue;

		const char *resolved_name = NULL;
		/* iter is live; do not longjmp past its destroy. */
		CU_ASSERT_EQUAL(sepol_cat_value_to_name(handle, policy, value,
							&resolved_name),
				0);
		CU_ASSERT_PTR_NOT_NULL(resolved_name);
		if (resolved_name) {
			CU_ASSERT_STRING_EQUAL(resolved_name, name);
			resolved++;
		}
	}
	CU_ASSERT(resolved >= 4);

	const char *bad_name = NULL;
	CU_ASSERT_NOT_EQUAL(
		sepol_cat_value_to_name(handle, policy, 0, &bad_name), 0);
	CU_ASSERT_PTR_NULL(bad_name);
	CU_ASSERT_NOT_EQUAL(
		sepol_cat_value_to_name(handle, policy, 9999, &bad_name), 0);
	CU_ASSERT_PTR_NULL(bad_name);

	sepol_cat_iter_destroy(iter);
}

static void test_sens_value_to_name(void)
{
	if (!mls)
		return;

	const char *name = NULL;
	CU_ASSERT_EQUAL_FATAL(
		sepol_sens_value_to_name(handle, policy, 1, &name), 0);
	CU_ASSERT_PTR_NOT_NULL(name);

	const char *bad_name = NULL;
	CU_ASSERT_NOT_EQUAL(
		sepol_sens_value_to_name(handle, policy, 0, &bad_name), 0);
	CU_ASSERT_PTR_NULL(bad_name);
	CU_ASSERT_NOT_EQUAL(
		sepol_sens_value_to_name(handle, policy, 9999, &bad_name), 0);
	CU_ASSERT_PTR_NULL(bad_name);
}

static void test_common_value_to_name(void)
{
	sepol_common_iter_t *iter;
	int has_next;
	CU_ASSERT_EQUAL_FATAL(sepol_common_iter_create(handle, policy, &iter),
			      0);

	const char *name;
	uint32_t value;
	int resolved = 0;

	while (1) {
		int rc = sepol_common_iter_next(handle, iter, &name, &value,
						&has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;

		const char *resolved_name = NULL;
		/* iter is live; do not longjmp past its destroy. */
		CU_ASSERT_EQUAL(sepol_common_value_to_name(
					handle, policy, value, &resolved_name),
				0);
		CU_ASSERT_PTR_NOT_NULL(resolved_name);
		if (resolved_name) {
			CU_ASSERT_STRING_EQUAL(resolved_name, name);
			resolved++;
		}
	}
	CU_ASSERT(resolved >= 1);

	sepol_common_iter_destroy(iter);
}

static void test_isid_name(void)
{
	sepol_isid_iter_t *iter;
	int has_next;
	CU_ASSERT_EQUAL_FATAL(sepol_isid_iter_create(handle, policy, &iter), 0);

	uint32_t sid;
	int found_kernel = 0;

	while (1) {
		int rc = sepol_isid_iter_next(handle, iter, &sid, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;

		const char *name = sepol_isid_iter_get_name(iter);
		if (name && strcmp(name, "kernel") == 0) {
			found_kernel = 1;
			CU_ASSERT(sepol_isid_iter_get_context_user(iter) > 0);
			CU_ASSERT(sepol_isid_iter_get_context_role(iter) > 0);
			CU_ASSERT(sepol_isid_iter_get_context_type(iter) > 0);

			if (mls) {
				uint32_t low_sens =
					sepol_isid_iter_get_mls_range_low_sens(
						iter);
				CU_ASSERT(low_sens > 0);
				CU_ASSERT_EQUAL(
					sepol_isid_iter_get_mls_range_high_sens(
						iter),
					low_sens);

				sepol_cat_set_iter_t *low_cat = NULL;
				CU_ASSERT_EQUAL(
					sepol_isid_iter_get_mls_range_low_cat(
						iter, &low_cat),
					0);
				drain_cat_iter(low_cat);

				sepol_cat_set_iter_t *high_cat = NULL;
				CU_ASSERT_EQUAL(
					sepol_isid_iter_get_mls_range_high_cat(
						iter, &high_cat),
					0);
				drain_cat_iter(high_cat);
			}
		}
	}
	CU_ASSERT(found_kernel);

	sepol_isid_iter_destroy(iter);
}

static void test_portcon_iter(void)
{
	sepol_portcon_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(sepol_portcon_iter_create(handle, policy, &iter),
			      0);

	int count = 0;
	int saw_tcp80 = 0, saw_udp_high = 0;
	uint8_t protocol;
	uint16_t low_port, high_port;
	int rc, has_next;
	while (1) {
		rc = sepol_portcon_iter_next(handle, iter, &protocol, &low_port,
					     &high_port, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT(protocol == 6 || protocol == 17);
		/* "portcon tcp 80" and "portcon udp 1024-65535" */
		if (protocol == 6 && low_port == 80 && high_port == 80)
			saw_tcp80++;
		if (protocol == 17 && low_port == 1024 && high_port == 65535)
			saw_udp_high++;
		CU_ASSERT(sepol_portcon_iter_get_context_user(iter) > 0);
		CU_ASSERT(sepol_portcon_iter_get_context_role(iter) > 0);
		CU_ASSERT(sepol_portcon_iter_get_context_type(iter) > 0);

		if (mls) {
			uint32_t low_sens =
				sepol_portcon_iter_get_mls_range_low_sens(iter);
			CU_ASSERT(low_sens > 0);
			CU_ASSERT_EQUAL(
				sepol_portcon_iter_get_mls_range_high_sens(
					iter),
				low_sens);

			sepol_cat_set_iter_t *low_cat = NULL;
			CU_ASSERT_EQUAL(
				sepol_portcon_iter_get_mls_range_low_cat(
					iter, &low_cat),
				0);
			drain_cat_iter(low_cat);

			sepol_cat_set_iter_t *high_cat = NULL;
			CU_ASSERT_EQUAL(
				sepol_portcon_iter_get_mls_range_high_cat(
					iter, &high_cat),
				0);
			drain_cat_iter(high_cat);
		}

		count++;
	}
	CU_ASSERT_EQUAL(count, 2);
	CU_ASSERT_EQUAL(saw_tcp80, 1);
	CU_ASSERT_EQUAL(saw_udp_high, 1);

	sepol_portcon_iter_destroy(iter);
}

static void test_netifcon_iter(void)
{
	int has_next;
	sepol_netifcon_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(sepol_netifcon_iter_create(handle, policy, &iter),
			      0);

	int count = 0;
	const char *name;
	int rc;
	while (1) {
		rc = sepol_netifcon_iter_next(handle, iter, &name, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!name)
			break;
		CU_ASSERT_STRING_EQUAL(name, "eth0");
		CU_ASSERT(sepol_netifcon_iter_get_context_user(iter) > 0);
		CU_ASSERT(sepol_netifcon_iter_get_context_role(iter) > 0);
		CU_ASSERT(sepol_netifcon_iter_get_context_type(iter) > 0);
		CU_ASSERT(sepol_netifcon_iter_get_msg_context_user(iter) > 0);
		CU_ASSERT(sepol_netifcon_iter_get_msg_context_role(iter) > 0);
		CU_ASSERT(sepol_netifcon_iter_get_msg_context_type(iter) > 0);

		if (mls) {
			uint32_t low_sens =
				sepol_netifcon_iter_get_mls_range_low_sens(
					iter);
			CU_ASSERT(low_sens > 0);
			CU_ASSERT_EQUAL(
				sepol_netifcon_iter_get_mls_range_high_sens(
					iter),
				low_sens);

			sepol_cat_set_iter_t *low_cat = NULL;
			CU_ASSERT_EQUAL(
				sepol_netifcon_iter_get_mls_range_low_cat(
					iter, &low_cat),
				0);
			drain_cat_iter(low_cat);

			sepol_cat_set_iter_t *high_cat = NULL;
			CU_ASSERT_EQUAL(
				sepol_netifcon_iter_get_mls_range_high_cat(
					iter, &high_cat),
				0);
			drain_cat_iter(high_cat);

			uint32_t msg_low_sens =
				sepol_netifcon_iter_get_msg_mls_range_low_sens(
					iter);
			CU_ASSERT(msg_low_sens > 0);
			CU_ASSERT_EQUAL(
				sepol_netifcon_iter_get_msg_mls_range_high_sens(
					iter),
				msg_low_sens);

			sepol_cat_set_iter_t *msg_low_cat = NULL;
			CU_ASSERT_EQUAL(
				sepol_netifcon_iter_get_msg_mls_range_low_cat(
					iter, &msg_low_cat),
				0);
			drain_cat_iter(msg_low_cat);

			sepol_cat_set_iter_t *msg_high_cat = NULL;
			CU_ASSERT_EQUAL(
				sepol_netifcon_iter_get_msg_mls_range_high_cat(
					iter, &msg_high_cat),
				0);
			drain_cat_iter(msg_high_cat);
		}

		count++;
	}
	CU_ASSERT(count == 1);

	sepol_netifcon_iter_destroy(iter);
}

static void test_nodecon_iter(void)
{
	sepol_nodecon_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(sepol_nodecon_iter_create(handle, policy, &iter),
			      0);

	int count = 0;
	uint32_t addr, mask;
	int rc, has_next;
	while (1) {
		rc = sepol_nodecon_iter_next(handle, iter, &addr, &mask,
					     &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		/* "nodecon 127.0.0.1 255.255.255.255", network byte order */
		CU_ASSERT_EQUAL(addr, htonl(0x7f000001U));
		CU_ASSERT_EQUAL(mask, 0xffffffffU);
		CU_ASSERT(sepol_nodecon_iter_get_context_user(iter) > 0);
		CU_ASSERT(sepol_nodecon_iter_get_context_role(iter) > 0);
		CU_ASSERT(sepol_nodecon_iter_get_context_type(iter) > 0);

		if (mls) {
			uint32_t low_sens =
				sepol_nodecon_iter_get_mls_range_low_sens(iter);
			CU_ASSERT(low_sens > 0);
			CU_ASSERT_EQUAL(
				sepol_nodecon_iter_get_mls_range_high_sens(
					iter),
				low_sens);

			sepol_cat_set_iter_t *low_cat = NULL;
			CU_ASSERT_EQUAL(
				sepol_nodecon_iter_get_mls_range_low_cat(
					iter, &low_cat),
				0);
			drain_cat_iter(low_cat);

			sepol_cat_set_iter_t *high_cat = NULL;
			CU_ASSERT_EQUAL(
				sepol_nodecon_iter_get_mls_range_high_cat(
					iter, &high_cat),
				0);
			drain_cat_iter(high_cat);
		}

		count++;
	}
	CU_ASSERT_EQUAL(count, 1);

	sepol_nodecon_iter_destroy(iter);

	sepol_nodecon6_iter_t *iter6;
	CU_ASSERT_EQUAL_FATAL(
		sepol_nodecon6_iter_create(handle, policy, &iter6), 0);

	count = 0;
	const uint32_t *addr6, *mask6;
	while (1) {
		rc = sepol_nodecon6_iter_next(handle, iter6, &addr6, &mask6,
					      &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!addr6)
			break;
		/* "nodecon ::1 ffff:...:ffff", four network-order words */
		CU_ASSERT_EQUAL(addr6[0], 0);
		CU_ASSERT_EQUAL(addr6[1], 0);
		CU_ASSERT_EQUAL(addr6[2], 0);
		CU_ASSERT_EQUAL(addr6[3], htonl(1));
		CU_ASSERT_EQUAL(mask6[0], 0xffffffffU);
		CU_ASSERT_EQUAL(mask6[1], 0xffffffffU);
		CU_ASSERT_EQUAL(mask6[2], 0xffffffffU);
		CU_ASSERT_EQUAL(mask6[3], 0xffffffffU);
		CU_ASSERT(sepol_nodecon6_iter_get_context_user(iter6) > 0);
		CU_ASSERT(sepol_nodecon6_iter_get_context_role(iter6) > 0);
		CU_ASSERT(sepol_nodecon6_iter_get_context_type(iter6) > 0);

		if (mls) {
			uint32_t low_sens =
				sepol_nodecon6_iter_get_mls_range_low_sens(
					iter6);
			CU_ASSERT(low_sens > 0);
			CU_ASSERT_EQUAL(
				sepol_nodecon6_iter_get_mls_range_high_sens(
					iter6),
				low_sens);

			sepol_cat_set_iter_t *low_cat = NULL;
			CU_ASSERT_EQUAL(
				sepol_nodecon6_iter_get_mls_range_low_cat(
					iter6, &low_cat),
				0);
			drain_cat_iter(low_cat);

			sepol_cat_set_iter_t *high_cat = NULL;
			CU_ASSERT_EQUAL(
				sepol_nodecon6_iter_get_mls_range_high_cat(
					iter6, &high_cat),
				0);
			drain_cat_iter(high_cat);
		}

		count++;
	}
	CU_ASSERT_EQUAL(count, 1);

	sepol_nodecon6_iter_destroy(iter6);
}

static void test_ibpkeycon_iter(void)
{
	sepol_ibpkeycon_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_ibpkeycon_iter_create(handle, policy, &iter), 0);

	uint64_t subnet_prefix;
	uint16_t low_pkey, high_pkey;
	int has_next;
	int count = 0;
	while (1) {
		int rc = sepol_ibpkeycon_iter_next(handle, iter, &subnet_prefix,
						   &low_pkey, &high_pkey,
						   &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;

		/* "ibpkeycon fe80::": the prefix is the eight network-order
		 * bytes read back as a native uint64_t, so compare bytes. */
		static const unsigned char fe80[8] = { 0xfe, 0x80 };
		unsigned char got[8];

		memcpy(got, &subnet_prefix, sizeof(got));
		CU_ASSERT_EQUAL(memcmp(got, fe80, sizeof(got)), 0);
		CU_ASSERT_EQUAL(low_pkey, 0);
		CU_ASSERT_EQUAL(high_pkey, 0xffff);
		CU_ASSERT(sepol_ibpkeycon_iter_get_context_user(iter) > 0);
		CU_ASSERT(sepol_ibpkeycon_iter_get_context_role(iter) > 0);
		CU_ASSERT(sepol_ibpkeycon_iter_get_context_type(iter) > 0);

		count++;
	}
	CU_ASSERT_EQUAL(count, 1);

	sepol_ibpkeycon_iter_destroy(iter);
}

static void test_ibendportcon_iter(void)
{
	int has_next;
	sepol_ibendportcon_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_ibendportcon_iter_create(handle, policy, &iter), 0);

	const char *dev_name;
	uint8_t port;
	int count = 0;
	while (1) {
		int rc = sepol_ibendportcon_iter_next(handle, iter, &dev_name,
						      &port, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT_PTR_NOT_NULL(dev_name);

		CU_ASSERT_STRING_EQUAL(dev_name, "mlx4_0");
		CU_ASSERT_EQUAL(port, 1);
		CU_ASSERT(sepol_ibendportcon_iter_get_context_user(iter) > 0);
		CU_ASSERT(sepol_ibendportcon_iter_get_context_role(iter) > 0);
		CU_ASSERT(sepol_ibendportcon_iter_get_context_type(iter) > 0);

		count++;
	}
	CU_ASSERT_EQUAL(count, 1);

	sepol_ibendportcon_iter_destroy(iter);
}

static void test_bool_iter(void)
{
	int has_next;
	sepol_bool_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(sepol_bool_iter_create(handle, policy, &iter), 0);
	CU_ASSERT_EQUAL(sepol_bool_iter_get_count(NULL), 0);
	CU_ASSERT_EQUAL(sepol_bool_iter_get_count(iter), 2);

	int count = 0;
	int found_bool1 = 0;
	sepol_bool_t *item;
	int rc;
	while (1) {
		rc = sepol_bool_iter_next(handle, iter, &item, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT_PTR_NOT_NULL(item);
		const char *name = sepol_bool_get_name(item);
		CU_ASSERT_PTR_NOT_NULL(name);
		if (name && strcmp(name, "BOOL1") == 0)
			found_bool1 = 1;
		sepol_bool_free(item);
		count++;
	}
	CU_ASSERT(count == 2);
	CU_ASSERT(found_bool1);

	sepol_bool_iter_destroy(iter);
}

static void test_bool_query_by_value(void)
{
	sepol_bool_t *b = NULL;
	cond_bool_datum_t *d = hashtab_search(policy->p.p_bools.table, "BOOL1");
	CU_ASSERT_PTR_NOT_NULL_FATAL(d);

	CU_ASSERT_EQUAL_FATAL(
		sepol_bool_query_by_value(handle, policy, d->s.value, &b), 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(b);
	CU_ASSERT_STRING_EQUAL(sepol_bool_get_name(b), "BOOL1");
	sepol_bool_free(b);

	CU_ASSERT_EQUAL(sepol_bool_query_by_value(handle, policy, 0, &b), 0);
	CU_ASSERT_PTR_NULL(b);
	CU_ASSERT_EQUAL(sepol_bool_query_by_value(handle, policy, 9999, &b), 0);
	CU_ASSERT_PTR_NULL(b);
}

static void test_user_mls_accessors(void)
{
	if (!mls)
		return;

	uint32_t uv = user_value("USER1");

	uint32_t sens = sepol_user_get_dflt_level_sens(policy, uv);
	CU_ASSERT(sens > 0);

	sens = sepol_user_get_range_low_sens(policy, uv);
	CU_ASSERT(sens > 0);

	sens = sepol_user_get_range_high_sens(policy, uv);
	CU_ASSERT(sens > 0);

	/*
	 * Asserts inside each draining loop below are intentionally
	 * non-fatal: a CU_ASSERT_*_FATAL() here would longjmp out of the
	 * function on the first failure and skip the corresponding
	 * sepol_cat_set_iter_destroy(), leaking the iterator on top of the
	 * reported assertion failure (see test_range_trans_mls_cat() and
	 * test_sens_level_cat_bits() above for the same pattern).
	 */
	sepol_cat_set_iter_t *cat_iter = NULL;
	CU_ASSERT_EQUAL_FATAL(sepol_user_get_range_high_cat(handle, policy, uv,
							    &cat_iter),
			      0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(cat_iter);
	int cat_count = 0;
	uint32_t cat_val;
	int rc;
	while (1) {
		int has_next = 0;
		rc = sepol_cat_set_iter_next(handle, cat_iter, &cat_val,
					     &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc != 0 || !has_next)
			break;
		cat_count++;
	}
	CU_ASSERT(cat_count == 4);
	sepol_cat_set_iter_destroy(cat_iter);

	cat_iter = NULL;
	CU_ASSERT_EQUAL_FATAL(sepol_user_get_dflt_level_cat(handle, policy, uv,
							    &cat_iter),
			      0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(cat_iter);
	cat_count = 0;
	while (1) {
		int has_next = 0;
		rc = sepol_cat_set_iter_next(handle, cat_iter, &cat_val,
					     &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc != 0 || !has_next)
			break;
		cat_count++;
	}
	CU_ASSERT_EQUAL(cat_count, 0);
	sepol_cat_set_iter_destroy(cat_iter);

	cat_iter = NULL;
	CU_ASSERT_EQUAL_FATAL(
		sepol_user_get_range_low_cat(handle, policy, uv, &cat_iter), 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(cat_iter);
	cat_count = 0;
	while (1) {
		int has_next = 0;
		rc = sepol_cat_set_iter_next(handle, cat_iter, &cat_val,
					     &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc != 0 || !has_next)
			break;
		cat_count++;
	}
	CU_ASSERT_EQUAL(cat_count, 0);
	sepol_cat_set_iter_destroy(cat_iter);

	CU_ASSERT_EQUAL(sepol_user_get_dflt_level_sens(policy, 0), 0);
	CU_ASSERT_EQUAL(sepol_user_get_dflt_level_sens(policy, 9999), 0);
}

static void test_class_perm_value_to_name(void)
{
	uint32_t cv = class_value("CLASS1");
	class_datum_t *cls =
		hashtab_search(policy->p.p_classes.table, "CLASS1");
	CU_ASSERT_PTR_NOT_NULL_FATAL(cls);

	uint32_t pv = perm_value(cls, "PERM1");
	const char *name = NULL;
	CU_ASSERT_EQUAL_FATAL(sepol_class_perm_value_to_name(handle, policy, cv,
							     pv, &name),
			      0);
	CU_ASSERT_PTR_NOT_NULL(name);
	if (name)
		CU_ASSERT_STRING_EQUAL(name, "PERM1");

	uint32_t cpv = perm_value(cls, "COMMONPERM1");
	name = NULL;
	CU_ASSERT_EQUAL_FATAL(sepol_class_perm_value_to_name(handle, policy, cv,
							     cpv, &name),
			      0);
	CU_ASSERT_PTR_NOT_NULL(name);
	if (name)
		CU_ASSERT_STRING_EQUAL(name, "COMMONPERM1");

	name = NULL;
	CU_ASSERT_EQUAL(sepol_class_perm_value_to_name(handle, policy, cv, 9999,
						       &name),
			0);
	CU_ASSERT_PTR_NULL(name);

	CU_ASSERT_NOT_EQUAL(
		sepol_class_perm_value_to_name(handle, policy, 0, 1, &name), 0);
	CU_ASSERT_PTR_NULL(name);
}

static void test_xen_empty_iters(void)
{
	/* The test policy is SELinux, not Xen. Xen iterators should
	 * reject non-Xen policies with an error. */
	sepol_pirqcon_iter_t *pirq;
	CU_ASSERT(sepol_pirqcon_iter_create(handle, policy, &pirq) != 0);

	sepol_iomemcon_iter_t *iomem;
	CU_ASSERT(sepol_iomemcon_iter_create(handle, policy, &iomem) != 0);

	sepol_ioportcon_iter_t *ioport;
	CU_ASSERT(sepol_ioportcon_iter_create(handle, policy, &ioport) != 0);

	sepol_pcidevicecon_iter_t *pci;
	CU_ASSERT(sepol_pcidevicecon_iter_create(handle, policy, &pci) != 0);

	sepol_devicetreecon_iter_t *dt;
	CU_ASSERT(sepol_devicetreecon_iter_create(handle, policy, &dt) != 0);
}

static void test_type_value_to_name(void)
{
	const char *name = NULL;
	CU_ASSERT_EQUAL(sepol_type_value_to_name(handle, policy, 1, &name), 0);
	CU_ASSERT_PTR_NOT_NULL(name);

	name = NULL;
	CU_ASSERT_NOT_EQUAL(sepol_type_value_to_name(handle, policy, 0, &name),
			    0);
	CU_ASSERT_PTR_NULL(name);

	name = NULL;
	CU_ASSERT_NOT_EQUAL(
		sepol_type_value_to_name(handle, policy, 9999, &name), 0);
	CU_ASSERT_PTR_NULL(name);
}

static void test_class_value_to_name(void)
{
	const char *name = NULL;
	CU_ASSERT_EQUAL(sepol_class_value_to_name(handle, policy, 1, &name), 0);
	CU_ASSERT_PTR_NOT_NULL(name);

	name = NULL;
	CU_ASSERT_NOT_EQUAL(sepol_class_value_to_name(handle, policy, 0, &name),
			    0);
	CU_ASSERT_PTR_NULL(name);

	name = NULL;
	CU_ASSERT_NOT_EQUAL(
		sepol_class_value_to_name(handle, policy, 9999, &name), 0);
	CU_ASSERT_PTR_NULL(name);
}

static void test_role_value_to_name(void)
{
	const char *name = NULL;
	CU_ASSERT_EQUAL(sepol_role_value_to_name(handle, policy, 1, &name), 0);
	CU_ASSERT_PTR_NOT_NULL(name);

	name = NULL;
	CU_ASSERT_NOT_EQUAL(sepol_role_value_to_name(handle, policy, 0, &name),
			    0);
	CU_ASSERT_PTR_NULL(name);

	name = NULL;
	CU_ASSERT_NOT_EQUAL(
		sepol_role_value_to_name(handle, policy, 9999, &name), 0);
	CU_ASSERT_PTR_NULL(name);
}

static void test_user_value_to_name(void)
{
	const char *name = NULL;
	CU_ASSERT_EQUAL(sepol_user_value_to_name(handle, policy, 1, &name), 0);
	CU_ASSERT_PTR_NOT_NULL(name);

	name = NULL;
	CU_ASSERT_NOT_EQUAL(sepol_user_value_to_name(handle, policy, 0, &name),
			    0);
	CU_ASSERT_PTR_NULL(name);

	name = NULL;
	CU_ASSERT_NOT_EQUAL(
		sepol_user_value_to_name(handle, policy, 9999, &name), 0);
	CU_ASSERT_PTR_NULL(name);
}

static void test_count_and_exists(void)
{
	unsigned int count = 0;
	int exists = 0;

	CU_ASSERT_EQUAL(sepol_type_count(handle, policy, &count), 0);
	CU_ASSERT(count > 0);

	CU_ASSERT_EQUAL(sepol_role_count(handle, policy, &count), 0);
	CU_ASSERT(count > 0);

	CU_ASSERT_EQUAL(sepol_class_count(handle, policy, &count), 0);
	CU_ASSERT(count > 0);

	CU_ASSERT_EQUAL(sepol_user_count(handle, policy, &count), 0);
	CU_ASSERT(count > 0);

	CU_ASSERT_EQUAL(sepol_bool_count(handle, policy, &count), 0);
	CU_ASSERT(count > 0);

	const char *tname = NULL;
	CU_ASSERT_EQUAL_FATAL(
		sepol_type_value_to_name(handle, policy, 1, &tname), 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(tname);

	sepol_type_key_t *tkey = NULL;
	CU_ASSERT_EQUAL_FATAL(sepol_type_key_create(handle, tname, &tkey), 0);
	CU_ASSERT_EQUAL(sepol_type_exists(handle, policy, tkey, &exists), 0);
	CU_ASSERT(exists);
	sepol_type_key_free(tkey);

	CU_ASSERT_EQUAL_FATAL(
		sepol_type_key_create(handle, "nonexistent_t", &tkey), 0);
	CU_ASSERT_EQUAL(sepol_type_exists(handle, policy, tkey, &exists), 0);
	CU_ASSERT(!exists);
	sepol_type_key_free(tkey);
}

static void test_query_by_value(void)
{
	sepol_type_t *type_rec = NULL;
	CU_ASSERT_EQUAL(sepol_type_query_by_value(handle, policy, 1, &type_rec),
			0);
	CU_ASSERT_PTR_NOT_NULL(type_rec);
	if (type_rec) {
		CU_ASSERT_PTR_NOT_NULL(sepol_type_get_name(type_rec));
		sepol_type_free(type_rec);
	}

	CU_ASSERT_EQUAL(sepol_type_query_by_value(handle, policy, 0, &type_rec),
			0);
	CU_ASSERT_PTR_NULL(type_rec);

	sepol_role_t *role_rec = NULL;
	CU_ASSERT_EQUAL(sepol_role_query_by_value(handle, policy, 1, &role_rec),
			0);
	CU_ASSERT_PTR_NOT_NULL(role_rec);
	if (role_rec) {
		CU_ASSERT_PTR_NOT_NULL(sepol_role_get_name(role_rec));
		sepol_role_free(role_rec);
	}

	sepol_class_t *class_rec = NULL;
	CU_ASSERT_EQUAL(
		sepol_class_query_by_value(handle, policy, 1, &class_rec), 0);
	CU_ASSERT_PTR_NOT_NULL(class_rec);
	if (class_rec) {
		CU_ASSERT_PTR_NOT_NULL(sepol_class_get_name(class_rec));
		sepol_class_free(class_rec);
	}

	sepol_user_t *user_rec = NULL;
	CU_ASSERT_EQUAL(sepol_user_query_by_value(handle, policy, 1, &user_rec),
			0);
	CU_ASSERT_PTR_NOT_NULL(user_rec);
	if (user_rec) {
		CU_ASSERT_PTR_NOT_NULL(sepol_user_get_name(user_rec));
		sepol_user_free(user_rec);
	}
}

static void test_policydb_getters(void)
{
	unsigned int vers = sepol_policydb_get_vers(policy);
	CU_ASSERT(vers > 0);

	unsigned int unknown = sepol_policydb_get_handle_unknown(policy);
	CU_ASSERT_EQUAL(unknown, SEPOL_DENY_UNKNOWN);

	int platform = sepol_policydb_get_target_platform(policy);
	CU_ASSERT_EQUAL(platform, SEPOL_TARGET_SELINUX);
}

static void test_iter_next_null_output_args(void)
{
	/* _iter_create: NULL policydb must fail without touching *iter
	 * on the fast path, and must clear *iter on later failure paths. */
	int has_next;
	sepol_isid_iter_t *isid_iter = (void *)0xdeadbeef;
	CU_ASSERT(sepol_isid_iter_create(handle, NULL, &isid_iter) != 0);
	CU_ASSERT_PTR_NULL(isid_iter);

	/* isid_iter_next */
	CU_ASSERT_EQUAL_FATAL(
		sepol_isid_iter_create(handle, policy, &isid_iter), 0);
	{
		uint32_t sid;
		CU_ASSERT(sepol_isid_iter_next(handle, isid_iter, NULL,
					       &has_next) != 0);
		CU_ASSERT(sepol_isid_iter_next(handle, isid_iter, &sid, NULL) !=
			  0);
	}
	sepol_isid_iter_destroy(isid_iter);

	/* fsuse_iter_next */
	sepol_fsuse_iter_t *fsuse_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_fsuse_iter_create(handle, policy, &fsuse_iter), 0);
	const char *name;
	uint32_t behavior;
	CU_ASSERT(sepol_fsuse_iter_next(handle, fsuse_iter, NULL, &behavior,
					&has_next) != 0);
	CU_ASSERT(sepol_fsuse_iter_next(handle, fsuse_iter, &name, NULL,
					&has_next) != 0);
	CU_ASSERT(sepol_fsuse_iter_next(handle, fsuse_iter, &name, &behavior,
					NULL) != 0);
	sepol_fsuse_iter_destroy(fsuse_iter);

	/* genfscon_iter_next */
	sepol_genfscon_iter_t *genfscon_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_genfscon_iter_create(handle, policy, &genfscon_iter), 0);
	const char *fstype, *path;
	uint32_t sclass;
	CU_ASSERT(sepol_genfscon_iter_next(handle, genfscon_iter, NULL, &path,
					   &sclass, &has_next) != 0);
	CU_ASSERT(sepol_genfscon_iter_next(handle, genfscon_iter, &fstype, NULL,
					   &sclass, &has_next) != 0);
	CU_ASSERT(sepol_genfscon_iter_next(handle, genfscon_iter, &fstype,
					   &path, NULL, &has_next) != 0);
	CU_ASSERT(sepol_genfscon_iter_next(handle, genfscon_iter, &fstype,
					   &path, &sclass, NULL) != 0);
	sepol_genfscon_iter_destroy(genfscon_iter);

	/* portcon_iter_next */
	sepol_portcon_iter_t *portcon_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_portcon_iter_create(handle, policy, &portcon_iter), 0);
	uint8_t protocol;
	uint16_t low_port, high_port;
	CU_ASSERT(sepol_portcon_iter_next(handle, portcon_iter, NULL, &low_port,
					  &high_port, &has_next) != 0);
	CU_ASSERT(sepol_portcon_iter_next(handle, portcon_iter, &protocol, NULL,
					  &high_port, &has_next) != 0);
	CU_ASSERT(sepol_portcon_iter_next(handle, portcon_iter, &protocol,
					  &low_port, NULL, &has_next) != 0);
	CU_ASSERT(sepol_portcon_iter_next(handle, portcon_iter, &protocol,
					  &low_port, &high_port, NULL) != 0);
	sepol_portcon_iter_destroy(portcon_iter);

	/* netifcon_iter_next */
	sepol_netifcon_iter_t *netifcon_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_netifcon_iter_create(handle, policy, &netifcon_iter), 0);
	CU_ASSERT(sepol_netifcon_iter_next(handle, netifcon_iter, NULL,
					   &has_next) != 0);
	CU_ASSERT(sepol_netifcon_iter_next(handle, netifcon_iter, &name,
					   NULL) != 0);
	sepol_netifcon_iter_destroy(netifcon_iter);

	/* cat_iter_next / sens_iter_next */
	sepol_cat_iter_t *cat_iter;
	CU_ASSERT_EQUAL_FATAL(sepol_cat_iter_create(handle, policy, &cat_iter),
			      0);
	uint32_t value;
	int isalias;
	CU_ASSERT(sepol_cat_iter_next(handle, cat_iter, NULL, &value, &isalias,
				      &has_next) != 0);
	CU_ASSERT(sepol_cat_iter_next(handle, cat_iter, &name, NULL, &isalias,
				      &has_next) != 0);
	CU_ASSERT(sepol_cat_iter_next(handle, cat_iter, &name, &value, NULL,
				      &has_next) != 0);
	CU_ASSERT(sepol_cat_iter_next(handle, cat_iter, &name, &value, &isalias,
				      NULL) != 0);
	sepol_cat_iter_destroy(cat_iter);

	sepol_sens_iter_t *sens_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_sens_iter_create(handle, policy, &sens_iter), 0);
	uint32_t sens_value;
	CU_ASSERT(sepol_sens_iter_next(handle, sens_iter, NULL, &sens_value,
				       &isalias, &has_next) != 0);
	CU_ASSERT(sepol_sens_iter_next(handle, sens_iter, &name, NULL, &isalias,
				       &has_next) != 0);
	CU_ASSERT(sepol_sens_iter_next(handle, sens_iter, &name, &sens_value,
				       NULL, &has_next) != 0);
	CU_ASSERT(sepol_sens_iter_next(handle, sens_iter, &name, &sens_value,
				       &isalias, NULL) != 0);
	/*
	 * Non-fatal from here to the sepol_sens_iter_destroy() below: a
	 * FATAL assert would longjmp past that destroy and leak sens_iter
	 * (and cat_set_iter) under ASan, turning one reported failure into
	 * two. Guard each dereference explicitly instead.
	 */
	int sens_rc = sepol_sens_iter_next(handle, sens_iter, &name,
					   &sens_value, &isalias, &has_next);
	CU_ASSERT_EQUAL(sens_rc, 0);
	if (sens_rc == 0 && mls && has_next) {
		/* cat_set_iter_next */
		sepol_cat_set_iter_t *cat_set_iter = NULL;
		CU_ASSERT_EQUAL(sepol_sens_iter_get_level_cat(handle, sens_iter,
							      &cat_set_iter),
				0);
		CU_ASSERT_PTR_NOT_NULL(cat_set_iter);
		if (cat_set_iter) {
			uint32_t cat_val;
			CU_ASSERT(sepol_cat_set_iter_next(handle, cat_set_iter,
							  NULL,
							  &has_next) != 0);
			CU_ASSERT(sepol_cat_set_iter_next(handle, cat_set_iter,
							  &cat_val, NULL) != 0);
			sepol_cat_set_iter_destroy(cat_set_iter);
		}
	}
	sepol_sens_iter_destroy(sens_iter);

	/* permissive_iter_next */
	sepol_permissive_iter_t *permissive_iter;
	CU_ASSERT_EQUAL_FATAL(sepol_permissive_iter_create(handle, policy,
							   &permissive_iter),
			      0);
	{
		uint32_t type_val;
		CU_ASSERT(sepol_permissive_iter_next(handle, permissive_iter,
						     NULL, &has_next) != 0);
		CU_ASSERT(sepol_permissive_iter_next(handle, permissive_iter,
						     &type_val, NULL) != 0);
	}
	sepol_permissive_iter_destroy(permissive_iter);

	/* polcap_iter_next */
	sepol_polcap_iter_t *polcap_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_polcap_iter_create(handle, policy, &polcap_iter), 0);
	uint32_t cap_num;
	const char *cap_name;
	CU_ASSERT(sepol_polcap_iter_next(handle, polcap_iter, NULL, &cap_name,
					 &has_next) != 0);
	CU_ASSERT(sepol_polcap_iter_next(handle, polcap_iter, &cap_num, NULL,
					 &has_next) != 0);
	CU_ASSERT(sepol_polcap_iter_next(handle, polcap_iter, &cap_num,
					 &cap_name, NULL) != 0);
	sepol_polcap_iter_destroy(polcap_iter);

	/* range_trans_iter_next */
	sepol_range_trans_iter_t *rt_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_range_trans_iter_create(handle, policy, &rt_iter), 0);
	uint32_t rt_src, rt_tgt, rt_cls;
	CU_ASSERT(sepol_range_trans_iter_next(handle, rt_iter, NULL, &rt_tgt,
					      &rt_cls, &has_next) != 0);
	CU_ASSERT(sepol_range_trans_iter_next(handle, rt_iter, &rt_src, NULL,
					      &rt_cls, &has_next) != 0);
	CU_ASSERT(sepol_range_trans_iter_next(handle, rt_iter, &rt_src, &rt_tgt,
					      NULL, &has_next) != 0);
	CU_ASSERT(sepol_range_trans_iter_next(handle, rt_iter, &rt_src, &rt_tgt,
					      &rt_cls, NULL) != 0);
	sepol_range_trans_iter_destroy(rt_iter);

	/* role_allow_iter_next / role_trans_iter_next */
	sepol_role_allow_iter_t *ra_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_role_allow_iter_create(handle, policy, &ra_iter), 0);
	uint32_t role, new_role;
	CU_ASSERT(sepol_role_allow_iter_next(handle, ra_iter, NULL, &new_role,
					     &has_next) != 0);
	CU_ASSERT(sepol_role_allow_iter_next(handle, ra_iter, &role, NULL,
					     &has_next) != 0);
	CU_ASSERT(sepol_role_allow_iter_next(handle, ra_iter, &role, &new_role,
					     NULL) != 0);
	sepol_role_allow_iter_destroy(ra_iter);

	sepol_role_trans_iter_t *rtr_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_role_trans_iter_create(handle, policy, &rtr_iter), 0);
	uint32_t rtr_type, rtr_tclass;
	CU_ASSERT(sepol_role_trans_iter_next(handle, rtr_iter, NULL, &rtr_type,
					     &rtr_tclass, &new_role,
					     &has_next) != 0);
	CU_ASSERT(sepol_role_trans_iter_next(handle, rtr_iter, &role, NULL,
					     &rtr_tclass, &new_role,
					     &has_next) != 0);
	CU_ASSERT(sepol_role_trans_iter_next(handle, rtr_iter, &role, &rtr_type,
					     NULL, &new_role, &has_next) != 0);
	CU_ASSERT(sepol_role_trans_iter_next(handle, rtr_iter, &role, &rtr_type,
					     &rtr_tclass, NULL,
					     &has_next) != 0);
	CU_ASSERT(sepol_role_trans_iter_next(handle, rtr_iter, &role, &rtr_type,
					     &rtr_tclass, &new_role,
					     NULL) != 0);
	sepol_role_trans_iter_destroy(rtr_iter);

	/* filename_trans_iter_next */
	sepol_filename_trans_iter_t *ft_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_filename_trans_iter_create(handle, policy, &ft_iter), 0);
	uint32_t ft_src, ft_tgt, ft_cls, ft_def;
	const char *ft_name;
	CU_ASSERT(sepol_filename_trans_iter_next(handle, ft_iter, NULL, &ft_tgt,
						 &ft_cls, &ft_name, &ft_def,
						 &has_next) != 0);
	CU_ASSERT(sepol_filename_trans_iter_next(handle, ft_iter, &ft_src, NULL,
						 &ft_cls, &ft_name, &ft_def,
						 &has_next) != 0);
	CU_ASSERT(sepol_filename_trans_iter_next(handle, ft_iter, &ft_src,
						 &ft_tgt, NULL, &ft_name,
						 &ft_def, &has_next) != 0);
	CU_ASSERT(sepol_filename_trans_iter_next(handle, ft_iter, &ft_src,
						 &ft_tgt, &ft_cls, NULL,
						 &ft_def, &has_next) != 0);
	CU_ASSERT(sepol_filename_trans_iter_next(handle, ft_iter, &ft_src,
						 &ft_tgt, &ft_cls, &ft_name,
						 NULL, &has_next) != 0);
	CU_ASSERT(sepol_filename_trans_iter_next(handle, ft_iter, &ft_src,
						 &ft_tgt, &ft_cls, &ft_name,
						 &ft_def, NULL) != 0);
	sepol_filename_trans_iter_destroy(ft_iter);

	/* common_iter_next / common_perm_iter_next */
	sepol_common_iter_t *common_iter;
	CU_ASSERT_EQUAL_FATAL(
		sepol_common_iter_create(handle, policy, &common_iter), 0);
	uint32_t common_value;
	CU_ASSERT(sepol_common_iter_next(handle, common_iter, NULL,
					 &common_value, &has_next) != 0);
	CU_ASSERT(sepol_common_iter_next(handle, common_iter, &name, NULL,
					 &has_next) != 0);
	CU_ASSERT(sepol_common_iter_next(handle, common_iter, &name,
					 &common_value, NULL) != 0);
	int rc = sepol_common_iter_next(handle, common_iter, &name,
					&common_value, &has_next);
	CU_ASSERT_EQUAL(rc, 0);
	/* common_iter is live, so no fatal assertion from here down. */
	if (rc == 0 && has_next) {
		sepol_common_perm_iter_t *cp_iter;

		rc = sepol_common_perm_iter_create(handle, policy, common_value,
						   &cp_iter);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc) {
			sepol_common_iter_destroy(common_iter);
			return;
		}
		CU_ASSERT(sepol_common_perm_iter_next(handle, cp_iter, NULL,
						      &common_value,
						      &has_next) != 0);
		CU_ASSERT(sepol_common_perm_iter_next(handle, cp_iter, &name,
						      NULL, &has_next) != 0);
		CU_ASSERT(sepol_common_perm_iter_next(handle, cp_iter, &name,
						      &common_value,
						      NULL) != 0);
		sepol_common_perm_iter_destroy(cp_iter);
	}
	sepol_common_iter_destroy(common_iter);
}

/*
 * All sepol_*_iter_destroy()/sepol_handle_destroy() implementations are
 * thin wrappers around free(), so passing NULL is always safe (free(NULL)
 * is a documented no-op). Genuinely destroying the same live object twice
 * is a double-free and is not something these APIs can guard against,
 * since destroy() only receives the pointer by value and cannot clear the
 * caller's copy; that remains the caller's responsibility, exactly as
 * with free(). This test only verifies the safe, well-defined case: that
 * destroy() tolerates a NULL argument for a representative sample of
 * iterator types plus sepol_handle_t.
 */
static void test_destroy_null_safety(void)
{
	sepol_handle_destroy(NULL);

	sepol_isid_iter_destroy(NULL);
	sepol_fsuse_iter_destroy(NULL);
	sepol_genfscon_iter_destroy(NULL);
	sepol_portcon_iter_destroy(NULL);
	sepol_netifcon_iter_destroy(NULL);
	sepol_nodecon_iter_destroy(NULL);
	sepol_nodecon6_iter_destroy(NULL);
	sepol_ibpkeycon_iter_destroy(NULL);
	sepol_ibendportcon_iter_destroy(NULL);
	sepol_bool_iter_destroy(NULL);
	sepol_role_iter_destroy(NULL);
	sepol_type_iter_destroy(NULL);
	sepol_class_iter_destroy(NULL);
	sepol_user_iter_destroy(NULL);
	sepol_common_iter_destroy(NULL);
	sepol_common_perm_iter_destroy(NULL);
	sepol_cat_iter_destroy(NULL);
	sepol_sens_iter_destroy(NULL);
	sepol_cat_set_iter_destroy(NULL);
	sepol_permissive_iter_destroy(NULL);
	sepol_polcap_iter_destroy(NULL);
	sepol_role_allow_iter_destroy(NULL);
	sepol_role_trans_iter_destroy(NULL);
	sepol_filename_trans_iter_destroy(NULL);
	sepol_range_trans_iter_destroy(NULL);

	/* No assertions: success is simply not crashing. */
}

/*
 * A policydb straight out of sepol_policydb_create() has no reverse-lookup
 * indexes yet: policydb_index_classes()/policydb_index_others() run as part
 * of policydb_read() and expand_module(). p_roles.nprim is nevertheless 1,
 * because policydb_init() declares object_r, so bounds-checking a value
 * against nprim is not enough to make indexing those arrays safe.
 *
 * Every introspection API must report such a policydb as an empty symbol
 * space rather than dereferencing a NULL index. See "Unindexed policydbs"
 * in src/private.h.
 */
/*
 * A symbol added through the public API to an otherwise-unindexed
 * policydb must stay retrievable. sepol_user_modify() builds the user
 * reverse-lookup indexes as a side effect, but nothing builds the role
 * ones - there is no sepol_role_modify() - so p_roles stays unindexed
 * with nprim == 1 for object_r. A user_to_record() that refused on
 * that basis would make sepol_user_count() and sepol_user_exists()
 * report a user that sepol_user_query() then could not return, which
 * is exactly what the "Unindexed policydbs" contract forbids.
 */
/*
 * The policydb property getters all accept a NULL policydb and return
 * a fallback. For three of them the fallback is indistinguishable from
 * a real policy, which is why the header tells callers not to rely on
 * it; pin the documented values so the fallback cannot drift silently.
 */
static void test_policydb_getters_null(void)
{
	CU_ASSERT_EQUAL(sepol_policydb_get_vers(NULL), 0);
	CU_ASSERT_EQUAL(sepol_policydb_get_handle_unknown(NULL),
			SEPOL_DENY_UNKNOWN);
	CU_ASSERT_EQUAL(sepol_policydb_get_target_platform(NULL),
			SEPOL_TARGET_SELINUX);
	CU_ASSERT_EQUAL(sepol_policydb_mls_enabled(NULL), 0);
	CU_ASSERT_EQUAL(sepol_policydb_compat_net(NULL), 0);
}

/*
 * A category-set iterator borrows from the policydb, not from the
 * parent sensitivity iterator it came from, so advancing or destroying
 * the parent must not disturb it. See the lifetime rules in
 * <sepol/cat_set.h>.
 */
static void test_cat_set_iter_outlives_parent(void)
{
	sepol_sens_iter_t *siter = NULL;
	sepol_cat_set_iter_t *citer = NULL;

	if (!mls)
		return;

	CU_ASSERT_EQUAL_FATAL(sepol_sens_iter_create(handle, policy, &siter),
			      0);

	const char *sname;
	uint32_t svalue;
	int isalias, has_next = 0;
	CU_ASSERT_EQUAL(sepol_sens_iter_next(handle, siter, &sname, &svalue,
					     &isalias, &has_next),
			0);
	CU_ASSERT_EQUAL(has_next, 1);
	if (!has_next) {
		sepol_sens_iter_destroy(siter);
		return;
	}

	CU_ASSERT_EQUAL(sepol_sens_iter_get_level_cat(handle, siter, &citer),
			0);
	CU_ASSERT_PTR_NOT_NULL(citer);
	if (!citer) {
		sepol_sens_iter_destroy(siter);
		return;
	}
	size_t expected = sepol_cat_set_iter_get_count(citer);

	/* Advance the parent past the entry citer came from, then kill it. */
	(void)sepol_sens_iter_next(handle, siter, &sname, &svalue, &isalias,
				   &has_next);
	sepol_sens_iter_destroy(siter);

	/* citer must still drain correctly against the freed parent. */
	size_t drained = 0;
	while (1) {
		uint32_t cat;
		int chas_next = 0;
		if (sepol_cat_set_iter_next(handle, citer, &cat, &chas_next))
			break;
		if (!chas_next)
			break;
		drained++;
	}
	CU_ASSERT_EQUAL(drained, expected);
	sepol_cat_set_iter_destroy(citer);
}

/*
 * Both string formatters are exported, so give them at least one
 * round-trip each against real policy data plus their error paths.
 */
static void test_av_and_xperm_to_string(void)
{
	uint32_t cls = class_value("CLASS1");

	/* PERM1 is value 1 on CLASS1, so bit 0 of the access vector. */
	char *s = sepol_policydb_av_to_string(policy, cls, UINT32_C(1) << 0);
	CU_ASSERT_PTR_NOT_NULL(s);
	if (s) {
		CU_ASSERT_PTR_NOT_NULL(strstr(s, "PERM1"));
		free(s);
	}

	/* Error paths: NULL policydb, and a class value that would be
	 * truncated into range by the uint16_t the formatter takes. */
	CU_ASSERT_PTR_NULL(sepol_policydb_av_to_string(NULL, cls, 1));
	CU_ASSERT_PTR_NULL(
		sepol_policydb_av_to_string(policy, 0x10000u + cls, 1));

	/* ioctl 0x5401: driver 0x54, function 0x01 -> bit 1 of word 0. */
	uint32_t xperms[8] = { 0 };
	xperms[0] = UINT32_C(1) << 1;
	char *x = sepol_policydb_extended_perms_to_string(
		SEPOL_AVTAB_XPERMS_IOCTLFUNCTION, 0x54, xperms);
	CU_ASSERT_PTR_NOT_NULL(x);
	if (x) {
		CU_ASSERT_PTR_NOT_NULL(strstr(x, "0x5401"));
		free(x);
	}
}

static void test_unindexed_policydb_added_user(void)
{
	sepol_policydb_t *fresh = NULL;
	sepol_user_key_t *key = NULL;
	sepol_user_t *data = NULL, *resp = NULL;
	unsigned int n = 12345;
	int exists = -1;
	int has_next = -1;

	CU_ASSERT_EQUAL_FATAL(sepol_policydb_create(&fresh), 0);
	CU_ASSERT_EQUAL(sepol_user_key_create(handle, "ADDED_U", &key), 0);
	CU_ASSERT_EQUAL(sepol_user_create(handle, &data), 0);
	if (!key || !data)
		goto out;
	CU_ASSERT_EQUAL(sepol_user_set_name(handle, data, "ADDED_U"), 0);

	/* The user has no roles, so no role name is ever needed. */
	CU_ASSERT_EQUAL(sepol_user_modify(handle, fresh, key, data), 0);

	CU_ASSERT_EQUAL(sepol_user_count(handle, fresh, &n), 0);
	CU_ASSERT_EQUAL(n, 1);
	CU_ASSERT_EQUAL(sepol_user_exists(handle, fresh, key, &exists), 0);
	CU_ASSERT_EQUAL(exists, 1);

	/* ...so all four of these must agree with count()/exists(). */
	CU_ASSERT_EQUAL(sepol_user_query(handle, fresh, key, &resp), 0);
	CU_ASSERT_PTR_NOT_NULL(resp);
	sepol_user_free(resp);
	resp = NULL;

	CU_ASSERT_EQUAL(sepol_user_query_by_value(handle, fresh, 1, &resp), 0);
	CU_ASSERT_PTR_NOT_NULL(resp);
	sepol_user_free(resp);
	resp = NULL;

	const char *name = NULL;
	CU_ASSERT_EQUAL(sepol_user_value_to_name(handle, fresh, 1, &name), 0);
	CU_ASSERT_PTR_NOT_NULL(name);
	if (name)
		CU_ASSERT_STRING_EQUAL(name, "ADDED_U");

	sepol_user_iter_t *iter = NULL;
	CU_ASSERT_EQUAL(sepol_user_iter_create(handle, fresh, &iter), 0);
	if (iter) {
		CU_ASSERT_EQUAL(sepol_user_iter_get_count(iter), 1);
		CU_ASSERT_EQUAL(sepol_user_iter_next(handle, iter, &resp,
						     &has_next),
				0);
		CU_ASSERT_EQUAL(has_next, 1);
		CU_ASSERT_PTR_NOT_NULL(resp);
		sepol_user_free(resp);
		resp = NULL;
		sepol_user_iter_destroy(iter);
	}

out:
	sepol_user_free(data);
	sepol_user_key_free(key);
	sepol_policydb_free(fresh);
}

/*
 * The unindexed contract for exists()/query() only means something when the
 * name IS in the hashtab: a name that is absent is "not found" with or
 * without the index check. Plant one directly - which is how a torn or
 * hand-built policydb ends up with entries, nprim > 0 and no reverse-lookup
 * index - and require exists() and query() to agree with count() (0 and
 * "not found"), not to find a record they then cannot build.
 */
static void plant(hashtab_t table, const char *name, size_t size)
{
	char *key = strdup(name);
	void *datum = calloc(1, size);

	CU_ASSERT_PTR_NOT_NULL_FATAL(key);
	CU_ASSERT_PTR_NOT_NULL_FATAL(datum);
	CU_ASSERT_EQUAL_FATAL(hashtab_insert(table, key, datum), 0);
}

static void test_unindexed_policydb_present_name(void)
{
	sepol_policydb_t *fresh = NULL;
	unsigned int n;
	int exists;

	CU_ASSERT_EQUAL_FATAL(sepol_policydb_create(&fresh), 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(fresh);

	plant(fresh->p.p_types.table, "planted_t", sizeof(type_datum_t));
	fresh->p.p_types.nprim = 1;
	plant(fresh->p.p_users.table, "planted_u", sizeof(user_datum_t));
	fresh->p.p_users.nprim = 1;
	plant(fresh->p.p_classes.table, "planted_c", sizeof(class_datum_t));
	fresh->p.p_classes.nprim = 1;
	plant(fresh->p.p_bools.table, "planted_b", sizeof(cond_bool_datum_t));
	fresh->p.p_bools.nprim = 1;

#define CHECK(kind, name, count_fn)                                            \
	do {                                                                   \
		sepol_##kind##_key_t *key = NULL;                              \
		sepol_##kind##_t *rec = (void *)-1;                            \
                                                                               \
		CU_ASSERT_EQUAL(sepol_##kind##_key_create(handle, name, &key), \
				0);                                            \
		CU_ASSERT_PTR_NOT_NULL_FATAL(key);                             \
		exists = -1;                                                   \
		CU_ASSERT_EQUAL(sepol_##kind##_exists(handle, fresh, key,      \
						      &exists),                \
				0);                                            \
		CU_ASSERT_EQUAL(exists, 0);                                    \
		CU_ASSERT_EQUAL(                                               \
			sepol_##kind##_query(handle, fresh, key, &rec), 0);    \
		CU_ASSERT_PTR_NULL(rec);                                       \
		n = 12345;                                                     \
		CU_ASSERT_EQUAL(count_fn(handle, fresh, &n), 0);               \
		CU_ASSERT_EQUAL(n, 0);                                         \
		sepol_##kind##_key_free(key);                                  \
	} while (0)

	CHECK(type, "planted_t", sepol_type_count);
	CHECK(user, "planted_u", sepol_user_count);
	CHECK(class, "planted_c", sepol_class_count);
	CHECK(bool, "planted_b", sepol_bool_count);
#undef CHECK

	sepol_policydb_free(fresh);
}

static void test_unindexed_policydb(void)
{
	int has_next;
	sepol_policydb_t *fresh = NULL;
	CU_ASSERT_EQUAL_FATAL(sepol_policydb_create(&fresh), 0);
	CU_ASSERT_PTR_NOT_NULL_FATAL(fresh);
	/*
	 * Those two may be fatal because nothing is allocated yet. Every
	 * assertion from here on must not be: `fresh` is freed only at the
	 * end of this function, so a longjmp would leak it and bury the
	 * real failure under an unrelated ASan report.
	 */

	/*
	 * Counts must be 0 even for roles, where object_r is already in the
	 * hashtab: a caller must never get a count for records it cannot
	 * then retrieve.
	 */
	unsigned int n;
	n = 12345;
	CU_ASSERT_EQUAL(sepol_role_count(handle, fresh, &n), 0);
	CU_ASSERT_EQUAL(n, 0);
	n = 12345;
	CU_ASSERT_EQUAL(sepol_type_count(handle, fresh, &n), 0);
	CU_ASSERT_EQUAL(n, 0);
	n = 12345;
	CU_ASSERT_EQUAL(sepol_user_count(handle, fresh, &n), 0);
	CU_ASSERT_EQUAL(n, 0);
	n = 12345;
	CU_ASSERT_EQUAL(sepol_class_count(handle, fresh, &n), 0);
	CU_ASSERT_EQUAL(n, 0);
	n = 12345;
	CU_ASSERT_EQUAL(sepol_bool_count(handle, fresh, &n), 0);
	CU_ASSERT_EQUAL(n, 0);

	/* *_query_by_value(): "not found", not a crash and not an error. */
	sepol_role_t *role = (void *)-1;
	CU_ASSERT_EQUAL(sepol_role_query_by_value(handle, fresh, 1, &role), 0);
	CU_ASSERT_PTR_NULL(role);

	sepol_type_t *type = (void *)-1;
	CU_ASSERT_EQUAL(sepol_type_query_by_value(handle, fresh, 1, &type), 0);
	CU_ASSERT_PTR_NULL(type);

	sepol_user_t *user = (void *)-1;
	CU_ASSERT_EQUAL(sepol_user_query_by_value(handle, fresh, 1, &user), 0);
	CU_ASSERT_PTR_NULL(user);

	sepol_class_t *cls = (void *)-1;
	CU_ASSERT_EQUAL(sepol_class_query_by_value(handle, fresh, 1, &cls), 0);
	CU_ASSERT_PTR_NULL(cls);

	sepol_bool_t *boolean = (void *)-1;
	CU_ASSERT_EQUAL(sepol_bool_query_by_value(handle, fresh, 1, &boolean),
			0);
	CU_ASSERT_PTR_NULL(boolean);

	/*
	 * *_query() by name: also "not found", and specifically not an
	 * error. object_r really is present in p_roles.table on a fresh
	 * policydb, so without the index check sepol_role_query() would
	 * find it and then fail in role_datum_to_record(); this pins the
	 * documented STATUS_SUCCESS + NULL result instead.
	 */
	sepol_role_key_t *rkey = NULL;
	CU_ASSERT_EQUAL(sepol_role_key_create(handle, "object_r", &rkey), 0);
	CU_ASSERT_PTR_NOT_NULL(rkey);
	role = (void *)-1;
	CU_ASSERT_EQUAL(sepol_role_query(handle, fresh, rkey, &role), 0);
	CU_ASSERT_PTR_NULL(role);

	/*
	 * *_exists() must agree with *_count() and *_query(). object_r is
	 * in the hashtab, so an ungated membership test would answer "yes"
	 * here and leave the caller unable to retrieve what it was told
	 * exists - the same count-says-one-but-you-cannot-fetch-it trap
	 * this whole contract exists to close.
	 */
	int exists = -1;
	CU_ASSERT_EQUAL(sepol_role_exists(handle, fresh, rkey, &exists), 0);
	CU_ASSERT_EQUAL(exists, 0);
	sepol_role_key_free(rkey);

	sepol_type_key_t *tkey = NULL;
	CU_ASSERT_EQUAL(sepol_type_key_create(handle, "no_such_t", &tkey), 0);
	CU_ASSERT_PTR_NOT_NULL(tkey);
	type = (void *)-1;
	CU_ASSERT_EQUAL(sepol_type_query(handle, fresh, tkey, &type), 0);
	CU_ASSERT_PTR_NULL(type);
	exists = -1;
	CU_ASSERT_EQUAL(sepol_type_exists(handle, fresh, tkey, &exists), 0);
	CU_ASSERT_EQUAL(exists, 0);
	sepol_type_key_free(tkey);

	sepol_user_key_t *ukey = NULL;
	CU_ASSERT_EQUAL(sepol_user_key_create(handle, "no_such_u", &ukey), 0);
	CU_ASSERT_PTR_NOT_NULL(ukey);
	user = (void *)-1;
	CU_ASSERT_EQUAL(sepol_user_query(handle, fresh, ukey, &user), 0);
	CU_ASSERT_PTR_NULL(user);
	exists = -1;
	CU_ASSERT_EQUAL(sepol_user_exists(handle, fresh, ukey, &exists), 0);
	CU_ASSERT_EQUAL(exists, 0);
	sepol_user_key_free(ukey);

	sepol_class_key_t *ckey = NULL;
	CU_ASSERT_EQUAL(sepol_class_key_create(handle, "no_such_c", &ckey), 0);
	CU_ASSERT_PTR_NOT_NULL(ckey);
	cls = (void *)-1;
	CU_ASSERT_EQUAL(sepol_class_query(handle, fresh, ckey, &cls), 0);
	CU_ASSERT_PTR_NULL(cls);
	exists = -1;
	CU_ASSERT_EQUAL(sepol_class_exists(handle, fresh, ckey, &exists), 0);
	CU_ASSERT_EQUAL(exists, 0);
	sepol_class_key_free(ckey);

	sepol_bool_key_t *bkey = NULL;
	CU_ASSERT_EQUAL(sepol_bool_key_create(handle, "no_such_b", &bkey), 0);
	CU_ASSERT_PTR_NOT_NULL(bkey);
	boolean = (void *)-1;
	CU_ASSERT_EQUAL(sepol_bool_query(handle, fresh, bkey, &boolean), 0);
	CU_ASSERT_PTR_NULL(boolean);
	exists = -1;
	CU_ASSERT_EQUAL(sepol_bool_exists(handle, fresh, bkey, &exists), 0);
	CU_ASSERT_EQUAL(exists, 0);
	sepol_bool_key_free(bkey);

	/* *_value_to_name(): fails, as for an out-of-range value. */
	const char *name = (void *)-1;
	CU_ASSERT_NOT_EQUAL(sepol_role_value_to_name(handle, fresh, 1, &name),
			    0);
	CU_ASSERT_PTR_NULL(name);
	name = (void *)-1;
	CU_ASSERT_NOT_EQUAL(sepol_type_value_to_name(handle, fresh, 1, &name),
			    0);
	CU_ASSERT_PTR_NULL(name);
	name = (void *)-1;
	CU_ASSERT_NOT_EQUAL(sepol_user_value_to_name(handle, fresh, 1, &name),
			    0);
	CU_ASSERT_PTR_NULL(name);
	name = (void *)-1;
	CU_ASSERT_NOT_EQUAL(sepol_class_value_to_name(handle, fresh, 1, &name),
			    0);
	CU_ASSERT_PTR_NULL(name);
	name = (void *)-1;
	CU_ASSERT_NOT_EQUAL(sepol_bool_value_to_name(handle, fresh, 1, &name),
			    0);
	CU_ASSERT_PTR_NULL(name);

	/* *_iter_create(): an empty iterator, agreeing with *_count(). */
	sepol_role_iter_t *role_iter = NULL;
	CU_ASSERT_EQUAL(sepol_role_iter_create(handle, fresh, &role_iter), 0);
	CU_ASSERT_PTR_NOT_NULL(role_iter);
	if (role_iter) {
		CU_ASSERT_EQUAL(sepol_role_iter_get_count(role_iter), 0);
		role = (void *)-1;
		CU_ASSERT_EQUAL(sepol_role_iter_next(handle, role_iter, &role,
						     &has_next),
				0);
		CU_ASSERT_PTR_NULL(role);
		CU_ASSERT_EQUAL(has_next, 0);
		sepol_role_iter_destroy(role_iter);
	}

	sepol_type_iter_t *type_iter = NULL;
	CU_ASSERT_EQUAL(sepol_type_iter_create(handle, fresh, &type_iter), 0);
	CU_ASSERT_PTR_NOT_NULL(type_iter);
	if (type_iter) {
		CU_ASSERT_EQUAL(sepol_type_iter_get_count(type_iter), 0);
		type = (void *)-1;
		CU_ASSERT_EQUAL(sepol_type_iter_next(handle, type_iter, &type,
						     &has_next),
				0);
		CU_ASSERT_PTR_NULL(type);
		CU_ASSERT_EQUAL(has_next, 0);
		sepol_type_iter_destroy(type_iter);
	}

	sepol_user_iter_t *user_iter = NULL;
	CU_ASSERT_EQUAL(sepol_user_iter_create(handle, fresh, &user_iter), 0);
	CU_ASSERT_PTR_NOT_NULL(user_iter);
	if (user_iter) {
		CU_ASSERT_EQUAL(sepol_user_iter_get_count(user_iter), 0);
		user = (void *)-1;
		CU_ASSERT_EQUAL(sepol_user_iter_next(handle, user_iter, &user,
						     &has_next),
				0);
		CU_ASSERT_PTR_NULL(user);
		CU_ASSERT_EQUAL(has_next, 0);
		sepol_user_iter_destroy(user_iter);
	}

	sepol_class_iter_t *class_iter = NULL;
	CU_ASSERT_EQUAL(sepol_class_iter_create(handle, fresh, &class_iter), 0);
	CU_ASSERT_PTR_NOT_NULL(class_iter);
	if (class_iter) {
		CU_ASSERT_EQUAL(sepol_class_iter_get_count(class_iter), 0);
		cls = (void *)-1;
		CU_ASSERT_EQUAL(sepol_class_iter_next(handle, class_iter, &cls,
						      &has_next),
				0);
		CU_ASSERT_PTR_NULL(cls);
		CU_ASSERT_EQUAL(has_next, 0);
		sepol_class_iter_destroy(class_iter);
	}

	sepol_bool_iter_t *bool_iter = NULL;
	CU_ASSERT_EQUAL(sepol_bool_iter_create(handle, fresh, &bool_iter), 0);
	CU_ASSERT_PTR_NOT_NULL(bool_iter);
	if (bool_iter) {
		CU_ASSERT_EQUAL(sepol_bool_iter_get_count(bool_iter), 0);
		boolean = (void *)-1;
		CU_ASSERT_EQUAL(sepol_bool_iter_next(handle, bool_iter,
						     &boolean, &has_next),
				0);
		CU_ASSERT_PTR_NULL(boolean);
		CU_ASSERT_EQUAL(has_next, 0);
		sepol_bool_iter_destroy(bool_iter);
	}

	/* Context resolution from values must refuse, not crash. */
	sepol_context_t *ctx = (void *)-1;
	CU_ASSERT_NOT_EQUAL(sepol_values_to_context_record(handle, fresh, 1, 1,
							   1, NULL, &ctx),
			    0);
	CU_ASSERT_PTR_NULL(ctx);

	/* Permission iteration over an unindexed class index must refuse. */
	sepol_perm_iter_t *perm_iter = (void *)-1;
	CU_ASSERT_NOT_EQUAL(
		sepol_perm_iter_create(handle, fresh, 1, 0x1u, &perm_iter), 0);
	CU_ASSERT_PTR_NULL(perm_iter);

	sepol_policydb_free(fresh);
}

/* Process-global active SID table; see src/private.h. */
extern sidtab_t *sepol_get_sidtab(void);

/*
 * Freeing the SID table that is currently installed as the process-global
 * one must leave a usable global behind: every sidtab user in services.c
 * has always been able to assume it is non-NULL. When sepol_sid_table_free()
 * installed NULL instead, sepol_set_policydb_from_file() crashed in
 * sepol_sidtab_init(NULL) and sepol_load_policy() in
 * sepol_sidtab_shutdown(NULL), while the same calls worked in a fresh
 * process.
 *
 * This asserts the invariant and exercises both functions that dereference
 * the global unguarded. It deliberately does not drive the full
 * sepol_set_policydb_from_file() path: that call populates a file-static
 * policydb which libsepol only frees on the *next* call, so there is no way
 * to leave the process leak-free afterwards and it would fail the
 * -fsanitize=address CI job. The end-to-end loader path is covered by the
 * standalone repro in the series cover letter instead.
 */
static void test_sid_table_free_then_reload(void)
{
	sepol_sid_table_t *tab = sepol_sid_table_new();
	CU_ASSERT_PTR_NOT_NULL_FATAL(tab);
	CU_ASSERT_EQUAL(sepol_sid_table_load_isids(tab, policy), 0);
	CU_ASSERT_EQUAL(sepol_sid_table_activate(tab), 0);
	/* The activated table, not the default, is now installed. */
	sidtab_t *activated = sepol_get_sidtab();

	/*
	 * Non-fatal: `tab` is allocated and is currently installed as the
	 * process-global table, so a longjmp here would both leak it and
	 * leave the global pointing at it after this test returns.
	 */
	CU_ASSERT_PTR_NOT_NULL(activated);
	if (!activated) {
		sepol_sid_table_free(tab);
		return;
	}

	sepol_sid_table_free(tab);

	/*
	 * sepol_sidtab_destroy() below must not touch the freed table, so
	 * the global has to have been swapped away from it.
	 */
	CU_ASSERT_PTR_NOT_EQUAL(sepol_get_sidtab(), activated);

	/* The global must still be installed and usable, not NULL. */
	sidtab_t *global = sepol_get_sidtab();
	CU_ASSERT_PTR_NOT_NULL_FATAL(global);

	/* Exactly the call that crashed, via sepol_set_policydb_from_file(). */
	CU_ASSERT_EQUAL(sepol_sidtab_init(global), 0);

	/*
	 * Put the global back exactly as a fresh process has it: free what
	 * was just allocated, and do NOT call sepol_sidtab_shutdown() on
	 * it. shutdown sets a sticky flag that sepol_sidtab_destroy() does
	 * not clear, and this table outlives the test - leaving it set
	 * would make every later sepol_sidtab_context_to_sid() on the
	 * global fail with -ENOMEM. Today this test happens to be
	 * registered last, which is not a property worth relying on.
	 */
	sepol_sidtab_destroy(global);

	/*
	 * The other call that dereferences the global unguarded, exercised
	 * on a private table for the reason above. That the global itself
	 * is non-NULL and usable is already established by the assertions
	 * above.
	 */
	sidtab_t private_tab;

	CU_ASSERT_EQUAL(sepol_sidtab_init(&private_tab), 0);
	sepol_sidtab_shutdown(&private_tab);
	sepol_sidtab_destroy(&private_tab);
}

int tier2_add_tests(CU_pSuite suite)
{
	if (CU_add_test(suite, "role_allow_iter", test_role_allow_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "role_trans_iter", test_role_trans_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "filename_trans_iter",
			test_filename_trans_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "range_trans_iter", test_range_trans_iter) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "isid_iter", test_isid_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "fsuse_iter", test_fsuse_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "genfscon_iter", test_genfscon_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "polcap_iter", test_polcap_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "common_iter", test_common_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "cat_iter", test_cat_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "sens_iter", test_sens_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "permissive_iter", test_permissive_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "range_trans_mls_cat",
			test_range_trans_mls_cat) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "fsuse_context_values",
			test_fsuse_context_values) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "genfscon_context_values",
			test_genfscon_context_values) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "sens_level_cat_bits",
			test_sens_level_cat_bits) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "common_perm_iter_invalid",
			test_common_perm_iter_invalid) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "role_allow_no_self", test_role_allow_no_self) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "cat_value_to_name", test_cat_value_to_name) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "sens_value_to_name", test_sens_value_to_name) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "common_value_to_name",
			test_common_value_to_name) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "isid_name", test_isid_name) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "xen_empty_iters", test_xen_empty_iters) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "portcon_iter", test_portcon_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "netifcon_iter", test_netifcon_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "nodecon_iter", test_nodecon_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "ibpkeycon_iter", test_ibpkeycon_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "ibendportcon_iter", test_ibendportcon_iter) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "bool_iter", test_bool_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "bool_query_by_value",
			test_bool_query_by_value) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "user_mls_accessors", test_user_mls_accessors) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "class_perm_value_to_name",
			test_class_perm_value_to_name) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "type_value_to_name", test_type_value_to_name) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "class_value_to_name",
			test_class_value_to_name) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "role_value_to_name", test_role_value_to_name) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "user_value_to_name", test_user_value_to_name) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "policydb_getters", test_policydb_getters) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "count_and_exists", test_count_and_exists) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "iter_next_null_output_args",
			test_iter_next_null_output_args) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "query_by_value", test_query_by_value) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "destroy_null_safety",
			test_destroy_null_safety) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "policydb_getters_null",
			test_policydb_getters_null) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "cat_set_iter_outlives_parent",
			test_cat_set_iter_outlives_parent) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "av_and_xperm_to_string",
			test_av_and_xperm_to_string) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "unindexed_policydb_added_user",
			test_unindexed_policydb_added_user) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "unindexed_policydb", test_unindexed_policydb) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "unindexed_policydb_present_name",
			test_unindexed_policydb_present_name) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "sid_table_free_then_reload",
			test_sid_table_free_then_reload) == NULL)
		return CU_get_error();
	return 0;
}
