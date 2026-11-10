#include "test-av-rule.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include <CUnit/CUnit.h>

#include <sepol/av_rule.h>
#include <sepol/booleans.h>
#include <sepol/classes.h>
#include <sepol/conditional.h>
#include <sepol/constants.h>
#include <sepol/handle.h>
#include <sepol/policydb.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/hashtab.h>
#include <sepol/policydb/link.h>
#include <sepol/policydb/policydb.h>

#include "parse_util.h"

extern int mls;

static sepol_handle_t *handle;
static sepol_policydb_t *policy;
static policydb_t basemod;

int av_rule_test_init(void)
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

	if (read_source_policy(&basemod, filename, "test-av-rule"))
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

int av_rule_test_cleanup(void)
{
	sepol_policydb_free(policy);
	policydb_destroy(&basemod);
	sepol_handle_destroy(handle);
	return 0;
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

static void test_avtab_iter_all(void)
{
	sepol_avtab_iter_t *iter;
	int has_next;
	CU_ASSERT_EQUAL_FATAL(sepol_avtab_iter_create(handle, policy, 0, &iter),
			      0);
	CU_ASSERT_EQUAL(sepol_avtab_iter_get_count(NULL), 0);
	size_t expected = sepol_avtab_iter_get_count(iter);
	CU_ASSERT(expected > 0);

	size_t count = 0;
	uint32_t ruletype, src, tgt, cls;
	while (1) {
		int rc = sepol_avtab_iter_next(handle, iter, &ruletype, &src,
					       &tgt, &cls, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT(src > 0);
		CU_ASSERT(tgt > 0);
		CU_ASSERT(cls > 0);
		count++;
	}
	CU_ASSERT_EQUAL(count, expected);
	CU_ASSERT(count >= 5);

	sepol_avtab_iter_destroy(iter);
}

static void test_avtab_iter_filtered(void)
{
	sepol_avtab_iter_t *iter;
	uint32_t ruletype, src, tgt, cls;
	int allow_count = 0, trans_count = 0;

	int has_next;
	CU_ASSERT_EQUAL_FATAL(sepol_avtab_iter_create(handle, policy,
						      AVTAB_ALLOWED, &iter),
			      0);
	while (1) {
		int rc = sepol_avtab_iter_next(handle, iter, &ruletype, &src,
					       &tgt, &cls, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT_EQUAL(ruletype, AVTAB_ALLOWED);
		allow_count++;
	}
	sepol_avtab_iter_destroy(iter);
	CU_ASSERT(allow_count >= 4);

	CU_ASSERT_EQUAL_FATAL(sepol_avtab_iter_create(handle, policy,
						      AVTAB_TRANSITION, &iter),
			      0);
	while (1) {
		int rc = sepol_avtab_iter_next(handle, iter, &ruletype, &src,
					       &tgt, &cls, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT_EQUAL(ruletype, AVTAB_TRANSITION);
		trans_count++;
	}
	sepol_avtab_iter_destroy(iter);
	CU_ASSERT(trans_count >= 1);
}

static void test_avtab_iter_av_data(void)
{
	sepol_avtab_iter_t *iter;
	uint32_t ruletype, src, tgt, cls;

	int has_next;
	CU_ASSERT_EQUAL_FATAL(sepol_avtab_iter_create(handle, policy,
						      AVTAB_ALLOWED, &iter),
			      0);

	int found_perm = 0;
	/*
	 * Asserts inside this loop are intentionally non-fatal once `iter`
	 * (and, further in, `piter`) is allocated: a CU_ASSERT_*_FATAL()
	 * here would longjmp out of the function and skip
	 * sepol_perm_iter_destroy()/sepol_avtab_iter_destroy(), leaking the
	 * iterator(s).
	 */
	while (1) {
		int rc = sepol_avtab_iter_next(handle, iter, &ruletype, &src,
					       &tgt, &cls, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc != 0 || !has_next)
			break;

		uint32_t av_data = sepol_avtab_iter_get_av_data(iter);
		CU_ASSERT(av_data != 0);

		sepol_perm_iter_t *piter = NULL;
		CU_ASSERT_EQUAL(sepol_perm_iter_create(handle, policy, cls,
						       av_data, &piter),
				0);
		if (piter) {
			const char *perm_name = NULL;
			uint32_t perm_val = 0;
			int perm_has_next = 0;
			CU_ASSERT_EQUAL(
				sepol_perm_iter_next(handle, piter, &perm_name,
						     &perm_val, &perm_has_next),
				0);
			CU_ASSERT_EQUAL(perm_has_next, 1);
			CU_ASSERT_PTR_NOT_NULL(perm_name);
			/* The reported value must name this same permission. */
			CU_ASSERT(perm_val >= 1);
			if (perm_name && perm_val >= 1) {
				const char *by_value = NULL;
				CU_ASSERT_EQUAL(sepol_class_perm_value_to_name(
							handle, policy, cls,
							perm_val, &by_value),
						0);
				CU_ASSERT_PTR_NOT_NULL(by_value);
				if (by_value)
					CU_ASSERT_STRING_EQUAL(by_value,
							       perm_name);
				found_perm = 1;
			}
			sepol_perm_iter_destroy(piter);
		}
	}
	sepol_avtab_iter_destroy(iter);
	CU_ASSERT(found_perm);
}

static void test_avtab_iter_type_data(void)
{
	sepol_avtab_iter_t *iter;
	uint32_t ruletype, src, tgt, cls;
	uint32_t type3_val = type_value("TYPE3");

	int has_next;
	CU_ASSERT_EQUAL_FATAL(sepol_avtab_iter_create(handle, policy,
						      AVTAB_TRANSITION, &iter),
			      0);

	int found = 0;
	while (1) {
		int rc = sepol_avtab_iter_next(handle, iter, &ruletype, &src,
					       &tgt, &cls, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;

		uint32_t default_type = sepol_avtab_iter_get_type_data(iter);
		CU_ASSERT(default_type > 0);
		if (default_type == type3_val)
			found = 1;
	}
	sepol_avtab_iter_destroy(iter);
	CU_ASSERT(found);
}

static void test_perm_iter_class1(void)
{
	uint32_t cls1 = class_value("CLASS1");
	uint32_t all_perms = 0xFFFFFFFF;

	sepol_perm_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(sepol_perm_iter_create(handle, policy, cls1,
						     all_perms, &iter),
			      0);

	CU_ASSERT_EQUAL(sepol_perm_iter_get_count(NULL), 0);
	size_t expected_perms = sepol_perm_iter_get_count(iter);
	size_t seen_perms = 0;

	int found_perm1 = 0, found_commonperm1 = 0;
	const char *name;
	uint32_t perm_val;
	int has_next;
	while (1) {
		int rc = sepol_perm_iter_next(handle, iter, &name, &perm_val,
					      &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		seen_perms++;
		CU_ASSERT_PTR_NOT_NULL(name);
		if (!name)
			continue;
		if (strcmp(name, "PERM1") == 0)
			found_perm1 = 1;
		if (strcmp(name, "COMMONPERM1") == 0)
			found_commonperm1 = 1;
	}
	sepol_perm_iter_destroy(iter);
	CU_ASSERT_EQUAL(seen_perms, expected_perms);
	CU_ASSERT(found_perm1);
	CU_ASSERT(found_commonperm1);
}

static void test_bool_value_to_name(void)
{
	policydb_t *p = &policy->p;
	cond_bool_datum_t *b1 = hashtab_search(p->p_bools.table, "BOOL1");
	cond_bool_datum_t *b2 = hashtab_search(p->p_bools.table, "BOOL2");
	CU_ASSERT_PTR_NOT_NULL_FATAL(b1);
	CU_ASSERT_PTR_NOT_NULL_FATAL(b2);

	const char *name;
	CU_ASSERT_EQUAL(sepol_bool_value_to_name(handle, policy, b1->s.value,
						 &name),
			0);
	CU_ASSERT_STRING_EQUAL(name, "BOOL1");

	CU_ASSERT_EQUAL(sepol_bool_value_to_name(handle, policy, b2->s.value,
						 &name),
			0);
	CU_ASSERT_STRING_EQUAL(name, "BOOL2");

	CU_ASSERT_NOT_EQUAL(sepol_bool_value_to_name(handle, policy, 0, &name),
			    0);
	CU_ASSERT_PTR_NULL(name);

	CU_ASSERT_NOT_EQUAL(sepol_bool_value_to_name(handle, policy,
						     p->p_bools.nprim + 1,
						     &name),
			    0);
	CU_ASSERT_PTR_NULL(name);
}

static void test_cond_iter(void)
{
	sepol_cond_iter_t *iter;
	CU_ASSERT_EQUAL_FATAL(sepol_cond_iter_create(handle, policy, &iter), 0);

	CU_ASSERT_EQUAL(sepol_cond_iter_get_count(NULL), 0);
	size_t expected = sepol_cond_iter_get_count(iter);

	int has_next;
	int count = 0;
	while (1) {
		int rc = sepol_cond_iter_next(handle, iter, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		count++;
	}
	/*
	 * iter.conf declares exactly one conditional, so pin the count
	 * rather than just asserting it is non-zero: a *_next() that
	 * yielded the same node twice would otherwise go unnoticed.
	 */
	CU_ASSERT_EQUAL(count, 1);
	CU_ASSERT_EQUAL((size_t)count, expected);

	sepol_cond_iter_destroy(iter);
}

static void test_cond_expr_iter(void)
{
	sepol_cond_iter_t *citer;
	CU_ASSERT_EQUAL_FATAL(sepol_cond_iter_create(handle, policy, &citer),
			      0);

	int has_next;
	int rc = sepol_cond_iter_next(handle, citer, &has_next);
	CU_ASSERT_EQUAL(rc, 0);
	CU_ASSERT(has_next);
	if (rc || !has_next) {
		sepol_cond_iter_destroy(citer);
		return;
	}

	sepol_cond_expr_iter_t *eiter;
	rc = sepol_cond_expr_iter_create(handle, citer, &eiter);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc) {
		sepol_cond_iter_destroy(citer);
		return;
	}

	CU_ASSERT_EQUAL(sepol_cond_expr_iter_get_count(NULL), 0);
	size_t expected_exprs = sepol_cond_expr_iter_get_count(eiter);
	size_t seen_exprs = 0;

	int bool_count = 0, and_count = 0;
	uint32_t expr_type, bool_value;
	while (1) {
		rc = sepol_cond_expr_iter_next(handle, eiter, &expr_type,
					       &bool_value, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		seen_exprs++;
		if (expr_type == SEPOL_COND_BOOL) {
			CU_ASSERT(bool_value > 0);
			bool_count++;
		}
		if (expr_type == SEPOL_COND_AND)
			and_count++;
	}
	CU_ASSERT_EQUAL(bool_count, 2);
	CU_ASSERT_EQUAL(and_count, 1);
	CU_ASSERT_EQUAL(seen_exprs, expected_exprs);

	sepol_cond_expr_iter_destroy(eiter);
	sepol_cond_iter_destroy(citer);
}

static void test_cond_rule_iter(void)
{
	sepol_cond_iter_t *citer;
	CU_ASSERT_EQUAL_FATAL(sepol_cond_iter_create(handle, policy, &citer),
			      0);

	int has_next;
	int rc = sepol_cond_iter_next(handle, citer, &has_next);
	CU_ASSERT_EQUAL(rc, 0);
	CU_ASSERT(has_next);
	if (rc || !has_next) {
		sepol_cond_iter_destroy(citer);
		return;
	}

	/* True list */
	sepol_cond_rule_iter_t *riter;
	rc = sepol_cond_rule_iter_create(handle, citer, 1, &riter);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc) {
		sepol_cond_iter_destroy(citer);
		return;
	}

	CU_ASSERT_EQUAL(sepol_cond_rule_iter_get_count(NULL), 0);
	size_t expected_true = sepol_cond_rule_iter_get_count(riter);

	uint32_t ruletype, src, tgt, cls;
	int true_count = 0;
	while (1) {
		rc = sepol_cond_rule_iter_next(handle, riter, &ruletype, &src,
					       &tgt, &cls, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT(src > 0);
		CU_ASSERT(tgt > 0);
		CU_ASSERT(cls > 0);

		/* xperm rules don't populate the plain av_data field (their
		 * permission set lives in the xperms sub-structure instead),
		 * so only check av_data for non-xperm rule types. */
		if (!(ruletype & AVTAB_XPERMS)) {
			uint32_t av = sepol_cond_rule_iter_get_av_data(riter);
			CU_ASSERT(av != 0);
		}
		true_count++;
	}
	CU_ASSERT(true_count >= 1);
	CU_ASSERT_EQUAL((size_t)true_count, expected_true);
	sepol_cond_rule_iter_destroy(riter);

	/* False list */
	rc = sepol_cond_rule_iter_create(handle, citer, 0, &riter);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc) {
		sepol_cond_iter_destroy(citer);
		return;
	}

	int false_count = 0;
	while (1) {
		rc = sepol_cond_rule_iter_next(handle, riter, &ruletype, &src,
					       &tgt, &cls, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;
		CU_ASSERT(src > 0);
		CU_ASSERT(tgt > 0);
		CU_ASSERT(cls > 0);
		uint32_t av = sepol_cond_rule_iter_get_av_data(riter);
		CU_ASSERT(av != 0);
		false_count++;
	}
	CU_ASSERT(false_count >= 1);
	sepol_cond_rule_iter_destroy(riter);

	sepol_cond_iter_destroy(citer);
}

static void test_xperm_iter(void)
{
	sepol_avtab_iter_t *iter;
	int has_next;
	CU_ASSERT_EQUAL_FATAL(sepol_avtab_iter_create(handle, policy,
						      AVTAB_XPERMS_ALLOWED,
						      &iter),
			      0);

	uint32_t ruletype, src, tgt, cls;
	int xperm_count = 0;
	unsigned int seen_xperm_words = 0;
	/*
	 * Asserts inside this loop are intentionally non-fatal once `iter`
	 * (and, further in, `xiter`) is allocated: a CU_ASSERT_*_FATAL()
	 * here would longjmp out of the function and skip
	 * sepol_xperm_iter_destroy()/sepol_avtab_iter_destroy(), leaking
	 * the iterator(s).
	 */
	while (1) {
		int rc = sepol_avtab_iter_next(handle, iter, &ruletype, &src,
					       &tgt, &cls, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc != 0 || !has_next)
			break;
		CU_ASSERT_EQUAL(ruletype, AVTAB_XPERMS_ALLOWED);

		uint8_t xtype = sepol_avtab_iter_get_xperm_type(iter);
		CU_ASSERT(xtype == AVTAB_XPERMS_IOCTLFUNCTION ||
			  xtype == AVTAB_XPERMS_IOCTLDRIVER);
		CU_ASSERT(sepol_avtab_iter_get_xperm_driver(iter) > 0);

		sepol_xperm_iter_t *xiter = NULL;
		CU_ASSERT_EQUAL(sepol_xperm_iter_create(handle, iter, &xiter),
				0);
		if (!xiter)
			continue;

		CU_ASSERT_EQUAL(sepol_xperm_iter_get_count(NULL), 0);
		size_t expected_vals = sepol_xperm_iter_get_count(xiter);

		uint16_t value;
		int xhas_next;
		int val_count = 0;
		while (1) {
			int xrc = sepol_xperm_iter_next(handle, xiter, &value,
							&xhas_next);
			CU_ASSERT_EQUAL(xrc, 0);
			if (xrc != 0 || !xhas_next)
				break;
			/*
			 * The TYPE1/TYPE2 rule in iter.conf is
			 *   allowxperm ... ioctl
			 *       { 0x5401 0x5402 0x5420 0x5480 0x54ff };
			 * *value is the function byte alone (the 0x54 driver
			 * comes from sepol_avtab_iter_get_xperm_driver()), so
			 * the expected values are 0x01, 0x02, 0x20, 0x80 and
			 * 0xff. Those land in words 0, 0, 1, 4 and 7 of the
			 * 8-word/256-bit perms[] array, so draining this rule
			 * walks past word 0 - which a fixture using only low
			 * function numbers never does.
			 */
			if (xtype == AVTAB_XPERMS_IOCTLFUNCTION &&
			    sepol_avtab_iter_get_xperm_driver(iter) == 0x54 &&
			    src == type_value("TYPE1") &&
			    tgt == type_value("TYPE2")) {
				switch (value) {
				case 0x01:
				case 0x02:
				case 0x20:
				case 0x80:
				case 0xff:
					seen_xperm_words |= 1u << (value >> 5);
					break;
				default:
					CU_FAIL("unexpected ioctl xperm value");
					break;
				}
			}
			val_count++;
		}
		CU_ASSERT(val_count > 0);
		CU_ASSERT_EQUAL((size_t)val_count, expected_vals);
		sepol_xperm_iter_destroy(xiter);
		xperm_count++;
	}
	CU_ASSERT(xperm_count >= 1);
	/* words 0, 1, 4 and 7 must all have been reached */
	CU_ASSERT_EQUAL(seen_xperm_words,
			(1u << 0) | (1u << 1) | (1u << 4) | (1u << 7));

	sepol_avtab_iter_destroy(iter);
}

static void test_cond_rule_xperm(void)
{
	sepol_cond_iter_t *citer;
	CU_ASSERT_EQUAL_FATAL(sepol_cond_iter_create(handle, policy, &citer),
			      0);

	int has_next;
	int found_xperm = 0;

	/*
	 * Asserts inside these nested loops are intentionally non-fatal
	 * once the corresponding iterator (citer/riter/xiter) is allocated:
	 * a CU_ASSERT_*_FATAL() here would longjmp out of the function and
	 * skip sepol_xperm_iter_destroy()/sepol_cond_rule_iter_destroy()/
	 * sepol_cond_iter_destroy(), leaking the iterator(s).
	 */
	while (1) {
		int rc = sepol_cond_iter_next(handle, citer, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc != 0 || !has_next)
			break;

		/* iter.conf's `allowxperm` is in the true list. */
		sepol_cond_rule_iter_t *riter = NULL;
		CU_ASSERT_EQUAL(sepol_cond_rule_iter_create(handle, citer, 1,
							    &riter),
				0);
		if (!riter)
			continue;

		uint32_t ruletype, src, tgt, cls;
		while (1) {
			int rrc = sepol_cond_rule_iter_next(handle, riter,
							    &ruletype, &src,
							    &tgt, &cls,
							    &has_next);
			CU_ASSERT_EQUAL(rrc, 0);
			if (rrc != 0 || !has_next)
				break;
			if (!(ruletype & AVTAB_XPERMS))
				continue;

			found_xperm = 1;
			CU_ASSERT(src > 0);
			CU_ASSERT(tgt > 0);
			CU_ASSERT(cls > 0);

			uint8_t xtype =
				sepol_cond_rule_iter_get_xperm_type(riter);
			CU_ASSERT(xtype == AVTAB_XPERMS_IOCTLFUNCTION ||
				  xtype == AVTAB_XPERMS_IOCTLDRIVER);
			CU_ASSERT(sepol_cond_rule_iter_get_xperm_driver(riter) >
				  0);

			sepol_xperm_iter_t *xiter = NULL;
			CU_ASSERT_EQUAL(sepol_cond_rule_xperm_iter_create(
						handle, riter, &xiter),
					0);
			if (!xiter)
				continue;

			uint16_t value;
			int xhas_next;
			int val_count = 0;
			while (1) {
				int xrc = sepol_xperm_iter_next(
					handle, xiter, &value, &xhas_next);
				CU_ASSERT_EQUAL(xrc, 0);
				if (xrc != 0 || !xhas_next)
					break;
				val_count++;
			}
			CU_ASSERT(val_count > 0);
			sepol_xperm_iter_destroy(xiter);
		}
		sepol_cond_rule_iter_destroy(riter);
	}
	CU_ASSERT(found_xperm);

	sepol_cond_iter_destroy(citer);
}

static void test_cond_rule_type_data(void)
{
	sepol_cond_iter_t *citer;
	CU_ASSERT_EQUAL_FATAL(sepol_cond_iter_create(handle, policy, &citer),
			      0);

	int has_next;
	int found_type_trans = 0;

	while (1) {
		int rc = sepol_cond_iter_next(handle, citer, &has_next);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc)
			break;
		if (!has_next)
			break;

		/* Check both true and false lists */
		for (int branch = 0; branch <= 1; branch++) {
			sepol_cond_rule_iter_t *riter;

			/* citer is live; must not longjmp past its destroy. */
			rc = sepol_cond_rule_iter_create(handle, citer, branch,
							 &riter);
			CU_ASSERT_EQUAL(rc, 0);
			if (rc)
				break;

			uint32_t ruletype, src, tgt, cls;
			while (1) {
				rc = sepol_cond_rule_iter_next(handle, riter,
							       &ruletype, &src,
							       &tgt, &cls,
							       &has_next);
				CU_ASSERT_EQUAL(rc, 0);
				if (rc)
					break;
				if (!has_next)
					break;
				if (ruletype == AVTAB_TRANSITION) {
					uint32_t def_type =
						sepol_cond_rule_iter_get_type_data(
							riter);
					CU_ASSERT(def_type > 0);
					found_type_trans = 1;
				}
			}
			sepol_cond_rule_iter_destroy(riter);
		}
	}
	CU_ASSERT(found_type_trans);

	sepol_cond_iter_destroy(citer);
}

static void test_iter_null_output_args(void)
{
	/* _iter_create: NULL policydb must fail and clear *iter. */
	int has_next;
	sepol_avtab_iter_t *aiter = (void *)0xdeadbeef;
	CU_ASSERT(sepol_avtab_iter_create(handle, NULL, 0, &aiter) != 0);
	CU_ASSERT_PTR_NULL(aiter);

	sepol_cond_iter_t *citer = (void *)0xdeadbeef;
	CU_ASSERT(sepol_cond_iter_create(handle, NULL, &citer) != 0);
	CU_ASSERT_PTR_NULL(citer);

	/* _iter_next: any NULL output parameter must be rejected rather
	 * than dereferenced. */
	CU_ASSERT_EQUAL_FATAL(
		sepol_avtab_iter_create(handle, policy, 0, &aiter), 0);
	uint32_t ruletype, src, tgt, cls;
	CU_ASSERT(sepol_avtab_iter_next(handle, aiter, NULL, &src, &tgt, &cls,
					&has_next) != 0);
	CU_ASSERT(sepol_avtab_iter_next(handle, aiter, &ruletype, NULL, &tgt,
					&cls, &has_next) != 0);
	CU_ASSERT(sepol_avtab_iter_next(handle, aiter, &ruletype, &src, NULL,
					&cls, &has_next) != 0);
	CU_ASSERT(sepol_avtab_iter_next(handle, aiter, &ruletype, &src, &tgt,
					NULL, &has_next) != 0);
	CU_ASSERT(sepol_avtab_iter_next(handle, aiter, &ruletype, &src, &tgt,
					&cls, NULL) != 0);
	CU_ASSERT_EQUAL(sepol_avtab_iter_next(handle, aiter, &ruletype, &src,
					      &tgt, &cls, &has_next),
			0);
	sepol_avtab_iter_destroy(aiter);

	/* _iter_create: an out-of-range class value must fail and clear
	 * *iter, matching sepol_common_perm_iter_create()'s equivalent
	 * validation. */
	sepol_perm_iter_t *piter = (void *)0xdeadbeef;
	CU_ASSERT(sepol_perm_iter_create(handle, policy, 0, ~0u, &piter) != 0);
	CU_ASSERT_PTR_NULL(piter);
	piter = (void *)0xdeadbeef;
	CU_ASSERT(sepol_perm_iter_create(handle, policy, 9999, ~0u, &piter) !=
		  0);
	CU_ASSERT_PTR_NULL(piter);

	CU_ASSERT_EQUAL_FATAL(sepol_perm_iter_create(handle, policy,
						     class_value("CLASS1"), ~0u,
						     &piter),
			      0);
	int dummy_has_next;
	uint32_t dummy_val;
	CU_ASSERT(sepol_perm_iter_next(handle, piter, NULL, &dummy_val,
				       &dummy_has_next) != 0);
	const char *dummy_name;
	CU_ASSERT(sepol_perm_iter_next(handle, piter, &dummy_name, NULL,
				       &dummy_has_next) != 0);
	CU_ASSERT(sepol_perm_iter_next(handle, piter, &dummy_name, &dummy_val,
				       NULL) != 0);
	sepol_perm_iter_destroy(piter);

	CU_ASSERT_EQUAL_FATAL(sepol_avtab_iter_create(handle, policy,
						      AVTAB_XPERMS_ALLOWED,
						      &aiter),
			      0);
	int rc = sepol_avtab_iter_next(handle, aiter, &ruletype, &src, &tgt,
				       &cls, &has_next);
	CU_ASSERT_EQUAL(rc, 0);
	CU_ASSERT(has_next);
	/*
	 * aiter is live, so nothing here may longjmp. If the fixture ever
	 * stops providing an xperm rule, stop rather than probing an
	 * iterator that is not positioned on one.
	 */
	if (rc == 0 && has_next) {
		sepol_xperm_iter_t *xiter;

		rc = sepol_xperm_iter_create(handle, aiter, &xiter);
		CU_ASSERT_EQUAL(rc, 0);
		if (rc == 0) {
			uint16_t value;

			CU_ASSERT(sepol_xperm_iter_next(handle, xiter, NULL,
							&has_next) != 0);
			CU_ASSERT(sepol_xperm_iter_next(handle, xiter, &value,
							NULL) != 0);
			sepol_xperm_iter_destroy(xiter);
		}
	}
	sepol_avtab_iter_destroy(aiter);

	CU_ASSERT_EQUAL_FATAL(sepol_cond_iter_create(handle, policy, &citer),
			      0);
	CU_ASSERT(sepol_cond_iter_next(handle, citer, NULL) != 0);

	rc = sepol_cond_iter_next(handle, citer, &has_next);
	CU_ASSERT_EQUAL(rc, 0);
	CU_ASSERT_TRUE(has_next);
	/* citer is live; see the comment above. */
	if (rc || !has_next) {
		sepol_cond_iter_destroy(citer);
		return;
	}

	sepol_cond_expr_iter_t *eiter;

	rc = sepol_cond_expr_iter_create(handle, citer, &eiter);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc) {
		sepol_cond_iter_destroy(citer);
		return;
	}
	uint32_t expr_type, bool_value;
	CU_ASSERT(sepol_cond_expr_iter_next(handle, eiter, NULL, &bool_value,
					    &has_next) != 0);
	CU_ASSERT(sepol_cond_expr_iter_next(handle, eiter, &expr_type, NULL,
					    &has_next) != 0);
	CU_ASSERT(sepol_cond_expr_iter_next(handle, eiter, &expr_type,
					    &bool_value, NULL) != 0);
	sepol_cond_expr_iter_destroy(eiter);

	sepol_cond_rule_iter_t *riter;

	/* citer is still live; see above. */
	rc = sepol_cond_rule_iter_create(handle, citer, 1, &riter);
	CU_ASSERT_EQUAL(rc, 0);
	if (rc) {
		sepol_cond_iter_destroy(citer);
		return;
	}
	CU_ASSERT(sepol_cond_rule_iter_next(handle, riter, NULL, &src, &tgt,
					    &cls, &has_next) != 0);
	CU_ASSERT(sepol_cond_rule_iter_next(handle, riter, &ruletype, NULL,
					    &tgt, &cls, &has_next) != 0);
	CU_ASSERT(sepol_cond_rule_iter_next(handle, riter, &ruletype, &src,
					    NULL, &cls, &has_next) != 0);
	CU_ASSERT(sepol_cond_rule_iter_next(handle, riter, &ruletype, &src,
					    &tgt, NULL, &has_next) != 0);
	CU_ASSERT(sepol_cond_rule_iter_next(handle, riter, &ruletype, &src,
					    &tgt, &cls, NULL) != 0);
	sepol_cond_rule_iter_destroy(riter);

	sepol_cond_iter_destroy(citer);
}

int av_rule_add_tests(CU_pSuite suite)
{
	if (CU_add_test(suite, "avtab_iter_all", test_avtab_iter_all) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "avtab_iter_filtered",
			test_avtab_iter_filtered) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "avtab_iter_av_data", test_avtab_iter_av_data) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "avtab_iter_type_data",
			test_avtab_iter_type_data) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "perm_iter_class1", test_perm_iter_class1) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "bool_value_to_name", test_bool_value_to_name) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "cond_iter", test_cond_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "cond_expr_iter", test_cond_expr_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "cond_rule_iter", test_cond_rule_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "cond_rule_xperm", test_cond_rule_xperm) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "xperm_iter", test_xperm_iter) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "cond_rule_type_data",
			test_cond_rule_type_data) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "iter_null_output_args",
			test_iter_null_output_args) == NULL)
		return CU_get_error();
	return 0;
}
