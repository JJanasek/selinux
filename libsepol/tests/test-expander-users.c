/*
 * Authors: Chad Sellers <csellers@tresys.com>
 *          Joshua Brindle <jbrindle@tresys.com>
 *          Chris PeBenito <cpebenito@tresys.com>
 *
 * Copyright (C) 2006 Tresys Technology, LLC
 *
 *  This library is free software; you can redistribute it and/or
 *  modify it under the terms of the GNU Lesser General Public
 *  License as published by the Free Software Foundation; either
 *  version 2.1 of the License, or (at your option) any later version.
 *
 *  This library is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 *  Lesser General Public License for more details.
 *
 *  You should have received a copy of the GNU Lesser General Public
 *  License along with this library; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
 */

#include "test-expander-users.h"
#include "helpers.h"

#include <sepol/context.h>
#include <sepol/context_record.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>
#include <sepol/policydb/policydb.h>
#include <sepol/user_record.h>
#include <sepol/users.h>
#include <CUnit/Basic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern policydb_t user_expanded;
extern int mls;

static void check_user_roles(policydb_t *p, const char *user_name,
			     const char **role_names, int num_roles)
{
	user_datum_t *user;
	ebitmap_node_t *tnode;
	unsigned int i;
	int j;
	unsigned char *found; /* array of booleans of roles found */
	int extra = 0; /* number of extra roles found */

	user = (user_datum_t *)hashtab_search(p->p_users.table, user_name);
	if (!user) {
		printf("%s not found\n", user_name);
		CU_FAIL("user not found");
		return;
	}
	found = calloc(num_roles, sizeof(unsigned char));
	CU_ASSERT_FATAL(found != NULL);
	ebitmap_for_each_positive_bit(&user->roles.roles, tnode, i) {
		extra++;
		for (j = 0; j < num_roles; j++) {
			if (strcmp(role_names[j], p->p_role_val_to_name[i]) ==
			    0) {
				extra--;
				found[j] += 1;
				break;
			}
		}
	}
	for (j = 0; j < num_roles; j++) {
		if (found[j] != 1) {
			printf("role %s associated with user %s %d times\n",
			       role_names[j], user_name, found[j]);
			CU_FAIL("user mapping failure\n");
		}
	}
	free(found);
	CU_ASSERT_EQUAL(extra, 0);
}

void test_expander_user_mapping(void)
{
	const char *roles1[] = { "user_check_1_1_r", "user_check_1_2_r" };

	check_user_roles(&user_expanded, "user_check_1", roles1, 2);
}

/*
 * Expand user-base.conf into a kernel-format policydb, the kind of policy
 * that libsemanage passes to sepol_user_modify().
 */
static sepol_policydb_t *load_kernel_user_policy(void)
{
	sepol_policydb_t *kern = NULL;
	policydb_t base;

	if (test_load_policy(&base, POLICY_BASE, mls, "test-expander",
			     "user-base.conf"))
		return NULL;
	if (sepol_policydb_create(&kern) ||
	    link_modules(NULL, &base, NULL, 0, 0) ||
	    expand_module(NULL, &base, &kern->p, 0, 0)) {
		sepol_policydb_free(kern);
		kern = NULL;
	}
	policydb_destroy(&base);
	return kern;
}

/* 1 if the context is valid in the policy, 0 if not, -1 on error. */
static int context_valid(sepol_policydb_t *p, const char *ctx)
{
	sepol_context_t *con = NULL;
	char str[128];
	int rc;

	snprintf(str, sizeof(str), "%s%s", ctx, mls ? ":s0" : "");
	if (sepol_context_from_string(NULL, str, &con))
		return -1;
	rc = sepol_context_check(NULL, p, con) == 0;
	sepol_context_free(con);
	return rc;
}

static sepol_user_t *query_user(sepol_policydb_t *p, const char *name)
{
	sepol_user_key_t *key = NULL;
	sepol_user_t *user = NULL;

	if (sepol_user_key_create(NULL, name, &key))
		return NULL;
	if (sepol_user_query(NULL, p, key, &user))
		user = NULL;
	sepol_user_key_free(key);
	return user;
}

static int modify_user(sepol_policydb_t *p, const sepol_user_t *user)
{
	sepol_user_key_t *key = NULL;
	int rc;

	if (sepol_user_key_create(NULL, sepol_user_get_name(user), &key))
		return -1;
	rc = sepol_user_modify(NULL, p, key, user);
	sepol_user_key_free(key);
	return rc;
}

/*
 * A modification that fails validation (here an undefined role) must
 * leave the existing user as it was.
 */
void test_user_modify_failure_keeps_user(void)
{
	sepol_policydb_t *kern = load_kernel_user_policy();
	sepol_user_t *joe = NULL, *after = NULL;
	const char **roles = NULL;
	unsigned int nroles = 0;

	CU_ASSERT_PTR_NOT_NULL_FATAL(kern);
	joe = query_user(kern, "joe");
	CU_ASSERT_PTR_NOT_NULL(joe);
	if (!joe)
		goto out;
	CU_ASSERT_EQUAL(context_valid(kern, "joe:user_r:user_t"), 1);

	CU_ASSERT_EQUAL(sepol_user_add_role(NULL, joe, "no_such_r"), 0);
	CU_ASSERT_NOT_EQUAL(modify_user(kern, joe), 0);

	after = query_user(kern, "joe");
	CU_ASSERT_PTR_NOT_NULL(after);
	if (after) {
		CU_ASSERT_EQUAL(
			sepol_user_get_roles(NULL, after, &roles, &nroles), 0);
		CU_ASSERT_EQUAL(nroles, 1);
		if (nroles == 1)
			CU_ASSERT_STRING_EQUAL(roles[0], "user_r");
		free(roles);
	}
	CU_ASSERT_EQUAL(context_valid(kern, "joe:user_r:user_t"), 1);
out:
	sepol_user_free(after);
	sepol_user_free(joe);
	sepol_policydb_free(kern);
}

/*
 * After an existing user's roles change, contexts are validated against
 * the new roles, not the old ones or none.
 */
void test_user_modify_updates_role_cache(void)
{
	sepol_policydb_t *kern = load_kernel_user_policy();
	sepol_user_t *joe = NULL;
	const char *sysadm[] = { "sysadm_r" };

	CU_ASSERT_PTR_NOT_NULL_FATAL(kern);
	joe = query_user(kern, "joe");
	CU_ASSERT_PTR_NOT_NULL(joe);
	if (!joe)
		goto out;
	CU_ASSERT_EQUAL(context_valid(kern, "joe:sysadm_r:system_t"), 0);

	CU_ASSERT_EQUAL(sepol_user_set_roles(NULL, joe, sysadm, 1), 0);
	CU_ASSERT_EQUAL(modify_user(kern, joe), 0);

	CU_ASSERT_EQUAL(context_valid(kern, "joe:sysadm_r:system_t"), 1);
	CU_ASSERT_EQUAL(context_valid(kern, "joe:user_r:user_t"), 0);
out:
	sepol_user_free(joe);
	sepol_policydb_free(kern);
}

/*
 * Add a user with the given MLS level and range (ignored without MLS).
 * Returns what sepol_user_modify() returns.
 */
static int add_user_mls(sepol_policydb_t *p, const char *name, const char *role,
			const char *level, const char *range)
{
	sepol_user_t *user = NULL;
	const char *roles[] = { role };
	int rc = -1;

	if (sepol_user_create(NULL, &user))
		return -1;
	if (sepol_user_set_name(NULL, user, name) ||
	    sepol_user_set_roles(NULL, user, roles, 1))
		goto out;
	if (mls && (sepol_user_set_mlslevel(NULL, user, level) ||
		    sepol_user_set_mlsrange(NULL, user, range)))
		goto out;
	rc = modify_user(p, user);
out:
	sepol_user_free(user);
	return rc;
}

/*
 * On a base policy a level or range with a category that its sensitivity
 * does not allow is refused, since expand_module() would reject the whole
 * policy for it.
 */
void test_user_modify_category_not_in_level(void)
{
	user_datum_t *usr;
	sepol_policydb_t base;

	if (!mls)
		return;

	memset(&base, 0, sizeof(base));
	CU_ASSERT_EQUAL_FATAL(test_load_policy(&base.p, POLICY_BASE, mls,
					       "test-expander",
					       "user-sens.conf"),
			      0);
	/* s0 allows only c0 and c1. */
	CU_ASSERT_NOT_EQUAL(
		add_user_mls(&base, "range_u", "ROLE1", "s0", "s0-s0:c3"), 0);
	CU_ASSERT_NOT_EQUAL(add_user_mls(&base, "level_u", "ROLE1", "s0:c3",
					 "s0-s1:c0.c5"),
			    0);
	CU_ASSERT_PTR_NULL(hashtab_search(base.p.p_users.table, "range_u"));
	CU_ASSERT_PTR_NULL(hashtab_search(base.p.p_users.table, "level_u"));
	/* An existing user is left as it was. */
	CU_ASSERT_NOT_EQUAL(
		add_user_mls(&base, "USER1", "ROLE1", "s0", "s0-s0:c3"), 0);
	usr = hashtab_search(base.p.p_users.table, "USER1");
	CU_ASSERT_PTR_NOT_NULL_FATAL(usr);
	CU_ASSERT_EQUAL(usr->exp_range.level[1].sens, 2);
	CU_ASSERT_EQUAL(ebitmap_cardinality(&usr->exp_range.level[1].cat), 6);
	/* s1 allows c3. */
	CU_ASSERT_EQUAL(add_user_mls(&base, "ok_u", "ROLE1", "s1:c3",
				     "s0-s1:c0.c5"),
			0);
	CU_ASSERT_PTR_NOT_NULL(hashtab_search(base.p.p_users.table, "ok_u"));
	policydb_destroy(&base.p);
}

/*
 * On a base policy a default level outside the user's range is refused,
 * since expand_module() would reject the whole policy for it. A kernel
 * policy has always accepted such a user and still does.
 */
void test_user_modify_level_outside_range(void)
{
	sepol_policydb_t base, *kern;

	if (!mls)
		return;

	memset(&base, 0, sizeof(base));
	CU_ASSERT_EQUAL_FATAL(test_load_policy(&base.p, POLICY_BASE, mls,
					       "test-expander",
					       "user-base.conf"),
			      0);
	CU_ASSERT_NOT_EQUAL(add_user_mls(&base, "outside_u", "user_r", "s0:c5",
					 "s0-s0:c1"),
			    0);
	CU_ASSERT_PTR_NULL(hashtab_search(base.p.p_users.table, "outside_u"));
	/* A level inside the range is still fine. */
	CU_ASSERT_EQUAL(add_user_mls(&base, "inside_u", "user_r", "s0:c1",
				     "s0-s0:c1"),
			0);
	policydb_destroy(&base.p);

	kern = load_kernel_user_policy();
	CU_ASSERT_PTR_NOT_NULL_FATAL(kern);
	CU_ASSERT_EQUAL(add_user_mls(kern, "outside_u", "user_r", "s0:c5",
				     "s0-s0:c1"),
			0);
	sepol_policydb_free(kern);
}

/*
 * Modifying a user keeps its bounds. Only CIL can write userbounds, so
 * set the bound directly on a loaded policy.
 */
void test_user_modify_keeps_bounds(void)
{
	sepol_policydb_t *kern = load_kernel_user_policy();
	user_datum_t *joe, *root;
	sepol_user_t *rec = NULL;
	const char *sysadm[] = { "sysadm_r" };
	const char *system[] = { "system_r" };
	role_datum_t *sysadm_r, *system_r;

	CU_ASSERT_PTR_NOT_NULL_FATAL(kern);
	joe = hashtab_search(kern->p.p_users.table, "joe");
	root = hashtab_search(kern->p.p_users.table, "root");
	CU_ASSERT_PTR_NOT_NULL_FATAL(joe);
	CU_ASSERT_PTR_NOT_NULL_FATAL(root);
	joe->bounds = root->s.value;

	rec = query_user(kern, "joe");
	CU_ASSERT_PTR_NOT_NULL(rec);
	if (rec) {
		CU_ASSERT_EQUAL(sepol_user_set_roles(NULL, rec, sysadm, 1), 0);
		CU_ASSERT_EQUAL(modify_user(kern, rec), 0);
		sepol_user_free(rec);
	}
	joe = hashtab_search(kern->p.p_users.table, "joe");
	CU_ASSERT_PTR_NOT_NULL_FATAL(joe);
	CU_ASSERT_EQUAL(joe->bounds, root->s.value);

	/*
	 * A role that the bounding user does not have is refused: the kernel
	 * would not load the policy. root has user_r and sysadm_r only.
	 */
	sysadm_r = hashtab_search(kern->p.p_roles.table, "sysadm_r");
	system_r = hashtab_search(kern->p.p_roles.table, "system_r");
	CU_ASSERT_PTR_NOT_NULL_FATAL(sysadm_r);
	CU_ASSERT_PTR_NOT_NULL_FATAL(system_r);
	CU_ASSERT_FALSE(
		ebitmap_get_bit(&root->roles.roles, system_r->s.value - 1));
	rec = query_user(kern, "joe");
	CU_ASSERT_PTR_NOT_NULL(rec);
	if (rec) {
		CU_ASSERT_EQUAL(sepol_user_set_roles(NULL, rec, system, 1), 0);
		CU_ASSERT_NOT_EQUAL(modify_user(kern, rec), 0);
		sepol_user_free(rec);
	}
	joe = hashtab_search(kern->p.p_users.table, "joe");
	CU_ASSERT_PTR_NOT_NULL_FATAL(joe);
	CU_ASSERT_EQUAL(joe->bounds, root->s.value);
	CU_ASSERT_TRUE(
		ebitmap_get_bit(&joe->roles.roles, sysadm_r->s.value - 1));
	CU_ASSERT_FALSE(
		ebitmap_get_bit(&joe->roles.roles, system_r->s.value - 1));
	sepol_policydb_free(kern);
}
