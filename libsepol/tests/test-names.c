/*
 * The existing record functions on a kernel policy with a name or a value
 * missing from its index: they fail, or skip the value, instead of crashing.
 * policydb_validate() accepts a value that no symbol uses, and a damaged or
 * partly built index can lack a name.
 */
#include "test-names.h"
#include "helpers.h"

#include <CUnit/Basic.h>
#include <stdlib.h>
#include <string.h>

#include <sepol/booleans.h>
#include <sepol/debug.h>
#include <sepol/handle.h>
#include <sepol/interfaces.h>
#include <sepol/nodes.h>
#include <sepol/policydb.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/util.h>
#include <sepol/ports.h>
#include <sepol/users.h>

extern int mls;

static sepol_policydb_t *kern;
static sepol_handle_t *handle;

int names_test_init(void)
{
	policydb_t base;

	handle = sepol_handle_create();
	if (!handle)
		return -1;
	sepol_msg_set_callback(handle, NULL, NULL);
	if (test_load_policy(&base, POLICY_BASE, mls, "test-names",
			     "names.conf"))
		return -1;
	if (sepol_policydb_create(&kern) ||
	    link_modules(NULL, &base, NULL, 0, 0) ||
	    expand_module(NULL, &base, &kern->p, 0, 0)) {
		policydb_destroy(&base);
		return -1;
	}
	policydb_destroy(&base);
	return 0;
}

int names_test_cleanup(void)
{
	sepol_policydb_free(kern);
	kern = NULL;
	sepol_handle_destroy(handle);
	handle = NULL;
	return 0;
}

static int count_cb(const void *rec __attribute__((unused)), void *arg)
{
	(*(unsigned int *)arg)++;
	return 0;
}

static int port_cb(const sepol_port_t *port, void *arg)
{
	return count_cb(port, arg);
}

static int iface_cb(const sepol_iface_t *iface, void *arg)
{
	return count_cb(iface, arg);
}

static int node_cb(const sepol_node_t *node, void *arg)
{
	return count_cb(node, arg);
}

static int user_cb(const sepol_user_t *user, void *arg)
{
	return count_cb(user, arg);
}

static int bool_cb(const sepol_bool_t *boolean, void *arg)
{
	return count_cb(boolean, arg);
}

/* The port and interface records fail if a name in their context is gone. */
static void test_names_context(void)
{
	policydb_t *p = &kern->p;
	ocontext_t *port = p->ocontexts[OCON_PORT];
	context_struct_t *c;
	char **slots[5];
	ebitmap_node_t *node;
	unsigned int bit, n = 0, i, cnt;

	CU_ASSERT_PTR_NOT_NULL_FATAL(port);
	c = &port->context[0];
	slots[n++] = &p->p_user_val_to_name[c->user - 1];
	slots[n++] = &p->p_role_val_to_name[c->role - 1];
	slots[n++] = &p->p_type_val_to_name[c->type - 1];
	if (mls) {
		slots[n++] = &p->p_sens_val_to_name[c->range.level[0].sens - 1];
		ebitmap_for_each_positive_bit(&c->range.level[1].cat, node,
					      bit) {
			slots[n++] = &p->p_cat_val_to_name[bit];
			break;
		}
	}
	CU_ASSERT_EQUAL(n, mls ? 5 : 3);

	for (i = 0; i < n; i++) {
		char *saved = *slots[i];

		*slots[i] = NULL;
		cnt = 0;
		CU_ASSERT(sepol_port_iterate(handle, kern, port_cb, &cnt) < 0);
		*slots[i] = saved;
	}

	/* The interface and node contexts use the same user name. */
	{
		char *saved = *slots[0];

		*slots[0] = NULL;
		cnt = 0;
		CU_ASSERT(sepol_iface_iterate(handle, kern, iface_cb, &cnt) <
			  0);
		cnt = 0;
		CU_ASSERT(sepol_node_iterate(handle, kern, node_cb, &cnt) < 0);
		*slots[0] = saved;
	}

	cnt = 0;
	CU_ASSERT_EQUAL(sepol_port_iterate(handle, kern, port_cb, &cnt), 0);
	CU_ASSERT_EQUAL(cnt, 1);
	cnt = 0;
	CU_ASSERT_EQUAL(sepol_iface_iterate(handle, kern, iface_cb, &cnt), 0);
	CU_ASSERT_EQUAL(cnt, 1);
	cnt = 0;
	CU_ASSERT_EQUAL(sepol_node_iterate(handle, kern, node_cb, &cnt), 0);
	CU_ASSERT_EQUAL(cnt, 1);
}

/* User and boolean records fail if their name, or a role's, is gone. */
static void test_names_records(void)
{
	policydb_t *p = &kern->p;
	user_datum_t *u = hashtab_search(p->p_users.table, "USER1");
	role_datum_t *r = hashtab_search(p->p_roles.table, "ROLE1");
	cond_bool_datum_t *b = hashtab_search(p->p_bools.table, "BOOL1");
	char *saved;
	unsigned int cnt;

	CU_ASSERT_PTR_NOT_NULL_FATAL(u);
	CU_ASSERT_PTR_NOT_NULL_FATAL(r);
	CU_ASSERT_PTR_NOT_NULL_FATAL(b);

	saved = p->p_user_val_to_name[u->s.value - 1];
	p->p_user_val_to_name[u->s.value - 1] = NULL;
	cnt = 0;
	CU_ASSERT(sepol_user_iterate(handle, kern, user_cb, &cnt) < 0);
	p->p_user_val_to_name[u->s.value - 1] = saved;

	saved = p->p_role_val_to_name[r->s.value - 1];
	p->p_role_val_to_name[r->s.value - 1] = NULL;
	cnt = 0;
	CU_ASSERT(sepol_user_iterate(handle, kern, user_cb, &cnt) < 0);
	p->p_role_val_to_name[r->s.value - 1] = saved;

	saved = p->p_bool_val_to_name[b->s.value - 1];
	p->p_bool_val_to_name[b->s.value - 1] = NULL;
	cnt = 0;
	CU_ASSERT(sepol_bool_iterate(handle, kern, bool_cb, &cnt) < 0);
	p->p_bool_val_to_name[b->s.value - 1] = saved;

	cnt = 0;
	CU_ASSERT_EQUAL(sepol_user_iterate(handle, kern, user_cb, &cnt), 0);
	CU_ASSERT_EQUAL(cnt, 2);
	cnt = 0;
	CU_ASSERT_EQUAL(sepol_bool_iterate(handle, kern, bool_cb, &cnt), 0);
	CU_ASSERT_EQUAL(cnt, 2);
}

int names_add_tests(CU_pSuite suite)
{
	if (CU_add_test(suite, "names_context", test_names_context) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "names_records", test_names_records) == NULL)
		return CU_get_error();
	return 0;
}
