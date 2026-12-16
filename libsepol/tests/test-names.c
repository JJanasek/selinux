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
#include <sepol/kernel_to_conf.h>
#include <sepol/nodes.h>
#include <sepol/policydb.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/link.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/services.h>
#include <sepol/policydb/sidtab.h>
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

/* A value that no user or boolean uses is skipped. */
static void test_names_unused_values(void)
{
	policydb_t *p = &kern->p;
	user_datum_t *u = hashtab_search(p->p_users.table, "USER2");
	cond_bool_datum_t *b = hashtab_search(p->p_bools.table, "BOOL2");
	char *uname, *bname;
	unsigned int cnt, count;

	CU_ASSERT_PTR_NOT_NULL_FATAL(u);
	CU_ASSERT_PTR_NOT_NULL_FATAL(b);

	/*
	 * Make the value unused as a policy file read back with a gap has it:
	 * no table entry, no name and no datum for the value.
	 */
	uname = p->p_user_val_to_name[u->s.value - 1];
	CU_ASSERT_EQUAL_FATAL(
		hashtab_remove(p->p_users.table, uname, NULL, NULL), 0);
	p->p_user_val_to_name[u->s.value - 1] = NULL;
	p->user_val_to_struct[u->s.value - 1] = NULL;
	cnt = 0;
	CU_ASSERT_EQUAL(sepol_user_iterate(handle, kern, user_cb, &cnt), 0);
	CU_ASSERT_EQUAL(cnt, 1);
	CU_ASSERT_EQUAL(sepol_user_count(handle, kern, &count), 0);
	CU_ASSERT_EQUAL(count, cnt);
	p->p_user_val_to_name[u->s.value - 1] = uname;
	p->user_val_to_struct[u->s.value - 1] = u;
	CU_ASSERT_EQUAL_FATAL(hashtab_insert(p->p_users.table, uname, u), 0);

	bname = p->p_bool_val_to_name[b->s.value - 1];
	CU_ASSERT_EQUAL_FATAL(
		hashtab_remove(p->p_bools.table, bname, NULL, NULL), 0);
	p->p_bool_val_to_name[b->s.value - 1] = NULL;
	p->bool_val_to_struct[b->s.value - 1] = NULL;
	cnt = 0;
	CU_ASSERT_EQUAL(sepol_bool_iterate(handle, kern, bool_cb, &cnt), 0);
	CU_ASSERT_EQUAL(cnt, 1);
	CU_ASSERT_EQUAL(sepol_bool_count(handle, kern, &count), 0);
	CU_ASSERT_EQUAL(count, cnt);
	p->p_bool_val_to_name[b->s.value - 1] = bname;
	p->bool_val_to_struct[b->s.value - 1] = b;
	CU_ASSERT_EQUAL_FATAL(hashtab_insert(p->p_bools.table, bname, b), 0);

	CU_ASSERT_EQUAL(sepol_user_count(handle, kern, &count), 0);
	CU_ASSERT_EQUAL(count, 2);
	CU_ASSERT_EQUAL(sepol_bool_count(handle, kern, &count), 0);
	CU_ASSERT_EQUAL(count, 2);
}

/* sepol_av_to_string() rejects a class the policy does not have. */
static void test_names_av_to_string(void)
{
	policydb_t *p = &kern->p;
	char *s;

	CU_ASSERT_PTR_NULL(sepol_av_to_string(p, 0, 1));
	CU_ASSERT_PTR_NULL(sepol_av_to_string(p, p->p_classes.nprim + 1, 1));

	/* A class value that no class uses. */
	{
		class_datum_t *saved = p->class_val_to_struct[0];

		p->class_val_to_struct[0] = NULL;
		CU_ASSERT_PTR_NULL(sepol_av_to_string(p, 1, 1));
		p->class_val_to_struct[0] = saved;
	}

	/* A policydb whose class index is not built. */
	{
		class_datum_t **saved = p->class_val_to_struct;

		p->class_val_to_struct = NULL;
		CU_ASSERT_PTR_NULL(sepol_av_to_string(p, 1, 1));
		p->class_val_to_struct = saved;
	}
	s = sepol_av_to_string(p, 1, 1);
	CU_ASSERT_PTR_NOT_NULL(s);
	if (s)
		CU_ASSERT_STRING_EQUAL(s, " PERM1");
	free(s);
}

/*
 * A class value that no class uses, as a policy file with a gap in its class
 * values reads back: the access and transition checks reject the value and
 * the policy.conf writer leaves it out.
 */
static void test_names_unused_class(void)
{
	policydb_t *p = &kern->p;
	class_datum_t *c = hashtab_search(p->p_classes.table, "CLASS2");
	const char *ctx = mls ? "USER1:ROLE1:TYPE1:s0" : "USER1:ROLE1:TYPE1";
	sepol_security_id_t sid;
	sepol_security_class_t cls;
	struct sepol_av_decision avd;
	sepol_access_vector_t av;
	char *name, *reason = NULL, *conf = NULL;
	size_t conf_len = 0;
	sidtab_t sidtab;
	FILE *f;

	CU_ASSERT_PTR_NOT_NULL_FATAL(c);
	cls = c->s.value;

	CU_ASSERT_EQUAL_FATAL(sepol_sidtab_init(&sidtab), 0);
	sepol_set_sidtab(&sidtab);
	sepol_set_policydb(p);
	CU_ASSERT_EQUAL_FATAL(sepol_context_to_sid(ctx, strlen(ctx) + 1, &sid),
			      0);
	/* While the class is there, the lookups work. */
	CU_ASSERT_EQUAL(sepol_string_to_av_perm(cls, "PERM1", &av), 0);
	CU_ASSERT_EQUAL(sepol_compute_av(sid, sid, cls, 1, &avd), 0);

	name = p->p_class_val_to_name[cls - 1];
	CU_ASSERT_EQUAL_FATAL(
		hashtab_remove(p->p_classes.table, name, NULL, NULL), 0);
	p->p_class_val_to_name[cls - 1] = NULL;
	p->class_val_to_struct[cls - 1] = NULL;

	CU_ASSERT_NOT_EQUAL(sepol_string_to_av_perm(cls, "PERM1", &av), 0);
	CU_ASSERT_NOT_EQUAL(sepol_compute_av(sid, sid, cls, 1, &avd), 0);
	CU_ASSERT_NOT_EQUAL(sepol_validate_transition_reason_buffer(
				    sid, sid, sid, cls, &reason, 0),
			    0);
	free(reason);

	f = open_memstream(&conf, &conf_len);
	CU_ASSERT_PTR_NOT_NULL_FATAL(f);
	CU_ASSERT_EQUAL(sepol_kernel_policydb_to_conf(f, p), 0);
	fclose(f);
	CU_ASSERT_PTR_NOT_NULL(conf);
	if (conf) {
		CU_ASSERT_PTR_NULL(strstr(conf, "(null)"));
		CU_ASSERT_PTR_NOT_NULL(strstr(conf, "class CLASS1\n"));
	}
	free(conf);

	p->p_class_val_to_name[cls - 1] = name;
	p->class_val_to_struct[cls - 1] = c;
	CU_ASSERT_EQUAL_FATAL(hashtab_insert(p->p_classes.table, name, c), 0);
	sepol_sidtab_destroy(&sidtab);
}

int names_add_tests(CU_pSuite suite)
{
	if (CU_add_test(suite, "names_context", test_names_context) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "names_records", test_names_records) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "names_unused_values",
			test_names_unused_values) == NULL)
		return CU_get_error();
	if (CU_add_test(suite, "names_av_to_string", test_names_av_to_string) ==
	    NULL)
		return CU_get_error();
	if (CU_add_test(suite, "names_unused_class", test_names_unused_class) ==
	    NULL)
		return CU_get_error();
	return 0;
}
