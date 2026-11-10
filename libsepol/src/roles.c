#include <sepol/roles.h>

#include <stddef.h>

#include <sepol/policydb/expand.h>
#include <sepol/policydb/policydb.h>

#include "debug.h"
#include "role_record_internal.h"
#include "private.h"

struct sepol_role_iter {
	const policydb_t *policydb;
	uint32_t idx;
	/* Upper bound on idx; 0 when the index is not built. */
	uint32_t nprim;
	size_t count;
};

/*
 * Add the concrete types in `in` to `out`, expanding attributes through
 * any depth of nesting. On a kernel policy an attribute's members are
 * always concrete types, but on a base or module policy an attribute
 * can contain other attributes (typeattribute ATTR1 OUTER), which are
 * only flattened at expand time. The walk is iterative, so a deeply
 * nested chain in an untrusted module cannot exhaust the stack, and
 * `seen` makes each attribute be expanded once, which also stops cycles.
 *
 * A value with no type_val_to_struct entry is an error in the positive
 * set and a plain type in the negative one (negative != 0), as in
 * type_set_expand().
 */
static int flatten_types(const policydb_t *p, const ebitmap_t *in,
			 ebitmap_t *out, int negative)
{
	ebitmap_t pending, seen, next;
	ebitmap_node_t *node;
	const type_datum_t *type;
	uint32_t i;
	int rc = -1;

	ebitmap_init(&seen);
	ebitmap_init(&next);
	if (ebitmap_cpy(&pending, in))
		goto out;

	while (!ebitmap_is_empty(&pending)) {
		ebitmap_for_each_positive_bit(&pending, node, i) {
			if (ebitmap_get_bit(&seen, i))
				continue;
			if (ebitmap_set_bit(&seen, i, 1))
				goto out;
			if (i >= p->p_types.nprim || !p->type_val_to_struct)
				goto out;
			type = p->type_val_to_struct[i];
			if (!type && !negative)
				goto out;
			if (type && type->flavor == TYPE_ATTRIB) {
				if (ebitmap_union(&next, &type->types))
					goto out;
			} else if (ebitmap_set_bit(out, i, 1)) {
				goto out;
			}
		}
		ebitmap_destroy(&pending);
		pending = next;
		ebitmap_init(&next);
	}
	rc = 0;
out:
	ebitmap_destroy(&pending);
	ebitmap_destroy(&next);
	ebitmap_destroy(&seen);
	return rc;
}

static int is_concrete_type(const policydb_t *p, uint32_t i)
{
	return !p->type_val_to_struct[i] ||
	       p->type_val_to_struct[i]->flavor != TYPE_ATTRIB;
}

/*
 * Resolve a role's type set to concrete types, with the same semantics
 * as type_set_expand(set, t, p, 1) but with nested attributes flattened
 * before the negative set is subtracted. On a kernel policy the result
 * is identical to type_set_expand(). `t` is always initialized.
 */
static int role_types_resolve(const policydb_t *p, const type_set_t *set,
			      ebitmap_t *t)
{
	ebitmap_t types, neg;
	uint32_t i;
	int rc = -1;

	ebitmap_init(t);
	ebitmap_init(&types);
	ebitmap_init(&neg);

	if (flatten_types(p, &set->types, &types, 0))
		goto out;
	if (flatten_types(p, &set->negset, &neg, 1))
		goto out;

	if ((set->flags & (TYPE_STAR | TYPE_COMP)) && !p->type_val_to_struct)
		goto out;

	if (set->flags & TYPE_STAR) {
		for (i = 0; i < p->p_types.nprim; i++) {
			if (ebitmap_get_bit(&neg, i) || !is_concrete_type(p, i))
				continue;
			if (ebitmap_set_bit(t, i, 1))
				goto out;
		}
		rc = 0;
		goto out;
	}

	if (ebitmap_andnot(t, &types, &neg, p->p_types.nprim))
		goto out;

	if (set->flags & TYPE_COMP) {
		for (i = 0; i < p->p_types.nprim; i++) {
			if (!is_concrete_type(p, i))
				continue;
			if (ebitmap_set_bit(t, i, !ebitmap_get_bit(t, i)))
				goto out;
		}
	}
	rc = 0;

out:
	ebitmap_destroy(&types);
	ebitmap_destroy(&neg);
	return rc;
}

static int role_datum_to_record(sepol_handle_t *handle,
				const policydb_t *policydb,
				const role_datum_t *role_datum,
				sepol_role_t **record)
{
	sepol_role_t *new_role = NULL;

	if (role_datum->s.value == 0 ||
	    role_datum->s.value > policydb->p_roles.nprim) {
		*record = NULL;
		return STATUS_ERR;
	}

	/*
	 * The type names are checked where they are used below, as in
	 * user_to_record(): a role without types must stay retrievable.
	 */
	if (policydb_sym_unindexed(policydb, SYM_ROLES)) {
		ERR(handle, "policy symbol indexes are not built");
		*record = NULL;
		return STATUS_ERR;
	}

	if (sepol_role_create(handle, &new_role))
		goto err;

	if (sepol_role_set_name(
		    handle, new_role,
		    policydb->p_role_val_to_name[role_datum->s.value - 1]))
		goto err;

	/*
	 * role_datum->types is the type set as written in the policy:
	 * positive and negative members, "*"/"~" flags and, on a base or
	 * module policy, attributes that may themselves contain attributes.
	 * Report the resolved set of concrete types instead.
	 */
	ebitmap_t expanded_types;
	if (role_types_resolve(policydb, &role_datum->types, &expanded_types)) {
		ebitmap_destroy(&expanded_types);
		goto err;
	}

	ebitmap_node_t *enode;
	uint32_t bit;
	ebitmap_for_each_positive_bit(&expanded_types, enode, bit) {
		if (bit >= policydb->p_types.nprim ||
		    !policydb->p_type_val_to_name) {
			ERR(handle, "policy type name index is not built");
			ebitmap_destroy(&expanded_types);
			goto err;
		}
		if (sepol_role_add_type(handle, new_role,
					policydb->p_type_val_to_name[bit])) {
			ebitmap_destroy(&expanded_types);
			goto err;
		}
	}
	ebitmap_destroy(&expanded_types);

	if (role_datum->bounds &&
	    (role_datum->bounds > policydb->p_roles.nprim ||
	     !policydb->p_role_val_to_name[role_datum->bounds - 1] ||
	     sepol_role_set_bounds(
		     handle, new_role,
		     policydb->p_role_val_to_name[role_datum->bounds - 1])))
		goto err;

	switch (role_datum->flavor) {
	case ROLE_ROLE:
		if (sepol_role_set_flavor(handle, new_role, SEPOL_ROLE_ROLE))
			goto err;
		break;
	case ROLE_ATTRIB:
		if (sepol_role_set_flavor(handle, new_role, SEPOL_ROLE_ATTRIB))
			goto err;
		break;
	default:
		/*
		 * role_datum->flavor is read straight from the binary
		 * policy (policydb_read()) without being validated against
		 * this enum, so a corrupt/crafted policy could carry an
		 * out-of-range value here. Reject it explicitly instead of
		 * silently reporting the zero-initialized ROLE_ROLE default
		 * from sepol_role_create(), which would misrepresent the
		 * actual on-disk data to API callers.
		 */
		goto err;
	}

	ebitmap_for_each_positive_bit(&role_datum->roles, enode, bit) {
		if (bit >= policydb->p_roles.nprim)
			goto err;
		if (sepol_role_add_subrole(handle, new_role,
					   policydb->p_role_val_to_name[bit]))
			goto err;
	}

	*record = new_role;
	return STATUS_SUCCESS;

err:
	*record = NULL;
	sepol_role_free(new_role);
	return STATUS_ERR;
}

DEFINE_VALUE_TO_NAME(sepol_role_value_to_name, "role", SYM_ROLES)

int sepol_role_query_by_value(sepol_handle_t *handle, const sepol_policydb_t *p,
			      uint32_t value, sepol_role_t **response)
{
	if (!response)
		return STATUS_ERR;
	if (!p) {
		*response = NULL;
		return STATUS_ERR;
	}

	if (policydb_sym_unindexed(&p->p, SYM_ROLES) || value < 1 ||
	    value > p->p.p_roles.nprim) {
		*response = NULL;
		return STATUS_SUCCESS;
	}

	role_datum_t *role_datum = p->p.role_val_to_struct[value - 1];
	if (!role_datum) {
		*response = NULL;
		return STATUS_SUCCESS;
	}

	return role_datum_to_record(handle, &p->p, role_datum, response);
}

int sepol_role_count(sepol_handle_t *handle __attribute__((unused)),
		     const sepol_policydb_t *p, unsigned int *response)
{
	if (!p || !response)
		return STATUS_ERR;

	if (policydb_sym_unindexed(&p->p, SYM_ROLES) || !p->p.p_roles.table) {
		*response = 0;
		return STATUS_SUCCESS;
	}

	*response = p->p.p_roles.table->nel;
	return STATUS_SUCCESS;
}

int sepol_role_exists(sepol_handle_t *handle __attribute__((unused)),
		      const sepol_policydb_t *p, const sepol_role_key_t *key,
		      int *response)
{
	if (!p || !response)
		return STATUS_ERR;

	const char *name;
	sepol_role_key_unpack(key, &name);

	if (policydb_sym_unindexed(&p->p, SYM_ROLES)) {
		*response = 0;
		return STATUS_SUCCESS;
	}

	*response = name && (hashtab_search(p->p.p_roles.table, name) != NULL);

	return STATUS_SUCCESS;
}

int sepol_role_query(sepol_handle_t *handle, const sepol_policydb_t *p,
		     const sepol_role_key_t *key, sepol_role_t **response)
{
	if (!response)
		return STATUS_ERR;
	if (!p) {
		*response = NULL;
		return STATUS_ERR;
	}

	const char *name;
	sepol_role_key_unpack(key, &name);

	if (!name) {
		*response = NULL;
		return STATUS_SUCCESS;
	}

	if (policydb_sym_unindexed(&p->p, SYM_ROLES)) {
		*response = NULL;
		return STATUS_SUCCESS;
	}

	role_datum_t *role_datum = hashtab_search(p->p.p_roles.table, name);
	if (!role_datum) {
		*response = NULL;
		return STATUS_SUCCESS;
	}

	return role_datum_to_record(handle, &p->p, role_datum, response);
}

int sepol_role_iter_create(sepol_handle_t *handle, const sepol_policydb_t *p,
			   sepol_role_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		ERR(handle, "invalid argument to sepol_role_iter_create");
		*iter = NULL;
		return STATUS_ERR;
	}
	sepol_role_iter_t *tmp = malloc(sizeof(sepol_role_iter_t));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}
	tmp->policydb = &p->p;
	tmp->idx = 0;
	tmp->count = 0;
	tmp->nprim = !policydb_sym_unindexed(&p->p, SYM_ROLES) ?
			     p->p.p_roles.nprim :
			     0;
	for (uint32_t i = 0; i < tmp->nprim; i++) {
		if (tmp->policydb->role_val_to_struct[i])
			tmp->count++;
	}

	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_role_iter_destroy(sepol_role_iter_t *iter)
{
	free(iter);
}

size_t sepol_role_iter_get_count(const sepol_role_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_role_iter_next(sepol_handle_t *handle, sepol_role_iter_t *iter,
			 sepol_role_t **item, int *has_next)
{
	if (!item || !has_next)
		return STATUS_ERR;
	*has_next = 0;
	if (!iter) {
		*item = NULL;
		return STATUS_ERR;
	}

	while (iter->idx < iter->nprim) {
		role_datum_t *datum =
			iter->policydb->role_val_to_struct[iter->idx];
		iter->idx++;
		if (datum) {
			sepol_role_t *role;
			int status = role_datum_to_record(
				handle, iter->policydb, datum, &role);
			*item = role;
			if (status)
				return status;
			*has_next = 1;
			return STATUS_SUCCESS;
		}
	}

	*item = NULL;
	return STATUS_SUCCESS;
}
