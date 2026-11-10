#include <sepol/types.h>

#include <sepol/policydb/policydb.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "debug.h"
#include "type_record_internal.h"
#include "iter_helpers.h"
#include "sepol/policydb/ebitmap.h"
#include "sepol/policydb/hashtab.h"
#include "sepol/policydb/util.h"
#include "sepol/type_record.h"
#include "private.h"

struct sepol_type_iter {
	const sepol_policydb_t *p;
	hashtab_iter_t hashtab_iter;
	size_t count;
};

static int type_datum_to_record(sepol_handle_t *handle, const policydb_t *p,
				const type_datum_t *type_datum,
				const char *name, sepol_type_t **type)
{
	sepol_type_t *new_type = NULL;

	if (type_datum->s.value == 0 ||
	    type_datum->s.value > p->p_types.nprim) {
		*type = NULL;
		return STATUS_ERR;
	}

	if (policydb_sym_unindexed(p, SYM_TYPES)) {
		ERR(handle, "policy type name index is not built");
		*type = NULL;
		return STATUS_ERR;
	}

	if (sepol_type_create(handle, &new_type))
		goto err;

	/* Copy name */
	if (!name)
		name = p->p_type_val_to_name[type_datum->s.value - 1];
	if (sepol_type_set_name(handle, new_type, name))
		goto err;

	/* Copy flavor */
	switch (type_datum->flavor) {
	case TYPE_TYPE:
		if (!type_datum->primary)
			sepol_type_set_flavor(handle, new_type,
					      SEPOL_TYPE_ALIAS);
		else
			sepol_type_set_flavor(handle, new_type,
					      SEPOL_TYPE_TYPE);
		break;
	case TYPE_ATTRIB:
		sepol_type_set_flavor(handle, new_type, SEPOL_TYPE_ATTRIB);
		break;
	case TYPE_ALIAS:
		sepol_type_set_flavor(handle, new_type, SEPOL_TYPE_ALIAS);
		break;
	default:
		ERR(handle, "unknown type flavor");
		goto err;
	}

	/* Copy types */
	const ebitmap_t *subtypes_bitmap = NULL;
	ebitmap_node_t *node;
	uint32_t bit;
	if (p->policy_type == POLICY_KERN) {
		/*
		 * In kernel policy, attribute type relations are stored in a
		 * global bitmap. These tables are derived/rebuilt after
		 * loading a binary policy (see policydb_read()/
		 * expand_module()) and may be absent -- e.g. for a policydb
		 * freshly created via sepol_policydb_create(), which
		 * defaults to POLICY_KERN but has no maps yet; treat that
		 * as "no membership information available" rather than
		 * dereferencing a NULL array.
		 */
		if (type_datum->flavor == TYPE_ATTRIB) {
			if (p->attr_type_map)
				subtypes_bitmap =
					&p->attr_type_map[type_datum->s.value -
							  1];
		} else {
			if (p->type_attr_map)
				subtypes_bitmap =
					&p->type_attr_map[type_datum->s.value -
							  1];
		}
	} else {
		subtypes_bitmap = &type_datum->types;
	}
	if (subtypes_bitmap) {
		ebitmap_for_each_positive_bit(subtypes_bitmap, node, bit) {
			if (bit >= p->p_types.nprim)
				goto err;
			if (type_datum->s.value != bit + 1 &&
			    sepol_type_add_subtype(handle, new_type,
						   p->p_type_val_to_name[bit]))
				goto err;
		}
	}

	/*
	 * Copy flags. An alias reports the flags of its primary type as well
	 * as its own: a checkmodule from before the permissive and neveraudit
	 * statements honored optional blocks set the flag of "permissive
	 * ALIAS;" on the alias's datum, a newer one on the primary's. On a
	 * kernel policy the lookup by value below already gives the primary's.
	 */
	const type_datum_t *primary_datum = type_datum;
	uint32_t primary_value = 0;
	if (type_datum->flavor == TYPE_TYPE && !type_datum->primary)
		primary_value = type_datum->s.value;
	else if (type_datum->flavor == TYPE_ALIAS)
		primary_value = type_datum->primary;
	if (primary_value >= 1 && primary_value <= p->p_types.nprim &&
	    p->type_val_to_struct && p->type_val_to_struct[primary_value - 1])
		primary_datum = p->type_val_to_struct[primary_value - 1];
	/*
	 * A kernel policy keeps the permissive and neveraudit flags in the
	 * policydb-wide permissive_map and neveraudit_map, keyed by type
	 * value, rather than in the type's flags.
	 */
	const uint32_t type_flags = type_datum->flags | primary_datum->flags;
	const int is_kern = p->policy_type == POLICY_KERN;
	if (((type_flags & TYPE_FLAGS_PERMISSIVE) ||
	     (is_kern &&
	      ebitmap_get_bit(&p->permissive_map, type_datum->s.value))) &&
	    sepol_type_set_flag(handle, new_type, SEPOL_TYPE_FLAGS_PERMISSIVE))
		goto err;
	if (((type_flags & TYPE_FLAGS_NEVERAUDIT) ||
	     (is_kern &&
	      ebitmap_get_bit(&p->neveraudit_map, type_datum->s.value))) &&
	    sepol_type_set_flag(handle, new_type, SEPOL_TYPE_FLAGS_NEVERAUDIT))
		goto err;

	/* Copy alias' primary name */
	if (!type_datum->primary && type_datum->flavor == TYPE_TYPE) {
		const char *pname =
			p->p_type_val_to_name[type_datum->s.value - 1];

		if (!pname || sepol_type_set_alias_of(handle, new_type, pname))
			goto err;
	} else if (type_datum->flavor == TYPE_ALIAS) {
		const char *pname;

		if (type_datum->primary < 1 ||
		    type_datum->primary > p->p_types.nprim)
			goto err;
		pname = p->p_type_val_to_name[type_datum->primary - 1];
		if (!pname || sepol_type_set_alias_of(handle, new_type, pname))
			goto err;
	}

	/* Copy bounds name. An alias without bounds of its own has those of
	 * its primary type, as it has its flags. */
	const uint32_t bounds = type_datum->bounds ? type_datum->bounds :
						     primary_datum->bounds;
	if (bounds) {
		const char *bname;

		if (bounds > p->p_types.nprim)
			goto err;
		bname = p->p_type_val_to_name[bounds - 1];
		if (!bname || sepol_type_set_bounds(handle, new_type, bname))
			goto err;
	}

	*type = new_type;
	return STATUS_SUCCESS;

err:
	*type = NULL;
	if (new_type)
		sepol_type_free(new_type);

	return STATUS_ERR;
}

DEFINE_VALUE_TO_NAME(sepol_type_value_to_name, "type", SYM_TYPES)

int sepol_type_query_by_value(sepol_handle_t *handle, const sepol_policydb_t *p,
			      uint32_t value, sepol_type_t **response)
{
	if (!response)
		return STATUS_ERR;
	if (!p) {
		*response = NULL;
		return STATUS_ERR;
	}

	if (policydb_sym_unindexed(&p->p, SYM_TYPES) || value < 1 ||
	    value > p->p.p_types.nprim) {
		*response = NULL;
		return STATUS_SUCCESS;
	}

	type_datum_t *type_datum = p->p.type_val_to_struct[value - 1];
	if (!type_datum) {
		*response = NULL;
		return STATUS_SUCCESS;
	}

	return type_datum_to_record(handle, &p->p, type_datum, NULL, response);
}

/* Return the number of types */
int sepol_type_count(sepol_handle_t *handle __attribute__((unused)),
		     const sepol_policydb_t *p, unsigned int *response)
{
	if (!p || !response)
		return STATUS_ERR;

	if (policydb_sym_unindexed(&p->p, SYM_TYPES) || !p->p.p_types.table) {
		*response = 0;
		return STATUS_SUCCESS;
	}

	*response = p->p.p_types.table->nel;
	return STATUS_SUCCESS;
}

/* Check if the specified type exists */
int sepol_type_exists(sepol_handle_t *handle __attribute__((unused)),
		      const sepol_policydb_t *policydb,
		      const sepol_type_key_t *key, int *response)
{
	if (!policydb || !response)
		return STATUS_ERR;

	const char *name;
	sepol_type_key_unpack(key, &name);

	if (policydb_sym_unindexed(&policydb->p, SYM_TYPES)) {
		*response = 0;
		return STATUS_SUCCESS;
	}

	*response = name &&
		    hashtab_search(policydb->p.p_types.table, name) != NULL;

	return STATUS_SUCCESS;
}

/* Query a type - returns the type or NULL if not found */
int sepol_type_query(sepol_handle_t *handle, const sepol_policydb_t *p,
		     const sepol_type_key_t *key, sepol_type_t **response)
{
	if (!response)
		return STATUS_ERR;
	if (!p) {
		*response = NULL;
		return STATUS_ERR;
	}

	const char *name;
	sepol_type_key_unpack(key, &name);

	if (!name) {
		*response = NULL;
		return STATUS_SUCCESS;
	}

	if (policydb_sym_unindexed(&p->p, SYM_TYPES)) {
		*response = NULL;
		return STATUS_SUCCESS;
	}

	type_datum_t *type_datum = hashtab_search(p->p.p_types.table, name);
	if (!type_datum) {
		*response = NULL;
		return STATUS_SUCCESS;
	}

	return type_datum_to_record(handle, &p->p, type_datum, name, response);
}

/* Iterators */
int sepol_type_iter_create(sepol_handle_t *handle, const sepol_policydb_t *p,
			   sepol_type_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		ERR(handle, "invalid argument to sepol_type_iter_create");
		*iter = NULL;
		return STATUS_ERR;
	}
	sepol_type_iter_t *new = malloc(sizeof(sepol_type_iter_t));
	if (!new) {
		ERR(handle, "cannot allocate memory for sepol_type_iter_t");
		*iter = NULL;
		return STATUS_ERR;
	}
	new->p = p;
	if (!policydb_sym_unindexed(&p->p, SYM_TYPES)) {
		hashtab_iter_init(p->p.p_types.table, &new->hashtab_iter);
		new->count = p->p.p_types.table ? p->p.p_types.table->nel : 0;
	} else {
		hashtab_iter_init(NULL, &new->hashtab_iter);
		new->count = 0;
	}
	*iter = new;

	return STATUS_SUCCESS;
}

void sepol_type_iter_destroy(sepol_type_iter_t *iter)
{
	free(iter);
}

size_t sepol_type_iter_get_count(const sepol_type_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_type_iter_next(sepol_handle_t *handle, sepol_type_iter_t *iter,
			 sepol_type_t **item, int *has_next)
{
	char *key;
	type_datum_t *datum;
	int status;

	if (!item || !has_next)
		return STATUS_ERR;
	*has_next = 0;
	if (!iter) {
		*item = NULL;
		return STATUS_ERR;
	}

	hashtab_iter_next(&iter->hashtab_iter, &key, (hashtab_datum_t *)&datum);
	if (!key) {
		*item = NULL;
		return STATUS_SUCCESS;
	}

	status = type_datum_to_record(handle, &iter->p->p, datum, key, item);
	if (status)
		return status;

	*has_next = 1;
	return STATUS_SUCCESS;
}
