#include <sepol/common_perm.h>

#include <sepol/policydb/hashtab.h>
#include <sepol/policydb/policydb.h>
#include <stddef.h>
#include <stdlib.h>

#include "debug.h"
#include "private.h"

struct sepol_common_iter {
	hashtab_iter_t ht_iter;
	size_t count;
};

int sepol_common_iter_create(sepol_handle_t *handle, const sepol_policydb_t *p,
			     sepol_common_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_common_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	/*
	 * Report an unindexed policydb as an empty symbol space, the same
	 * way sepol_common_value_to_name() does, so that iterating and
	 * resolving never disagree. See "Unindexed policydbs" in private.h.
	 */
	if (POLICYDB_SYM_INDEXED(&p->p, p_commons, p_common_val_to_name)) {
		hashtab_iter_init(p->p.p_commons.table, &tmp->ht_iter);
		tmp->count = p->p.p_commons.table ? p->p.p_commons.table->nel :
						    0;
	} else {
		hashtab_iter_init(NULL, &tmp->ht_iter);
		tmp->count = 0;
	}
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_common_iter_destroy(sepol_common_iter_t *iter)
{
	free(iter);
}

size_t sepol_common_iter_get_count(const sepol_common_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_common_iter_next(sepol_handle_t *handle __attribute__((unused)),
			   sepol_common_iter_t *iter, const char **name,
			   uint32_t *value, int *has_next)
{
	if (!iter || !name || !value || !has_next)
		return STATUS_ERR;

	hashtab_key_t hkey;
	hashtab_datum_t hdatum;

	hashtab_iter_next(&iter->ht_iter, &hkey, &hdatum);
	if (!hkey) {
		*has_next = 0;
		*name = NULL;
		*value = 0;
		return STATUS_SUCCESS;
	}

	common_datum_t *d = (common_datum_t *)hdatum;

	*name = hkey;
	*value = d->s.value;
	*has_next = 1;

	return STATUS_SUCCESS;
}

struct sepol_common_perm_iter {
	hashtab_iter_t ht_iter;
	size_t count;
};

int sepol_common_perm_iter_create(sepol_handle_t *handle,
				  const sepol_policydb_t *p,
				  uint32_t common_value,
				  sepol_common_perm_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	if (common_value == 0 || common_value > p->p.p_commons.nprim) {
		ERR(handle, "invalid common value %u", common_value);
		*iter = NULL;
		return STATUS_ERR;
	}

	/* See "Unindexed policydbs" in private.h. */
	if (POLICYDB_SYM_UNINDEXED(&p->p, p_commons, p_common_val_to_name)) {
		ERR(handle, "policy common name index is not built");
		*iter = NULL;
		return STATUS_ERR;
	}

	const char *name = p->p.p_common_val_to_name[common_value - 1];
	if (!name) {
		ERR(handle, "no name for common value %u", common_value);
		*iter = NULL;
		return STATUS_ERR;
	}

	common_datum_t *d = hashtab_search(p->p.p_commons.table, name);
	if (!d) {
		ERR(handle, "common %s not found", name);
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_common_perm_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	hashtab_iter_init(d->permissions.table, &tmp->ht_iter);

	tmp->count = d->permissions.table ? d->permissions.table->nel : 0;
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_common_perm_iter_destroy(sepol_common_perm_iter_t *iter)
{
	free(iter);
}

size_t sepol_common_perm_iter_get_count(const sepol_common_perm_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_common_perm_iter_next(sepol_handle_t *handle __attribute__((unused)),
				sepol_common_perm_iter_t *iter,
				const char **perm_name, uint32_t *value,
				int *has_next)
{
	if (!iter || !perm_name || !value || !has_next)
		return STATUS_ERR;

	hashtab_key_t hkey;
	hashtab_datum_t hdatum;

	hashtab_iter_next(&iter->ht_iter, &hkey, &hdatum);
	if (!hkey) {
		*has_next = 0;
		*perm_name = NULL;
		*value = 0;
		return STATUS_SUCCESS;
	}

	perm_datum_t *d = (perm_datum_t *)hdatum;

	*perm_name = hkey;
	*value = d->s.value;
	*has_next = 1;

	return STATUS_SUCCESS;
}

DEFINE_VALUE_TO_NAME(sepol_common_value_to_name, "common", p_commons,
		     p_common_val_to_name)
