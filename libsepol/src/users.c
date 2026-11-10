#include <sepol/users.h>

#include <stdint.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>

#include "private.h"
#include "debug.h"
#include "handle.h"

#include <sepol/policydb/policydb.h>
#include <sepol/policydb/hashtab.h>
#include <sepol/policydb/expand.h>
#include <sepol/policydb/util.h>
#include "policydb_internal.h"
#include "user_internal.h"
#include "cat_set_internal.h"
#include "mls.h"

struct sepol_user_iter {
	const policydb_t *policydb;
	uint32_t idx;
	/* Upper bound on idx; 0 when the index is not built. */
	uint32_t nprim;
	size_t count;
};

static int user_to_record(sepol_handle_t *handle, const policydb_t *policydb,
			  uint32_t user_idx, sepol_user_t **record)
{
	const char *name;
	user_datum_t *usrdatum;
	ebitmap_t *roles;
	ebitmap_node_t *rnode;
	unsigned bit;

	sepol_user_t *tmp_record = NULL;

	if (user_idx >= policydb->p_users.nprim)
		goto err;

	/*
	 * The role names are checked where they are used below: a user
	 * without roles, added by sepol_user_modify() to a fresh policydb,
	 * must stay retrievable.
	 */
	if (policydb_sym_unindexed(policydb, SYM_USERS)) {
		ERR(handle, "policy symbol indexes are not built");
		goto err;
	}

	name = policydb->p_user_val_to_name[user_idx];
	usrdatum = policydb->user_val_to_struct[user_idx];

	if (!name || !usrdatum)
		goto err;

	roles = &(usrdatum->roles.roles);

	if (sepol_user_create(handle, &tmp_record) < 0)
		goto err;

	if (sepol_user_set_name(handle, tmp_record, name) < 0)
		goto err;

	/* Extract roles */
	ebitmap_for_each_positive_bit(roles, rnode, bit) {
		if (bit >= policydb->p_roles.nprim ||
		    !policydb->p_role_val_to_name) {
			ERR(handle, "policy role name index is not built");
			goto err;
		}
		char *role = policydb->p_role_val_to_name[bit];
		if (!role || sepol_user_add_role(handle, tmp_record, role) < 0)
			goto err;
	}

	/*
	 * Extract MLS info. Only the expanded level and range are reported.
	 * A user that a base policy only requires, without declaring it,
	 * has none, and the level and range of a user declared in a module
	 * are only available in semantic form. Such a user is returned
	 * without MLS fields.
	 */
	if (policydb->mls && !(policydb->policy_type != POLICY_KERN &&
			       usrdatum->exp_dfltlevel.sens == 0)) {
		context_struct_t context;
		char *str;

		context_init(&context);
		if (mls_level_cpy(&context.range.level[0],
				  &usrdatum->exp_dfltlevel) < 0) {
			ERR(handle, "could not copy MLS level");
			context_destroy(&context);
			goto err;
		}
		if (mls_level_cpy(&context.range.level[1],
				  &usrdatum->exp_dfltlevel) < 0) {
			ERR(handle, "could not copy MLS level");
			context_destroy(&context);
			goto err;
		}
		if (mls_to_string(handle, policydb, &context, &str) < 0) {
			context_destroy(&context);
			goto err;
		}
		context_destroy(&context);

		if (sepol_user_set_mlslevel(handle, tmp_record, str) < 0) {
			free(str);
			goto err;
		}
		free(str);

		context_init(&context);
		if (mls_range_cpy(&context.range, &usrdatum->exp_range) < 0) {
			ERR(handle, "could not copy MLS range");
			context_destroy(&context);
			goto err;
		}
		if (mls_to_string(handle, policydb, &context, &str) < 0) {
			context_destroy(&context);
			goto err;
		}
		context_destroy(&context);

		if (sepol_user_set_mlsrange(handle, tmp_record, str) < 0) {
			free(str);
			goto err;
		}
		free(str);
	}

	*record = tmp_record;
	return STATUS_SUCCESS;

err:
	*record = NULL;
	sepol_user_free(tmp_record);
	return STATUS_ERR;
}

/*
 * expand_module() rejects a base or module policy with a user whose level
 * or range has a category that its sensitivity does not allow, so refuse
 * it here. A kernel policy has always accepted it.
 */
static int user_mls_valid(sepol_handle_t *handle, const policydb_t *policydb,
			  context_struct_t *context, const char *str,
			  const char *name)
{
	if (policydb->policy_type == POLICY_KERN)
		return 1;

	/* object_r skips the check that the user may have the range. */
	context->role = OBJECT_R_VAL;
	if (!mls_context_isvalid(policydb, context)) {
		ERR(handle, "MLS level or range %s is not valid for user %s",
		    str, name);
		return 0;
	}
	return 1;
}

static void user_scope_destroy(hashtab_key_t key, hashtab_datum_t datum,
			       void *arg __attribute__((unused)))
{
	scope_datum_t *scope = datum;

	free(key);
	if (scope) {
		free(scope->decl_ids);
		free(scope);
	}
}

int sepol_user_modify(sepol_handle_t *handle, sepol_policydb_t *p,
		      const sepol_user_key_t *key, const sepol_user_t *user)
{
	policydb_t *policydb;

	/* For user data */
	const char *cname, *cmls_level, *cmls_range;
	char *name = NULL;

	const char **roles = NULL;
	unsigned int num_roles = 0;

	/* Low-level representation */
	user_datum_t *usrdatum = NULL;
	role_datum_t *roldatum;
	unsigned int i;

	context_struct_t context;
	unsigned bit;
	int new = 0;
	int have_mls = 0;

	ebitmap_node_t *rnode;

	/*
	 * Resolved/validated new state, built up before touching any
	 * existing user_datum. This way a validation failure (e.g. an
	 * undefined role name, or a malformed MLS level/range -- both
	 * trivially caused by a bad caller argument, not just OOM) never
	 * leaves a previously-valid user blanked out or partially updated
	 * in the live policydb.
	 */
	ebitmap_t new_roles;
	ebitmap_t new_cache;
	mls_level_t new_dfltlevel;
	mls_range_t new_range;
	/* Semantic form of the level and range, for a base or module policy */
	mls_semantic_level_t new_sem_dfltlevel;
	mls_semantic_range_t new_sem_range;
	/*
	 * A new user in a base or module policy is declared in the global
	 * block, as checkpolicy does for a user statement.
	 */
	avrule_decl_t *decl = NULL;
	hashtab_key_t scope_key = NULL;
	scope_datum_t *scope_datum = NULL;
	int declared_bit = 0, scope_inserted = 0;
	uint32_t value = 0;

	ebitmap_init(&new_roles);
	ebitmap_init(&new_cache);
	mls_level_init(&new_dfltlevel);
	mls_range_init(&new_range);
	mls_semantic_level_init(&new_sem_dfltlevel);
	mls_semantic_range_init(&new_sem_range);

	if (!p || !key || !user)
		return STATUS_ERR;

	policydb = &p->p;

	/* First, extract all the data */
	sepol_user_key_unpack(key, &cname);
	if (!cname) {
		ERR(handle, "user key name is NULL");
		return STATUS_ERR;
	}

	/*
	 * A module numbers only the categories it requires, so the semantic
	 * form of a user's level and range, which is all a module keeps,
	 * cannot be built from a category bitmap: requiring only c63 and
	 * c128 makes them look adjacent. Refuse rather than store wrong
	 * categories.
	 */
	if (policydb->policy_type == POLICY_MOD && policydb->mls) {
		ERR(handle,
		    "cannot add or modify user %s in an MLS module policy",
		    cname);
		return STATUS_ERR;
	}

	cmls_level = sepol_user_get_mlslevel(user);
	cmls_range = sepol_user_get_mlsrange(user);

	/* Make sure that worked properly */
	if (sepol_user_get_roles(handle, user, &roles, &num_roles) < 0)
		goto err;

	/* For every role */
	for (i = 0; i < num_roles; i++) {
		/* Search for the role */
		roldatum = hashtab_search(policydb->p_roles.table, roles[i]);
		if (!roldatum) {
			ERR(handle, "undefined role %s for user %s", roles[i],
			    cname);
			goto err;
		}

		/* Set the role and every role it dominates */
		ebitmap_for_each_positive_bit(&roldatum->dominates, rnode,
					      bit) {
			if (ebitmap_set_bit(&new_roles, bit, 1))
				goto omem;
		}
	}

	/* For MLS systems */
	if (policydb->mls) {
		/* MLS level */
		if (cmls_level == NULL) {
			ERR(handle,
			    "MLS is enabled, but no MLS "
			    "default level was defined for user %s",
			    cname);
			goto err;
		}

		context_init(&context);
		if (mls_from_string(handle, policydb, cmls_level, &context) <
		    0) {
			context_destroy(&context);
			goto err;
		}
		if (!user_mls_valid(handle, policydb, &context, cmls_level,
				    cname)) {
			context_destroy(&context);
			goto err;
		}
		if (mls_level_cpy(&new_dfltlevel, &context.range.level[0]) <
		    0) {
			ERR(handle, "could not copy MLS level %s", cmls_level);
			context_destroy(&context);
			goto err;
		}
		context_destroy(&context);

		/* MLS range */
		if (cmls_range == NULL) {
			ERR(handle,
			    "MLS is enabled, but no MLS "
			    "range was defined for user %s",
			    cname);
			goto err;
		}

		context_init(&context);
		if (mls_from_string(handle, policydb, cmls_range, &context) <
		    0) {
			context_destroy(&context);
			goto err;
		}
		if (!user_mls_valid(handle, policydb, &context, cmls_range,
				    cname)) {
			context_destroy(&context);
			goto err;
		}
		if (mls_range_cpy(&new_range, &context.range) < 0) {
			ERR(handle, "could not copy MLS range %s", cmls_range);
			context_destroy(&context);
			goto err;
		}
		context_destroy(&context);

		/*
		 * expand_module() rejects a base or module policy with a
		 * user whose default level is outside its range, so refuse
		 * it here. A kernel policy has always accepted it.
		 */
		if (policydb->policy_type != POLICY_KERN &&
		    !mls_level_between(&new_dfltlevel, &new_range.level[0],
				       &new_range.level[1])) {
			ERR(handle,
			    "MLS default level %s is not within the range %s "
			    "for user %s",
			    cmls_level, cmls_range, cname);
			goto err;
		}

		have_mls = 1;
	} else if (cmls_level != NULL || cmls_range != NULL) {
		ERR(handle,
		    "MLS is disabled, but MLS level/range "
		    "was found for user %s",
		    cname);
		goto err;
	}

	/*
	 * A modified user keeps its bounds, so on a kernel policy refuse roles
	 * that the bounding user does not have: the kernel rejects a policy
	 * whose user bounds are violated. A base or module policy checks
	 * bounds when it is expanded.
	 */
	if (policydb->policy_type == POLICY_KERN) {
		const user_datum_t *cur =
			hashtab_search(policydb->p_users.table, cname);

		if (cur && cur->bounds) {
			const user_datum_t *upper =
				policydb->user_val_to_struct[cur->bounds - 1];

			if (upper && !ebitmap_contains(&upper->roles.roles,
						       &new_roles)) {
				ERR(handle,
				    "roles of user %s exceed those of its "
				    "bounding user %s",
				    cname,
				    policydb->p_user_val_to_name[cur->bounds -
								 1]);
				goto err;
			}
		}
	}

	/*
	 * Pre-compute the expanded role cache from the validated,
	 * already-fully-expanded new_roles bitmap (flags=0, so this is
	 * just an OOM-checked deep copy -- see role_set_expand()). Doing
	 * this before touching the live user_datum means a failure here
	 * (the only way role_set_expand can fail with flags=0 and no
	 * rolemap) never leaves an existing, previously-valid user with
	 * its roles/MLS replaced but its cache blanked.
	 */
	{
		role_set_t tmp_role_set = { .roles = new_roles, .flags = 0 };
		if (role_set_expand(&tmp_role_set, &new_cache, policydb, NULL,
				    NULL)) {
			ERR(handle, "unable to expand role set for user %s",
			    cname);
			goto omem;
		}
	}

	/*
	 * A base or module policy keeps a user's level and range in semantic
	 * form, which is what validation, expand and the CIL writer read.
	 */
	if (have_mls && policydb->policy_type != POLICY_KERN &&
	    (mls_level_to_semantic(&new_dfltlevel, &new_sem_dfltlevel) ||
	     mls_range_to_semantic(&new_range, &new_sem_range)))
		goto omem;

	/*
	 * All names and MLS strings are validated; only now do we look up
	 * (and possibly destroy/reinitialize) the target user_datum.
	 */
	usrdatum = hashtab_search(policydb->p_users.table, cname);

	/* If it does, we will modify it */
	if (usrdatum) {
		uint32_t value_cp = usrdatum->s.value;
		uint32_t bounds_cp = usrdatum->bounds;
		user_datum_destroy(usrdatum);
		user_datum_init(usrdatum);
		usrdatum->s.value = value_cp;
		usrdatum->bounds = bounds_cp;

		/* Otherwise, create a new one */
	} else {
		usrdatum = (user_datum_t *)malloc(sizeof(user_datum_t));
		if (!usrdatum)
			goto omem;
		user_datum_init(usrdatum);
		new = 1;
	}

	/* Transfer ownership of the validated roles/MLS/cache data to usrdatum */
	usrdatum->roles.roles = new_roles;
	ebitmap_init(&new_roles);
	usrdatum->cache = new_cache;
	ebitmap_init(&new_cache);
	if (have_mls) {
		usrdatum->exp_dfltlevel = new_dfltlevel;
		usrdatum->exp_range = new_range;
		mls_level_init(&new_dfltlevel);
		mls_range_init(&new_range);
		usrdatum->dfltlevel = new_sem_dfltlevel;
		usrdatum->range = new_sem_range;
		mls_semantic_level_init(&new_sem_dfltlevel);
		mls_semantic_range_init(&new_sem_range);
	}

	/* If there are no errors, and this is a new user, add the user to policy */
	if (new) {
		void *tmp_ptr;

		if (policydb->p_users.nprim == UINT32_MAX) {
			ERR(handle, "too many users");
			goto err;
		}
		value = policydb->p_users.nprim + 1;

		if (policydb->policy_type != POLICY_KERN) {
			if (!policydb->global ||
			    !policydb->global->branch_list) {
				ERR(handle, "policy has no global block");
				goto err;
			}
			decl = policydb->global->branch_list;

			scope_key = strdup(cname);
			if (!scope_key)
				goto omem;
			scope_datum = calloc(1, sizeof(*scope_datum));
			if (!scope_datum)
				goto omem;
			scope_datum->scope = SCOPE_DECL;
			if (add_i_to_a(decl->decl_id,
				       &scope_datum->decl_ids_len,
				       &scope_datum->decl_ids) == -1)
				goto omem;
		}

		/* Ensure reverse lookup array has enough space */
		tmp_ptr = reallocarray(policydb->user_val_to_struct,
				       policydb->p_users.nprim + 1,
				       sizeof(user_datum_t *));
		if (!tmp_ptr)
			goto omem;
		policydb->user_val_to_struct = tmp_ptr;
		policydb->user_val_to_struct[policydb->p_users.nprim] = NULL;

		tmp_ptr = reallocarray(policydb->sym_val_to_name[SYM_USERS],
				       policydb->p_users.nprim + 1,
				       sizeof(char *));
		if (!tmp_ptr)
			goto omem;
		policydb->sym_val_to_name[SYM_USERS] = tmp_ptr;
		policydb->p_user_val_to_name[policydb->p_users.nprim] = NULL;

		/* Need to copy the user name */
		name = strdup(cname);
		if (!name)
			goto omem;

		/*
		 * Declare the user, then store it. If a step fails, the
		 * steps before it are undone below, so that a failed call
		 * leaves no trace of the user.
		 */
		if (decl) {
			if (ebitmap_set_bit(&decl->declared.scope[SYM_USERS],
					    value - 1, 1))
				goto omem;
			declared_bit = 1;
			if (hashtab_insert(policydb->scope[SYM_USERS].table,
					   scope_key, scope_datum) < 0) {
				ERR(handle, "could not declare user %s", cname);
				goto err;
			}
			scope_inserted = 1;
		}

		/* Store user */
		usrdatum->s.value = value;
		if (hashtab_insert(policydb->p_users.table, name,
				   (hashtab_datum_t)usrdatum) < 0)
			goto omem;
		policydb->p_users.nprim++;
		/* The user is in the policy; nothing below undoes that. */
		scope_key = NULL;
		scope_datum = NULL;
		scope_inserted = 0;
		declared_bit = 0;

		/* Set up reverse entry */
		policydb->p_user_val_to_name[usrdatum->s.value - 1] = name;
		policydb->user_val_to_struct[usrdatum->s.value - 1] = usrdatum;
		name = NULL;

		/* policydb now owns usrdatum; prevent error path from freeing */
		new = 0;
	}

	free(roles);
	return STATUS_SUCCESS;

omem:
	ERR(handle, "out of memory");

err:
	ERR(handle, "could not load %s into policy", cname);

	if (scope_inserted) {
		/* Also frees scope_key and scope_datum. */
		hashtab_remove(policydb->scope[SYM_USERS].table, scope_key,
			       user_scope_destroy, NULL);
		scope_key = NULL;
		scope_datum = NULL;
	}
	if (declared_bit)
		ebitmap_set_bit(&decl->declared.scope[SYM_USERS], value - 1, 0);
	user_scope_destroy(scope_key, scope_datum, NULL);
	free(name);
	free(roles);
	ebitmap_destroy(&new_roles);
	ebitmap_destroy(&new_cache);
	mls_level_destroy(&new_dfltlevel);
	mls_range_destroy(&new_range);
	mls_semantic_level_destroy(&new_sem_dfltlevel);
	mls_semantic_range_destroy(&new_sem_range);
	if (new && usrdatum) {
		user_datum_destroy(usrdatum);
		free(usrdatum);
	}
	return STATUS_ERR;
}

DEFINE_VALUE_TO_NAME(sepol_user_value_to_name, "user", SYM_USERS)

int sepol_user_query_by_value(sepol_handle_t *handle, const sepol_policydb_t *p,
			      uint32_t value, sepol_user_t **response)
{
	if (!response)
		return STATUS_ERR;
	if (!p) {
		*response = NULL;
		return STATUS_ERR;
	}

	if (policydb_sym_unindexed(&p->p, SYM_USERS) || value < 1 ||
	    value > p->p.p_users.nprim) {
		*response = NULL;
		return STATUS_SUCCESS;
	}

	if (!p->p.user_val_to_struct[value - 1]) {
		*response = NULL;
		return STATUS_SUCCESS;
	}

	return user_to_record(handle, &p->p, value - 1, response);
}

int sepol_user_exists(sepol_handle_t *handle __attribute__((unused)),
		      const sepol_policydb_t *p, const sepol_user_key_t *key,
		      int *response)
{
	const policydb_t *policydb = &p->p;

	const char *cname;
	sepol_user_key_unpack(key, &cname);

	if (policydb_sym_unindexed(policydb, SYM_USERS)) {
		*response = 0;
		return STATUS_SUCCESS;
	}

	*response = (hashtab_search(policydb->p_users.table, cname) != NULL);

	return STATUS_SUCCESS;
}

int sepol_user_count(sepol_handle_t *handle __attribute__((unused)),
		     const sepol_policydb_t *p, unsigned int *response)
{
	const policydb_t *policydb = &p->p;
	if (policydb_sym_unindexed(policydb, SYM_USERS)) {
		*response = 0;
		return STATUS_SUCCESS;
	}

	/* The users in the table: nprim also counts values no user uses. */
	*response = policydb->p_users.table->nel;

	return STATUS_SUCCESS;
}

int sepol_user_query(sepol_handle_t *handle, const sepol_policydb_t *p,
		     const sepol_user_key_t *key, sepol_user_t **response)
{
	const policydb_t *policydb = &p->p;
	user_datum_t *usrdatum = NULL;

	const char *cname;
	sepol_user_key_unpack(key, &cname);

	if (policydb_sym_unindexed(policydb, SYM_USERS)) {
		*response = NULL;
		return STATUS_SUCCESS;
	}

	usrdatum = hashtab_search(policydb->p_users.table, cname);

	if (!usrdatum) {
		*response = NULL;
		return STATUS_SUCCESS;
	}

	if (user_to_record(handle, policydb, usrdatum->s.value - 1, response) <
	    0)
		goto err;

	return STATUS_SUCCESS;

err:
	ERR(handle, "could not query user %s", cname);
	return STATUS_ERR;
}

int sepol_user_iterate(sepol_handle_t *handle, const sepol_policydb_t *p,
		       int (*fn)(const sepol_user_t *user, void *fn_arg),
		       void *arg)
{
	const policydb_t *policydb = &p->p;
	unsigned int nusers = policydb->p_users.nprim;
	sepol_user_t *user = NULL;
	unsigned int i;

	/* For each user */
	for (i = 0; i < nusers; i++) {
		int status;

		/*
		 * A value that no user uses is skipped rather than failing
		 * the whole iteration; policydb_validate() accepts such a
		 * value.
		 */
		if (!policydb_sym_unindexed(policydb, SYM_USERS) &&
		    !policydb->user_val_to_struct[i])
			continue;

		if (user_to_record(handle, policydb, i, &user) < 0)
			goto err;

		/* Invoke handler */
		status = fn(user, arg);
		if (status < 0)
			goto err;

		sepol_user_free(user);
		user = NULL;

		/* Handler requested exit */
		if (status > 0)
			break;
	}

	return STATUS_SUCCESS;

err:
	ERR(handle, "could not iterate over users");
	sepol_user_free(user);
	return STATUS_ERR;
}

/* Users iterator */
int sepol_user_iter_create(sepol_handle_t *handle, const sepol_policydb_t *p,
			   sepol_user_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_user_iter_t *new_iter = malloc(sizeof(sepol_user_iter_t));
	if (!new_iter) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}
	new_iter->policydb = &p->p;
	new_iter->idx = 0;
	new_iter->count = 0;
	new_iter->nprim = !policydb_sym_unindexed(&p->p, SYM_USERS) ?
				  p->p.p_users.nprim :
				  0;
	for (uint32_t i = 0; i < new_iter->nprim; i++) {
		if (new_iter->policydb->user_val_to_struct[i])
			new_iter->count++;
	}

	*iter = new_iter;
	return STATUS_SUCCESS;
}

void sepol_user_iter_destroy(sepol_user_iter_t *iter)
{
	free(iter);
}

size_t sepol_user_iter_get_count(const sepol_user_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_user_iter_next(sepol_handle_t *handle, sepol_user_iter_t *iter,
			 sepol_user_t **item, int *has_next)
{
	if (!item || !has_next)
		return STATUS_ERR;
	*has_next = 0;
	if (!iter) {
		*item = NULL;
		return STATUS_ERR;
	}

	while (iter->idx < iter->nprim) {
		unsigned int idx = iter->idx;
		iter->idx++;
		if (iter->policydb->user_val_to_struct[idx]) {
			sepol_user_t *user;
			int status = user_to_record(handle, iter->policydb, idx,
						    &user);
			*item = user;
			if (status)
				return status;
			*has_next = 1;
			return STATUS_SUCCESS;
		}
	}

	*item = NULL;
	return STATUS_SUCCESS;
}

static const user_datum_t *user_datum_by_value(const sepol_policydb_t *p,
					       uint32_t value)
{
	if (!p || policydb_sym_unindexed(&p->p, SYM_USERS) || value < 1 ||
	    value > p->p.p_users.nprim)
		return NULL;
	return p->p.user_val_to_struct[value - 1];
}

uint32_t sepol_user_get_dflt_level_sens(const sepol_policydb_t *p,
					uint32_t user_value)
{
	const user_datum_t *u = user_datum_by_value(p, user_value);
	if (!u)
		return 0;
	return u->exp_dfltlevel.sens;
}

int sepol_user_get_dflt_level_cat(sepol_handle_t *handle
				  __attribute__((unused)),
				  const sepol_policydb_t *p,
				  uint32_t user_value,
				  sepol_cat_set_iter_t **cat_iter)
{
	if (!cat_iter)
		return STATUS_ERR;

	const user_datum_t *u = user_datum_by_value(p, user_value);
	if (!u) {
		*cat_iter = NULL;
		return STATUS_SUCCESS;
	}
	return cat_set_iter_create_from_ebitmap(&u->exp_dfltlevel.cat,
						cat_iter);
}

uint32_t sepol_user_get_range_low_sens(const sepol_policydb_t *p,
				       uint32_t user_value)
{
	const user_datum_t *u = user_datum_by_value(p, user_value);
	if (!u)
		return 0;
	return u->exp_range.level[0].sens;
}

uint32_t sepol_user_get_range_high_sens(const sepol_policydb_t *p,
					uint32_t user_value)
{
	const user_datum_t *u = user_datum_by_value(p, user_value);
	if (!u)
		return 0;
	return u->exp_range.level[1].sens;
}

int sepol_user_get_range_low_cat(sepol_handle_t *handle __attribute__((unused)),
				 const sepol_policydb_t *p, uint32_t user_value,
				 sepol_cat_set_iter_t **cat_iter)
{
	if (!cat_iter)
		return STATUS_ERR;

	const user_datum_t *u = user_datum_by_value(p, user_value);
	if (!u) {
		*cat_iter = NULL;
		return STATUS_SUCCESS;
	}
	return cat_set_iter_create_from_ebitmap(&u->exp_range.level[0].cat,
						cat_iter);
}

int sepol_user_get_range_high_cat(sepol_handle_t *handle
				  __attribute__((unused)),
				  const sepol_policydb_t *p,
				  uint32_t user_value,
				  sepol_cat_set_iter_t **cat_iter)
{
	if (!cat_iter)
		return STATUS_ERR;

	const user_datum_t *u = user_datum_by_value(p, user_value);
	if (!u) {
		*cat_iter = NULL;
		return STATUS_SUCCESS;
	}
	return cat_set_iter_create_from_ebitmap(&u->exp_range.level[1].cat,
						cat_iter);
}
