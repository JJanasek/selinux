#include <assert.h>
#include <sepol/conditional.h>
#include <sepol/constants.h>

#include <sepol/policydb/avtab.h>
#include <sepol/policydb/conditional.h>
#include <sepol/policydb/policydb.h>
#include <stddef.h>
#include <stdlib.h>

#include "av_rule_internal.h"
#include "debug.h"

/*
 * sepol_cond_expr_iter_next() returns the internal expr_type unchanged,
 * so the public SEPOL_COND_* values must stay equal to COND_*.
 */
#define SEPOL_COND_SAME_AS(name) \
	static_assert(SEPOL_##name == (name), "SEPOL_" #name " != " #name)
SEPOL_COND_SAME_AS(COND_BOOL);
SEPOL_COND_SAME_AS(COND_NOT);
SEPOL_COND_SAME_AS(COND_OR);
SEPOL_COND_SAME_AS(COND_AND);
SEPOL_COND_SAME_AS(COND_XOR);
SEPOL_COND_SAME_AS(COND_EQ);
SEPOL_COND_SAME_AS(COND_NEQ);
#undef SEPOL_COND_SAME_AS

/* --- Conditional block iterator --- */

struct sepol_cond_iter {
	const cond_node_t *cur;
	const cond_node_t *next;
	size_t count;
};

int sepol_cond_iter_create(sepol_handle_t *handle, const sepol_policydb_t *p,
			   sepol_cond_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_cond_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}
	tmp->cur = NULL;
	tmp->next = p->p.cond_list;
	tmp->count = 0;
	for (const cond_node_t *n = p->p.cond_list; n; n = n->next)
		tmp->count++;
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_cond_iter_destroy(sepol_cond_iter_t *iter)
{
	free(iter);
}

size_t sepol_cond_iter_get_count(const sepol_cond_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_cond_iter_next(sepol_handle_t *handle __attribute__((unused)),
			 sepol_cond_iter_t *iter, int *has_next)
{
	if (!iter || !has_next)
		return STATUS_ERR;

	iter->cur = iter->next;
	if (!iter->cur) {
		*has_next = 0;
		return STATUS_SUCCESS;
	}

	iter->next = iter->cur->next;
	*has_next = 1;
	return STATUS_SUCCESS;
}

/* --- Conditional expression sub-iterator --- */

struct sepol_cond_expr_iter {
	const cond_expr_t *expr;
	size_t count;
};

int sepol_cond_expr_iter_create(sepol_handle_t *handle,
				const sepol_cond_iter_t *cond_iter,
				sepol_cond_expr_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!cond_iter) {
		*iter = NULL;
		return STATUS_ERR;
	}

	if (!cond_iter->cur) {
		ERR(handle, "no current conditional block");
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_cond_expr_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}
	tmp->expr = cond_iter->cur->expr;
	tmp->count = 0;
	for (const cond_expr_t *e = tmp->expr; e; e = e->next)
		tmp->count++;
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_cond_expr_iter_destroy(sepol_cond_expr_iter_t *iter)
{
	free(iter);
}

size_t sepol_cond_expr_iter_get_count(const sepol_cond_expr_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_cond_expr_iter_next(sepol_handle_t *handle __attribute__((unused)),
			      sepol_cond_expr_iter_t *iter, uint32_t *expr_type,
			      uint32_t *bool_value, int *has_next)
{
	if (!iter || !expr_type || !bool_value || !has_next)
		return STATUS_ERR;

	if (!iter->expr) {
		*has_next = 0;
		return STATUS_SUCCESS;
	}

	*expr_type = iter->expr->expr_type;
	*bool_value = iter->expr->boolean;
	*has_next = 1;

	iter->expr = iter->expr->next;
	return STATUS_SUCCESS;
}

/* --- Conditional rule list sub-iterator --- */

struct sepol_cond_rule_iter {
	const cond_av_list_t *cur;
	const avtab_datum_t *last_datum;
	uint16_t last_specified;
	size_t count;
};

int sepol_cond_rule_iter_create(sepol_handle_t *handle,
				const sepol_cond_iter_t *cond_iter,
				int is_true_list, sepol_cond_rule_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!cond_iter) {
		*iter = NULL;
		return STATUS_ERR;
	}

	if (!cond_iter->cur) {
		ERR(handle, "no current conditional block");
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_cond_rule_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}
	tmp->cur = is_true_list ? cond_iter->cur->true_list :
				  cond_iter->cur->false_list;
	tmp->last_datum = NULL;
	tmp->last_specified = 0;
	tmp->count = 0;
	for (const cond_av_list_t *c = tmp->cur; c; c = c->next) {
		if (c->node)
			tmp->count++;
	}
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_cond_rule_iter_destroy(sepol_cond_rule_iter_t *iter)
{
	free(iter);
}

size_t sepol_cond_rule_iter_get_count(const sepol_cond_rule_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_cond_rule_iter_next(sepol_handle_t *handle __attribute__((unused)),
			      sepol_cond_rule_iter_t *iter, uint32_t *ruletype,
			      uint32_t *source_type, uint32_t *target_type,
			      uint32_t *target_class, int *has_next)
{
	if (!iter || !ruletype || !source_type || !target_type ||
	    !target_class || !has_next)
		return STATUS_ERR;

	if (!iter->cur) {
		iter->last_datum = NULL;
		iter->last_specified = 0;
		*has_next = 0;
		return STATUS_SUCCESS;
	}

	/* Skip entries with NULL node (pruned/disabled rules) */
	while (iter->cur && !iter->cur->node)
		iter->cur = iter->cur->next;

	if (!iter->cur) {
		iter->last_datum = NULL;
		iter->last_specified = 0;
		*has_next = 0;
		return STATUS_SUCCESS;
	}

	avtab_ptr_t node = iter->cur->node;
	avtab_key_t *key = &node->key;

	iter->last_datum = &node->datum;
	iter->last_specified = key->specified;

	*ruletype = key->specified & ~AVTAB_ENABLED;
	*source_type = key->source_type;
	*target_type = key->target_type;
	*target_class = key->target_class;
	*has_next = 1;

	iter->cur = iter->cur->next;
	return STATUS_SUCCESS;
}

uint32_t sepol_cond_rule_iter_get_av_data(const sepol_cond_rule_iter_t *iter)
{
	if (!iter)
		return 0;
	return avtab_datum_get_av_data(iter->last_datum, iter->last_specified);
}

uint32_t sepol_cond_rule_iter_get_type_data(const sepol_cond_rule_iter_t *iter)
{
	if (!iter)
		return 0;
	return avtab_datum_get_type_data(iter->last_datum);
}

uint8_t sepol_cond_rule_iter_get_xperm_type(const sepol_cond_rule_iter_t *iter)
{
	if (!iter)
		return 0;
	return avtab_datum_get_xperm_type(iter->last_datum);
}

uint8_t
sepol_cond_rule_iter_get_xperm_driver(const sepol_cond_rule_iter_t *iter)
{
	if (!iter)
		return 0;
	return avtab_datum_get_xperm_driver(iter->last_datum);
}

int sepol_cond_rule_xperm_iter_create(sepol_handle_t *handle,
				      const sepol_cond_rule_iter_t *iter,
				      sepol_xperm_iter_t **xperm_iter)
{
	if (!xperm_iter)
		return STATUS_ERR;
	if (!iter) {
		*xperm_iter = NULL;
		return STATUS_ERR;
	}

	if (!iter->last_datum || !iter->last_datum->xperms) {
		ERR(handle, "no xperms data on current conditional rule entry");
		*xperm_iter = NULL;
		return STATUS_ERR;
	}

	return sepol_xperm_iter_create_from_datum(
		handle, iter->last_datum->xperms, xperm_iter);
}
