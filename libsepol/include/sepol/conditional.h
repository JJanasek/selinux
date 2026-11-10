#ifndef _SEPOL_CONDITIONAL_H_
#define _SEPOL_CONDITIONAL_H_

#include <sepol/av_rule.h>
#include <sepol/handle.h>
#include <sepol/policydb.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SEPOL_COND_BOOL 1
#define SEPOL_COND_NOT 2
#define SEPOL_COND_OR 3
#define SEPOL_COND_AND 4
#define SEPOL_COND_XOR 5
#define SEPOL_COND_EQ 6
#define SEPOL_COND_NEQ 7

/* --- Conditional block iterator --- */

/*
 * Kernel-format only: only a SEPOL_POLICY_KERN policydb has this list of
 * conditionals. On a SEPOL_POLICY_BASE or SEPOL_POLICY_MOD policydb it is
 * empty -- conditional rules are kept with the block that declares them
 * instead -- so these iterators silently yield nothing until the policy
 * is linked and expanded to kernel form.
 */
struct sepol_cond_iter;
typedef struct sepol_cond_iter sepol_cond_iter_t;

extern int sepol_cond_iter_create(sepol_handle_t *handle,
				  const sepol_policydb_t *p,
				  sepol_cond_iter_t **iter);

extern void sepol_cond_iter_destroy(sepol_cond_iter_t *iter);

/* O(1) snapshot taken at *_create(); not refreshed if the policydb mutates. NULL iter returns 0. */
extern size_t sepol_cond_iter_get_count(const sepol_cond_iter_t *iter);

/*
 * Advance to the next conditional block.
 * Sets *has_next to 0 when done.
 */
extern int sepol_cond_iter_next(sepol_handle_t *handle, sepol_cond_iter_t *iter,
				int *has_next);

/* --- Conditional expression sub-iterator --- */

struct sepol_cond_expr_iter;
typedef struct sepol_cond_expr_iter sepol_cond_expr_iter_t;

/*
 * Create an iterator over the boolean expression of the conditional
 * block the parent iterator last produced.
 *
 * The returned iterator borrows from the policydb, not from
 * `cond_iter`: it remains valid after `cond_iter` is advanced or
 * destroyed, and stays valid only while the sepol_policydb_t is
 * alive. The caller owns it and must release it with
 * sepol_cond_expr_iter_destroy().
 */
extern int sepol_cond_expr_iter_create(sepol_handle_t *handle,
				       const sepol_cond_iter_t *cond_iter,
				       sepol_cond_expr_iter_t **iter);

extern void sepol_cond_expr_iter_destroy(sepol_cond_expr_iter_t *iter);

/* O(1) snapshot taken at *_create(); not refreshed if the policydb mutates. NULL iter returns 0. */
extern size_t
sepol_cond_expr_iter_get_count(const sepol_cond_expr_iter_t *iter);

/*
 * Get the next expression node (reverse polish notation).
 * Exhaustion: on success, *_next() returns 0. *has_next is set to 1 when
 * a node was produced (for SEPOL_COND_BOOL, *bool_value is the 1-based
 * boolean value; for operators it is 0), or 0 when the iterator is
 * exhausted (other out-parameters are left unspecified). Returns
 * non-zero on error.
 */
extern int sepol_cond_expr_iter_next(sepol_handle_t *handle,
				     sepol_cond_expr_iter_t *iter,
				     uint32_t *expr_type, uint32_t *bool_value,
				     int *has_next);

/* --- Conditional rule list sub-iterator --- */

struct sepol_cond_rule_iter;
typedef struct sepol_cond_rule_iter sepol_cond_rule_iter_t;

/*
 * Create an iterator over the true (is_true_list=1) or false
 * (is_true_list=0) rule list of the current conditional block.
 *
 * As with sepol_cond_expr_iter_create(), the returned iterator borrows
 * from the policydb rather than from `cond_iter`, so it outlives both
 * advancing and destroying the parent.
 */
extern int sepol_cond_rule_iter_create(sepol_handle_t *handle,
				       const sepol_cond_iter_t *cond_iter,
				       int is_true_list,
				       sepol_cond_rule_iter_t **iter);

extern void sepol_cond_rule_iter_destroy(sepol_cond_rule_iter_t *iter);

/* O(1) snapshot taken at *_create(); not refreshed if the policydb mutates. NULL iter returns 0. */
extern size_t
sepol_cond_rule_iter_get_count(const sepol_cond_rule_iter_t *iter);

/*
 * Exhaustion: on success, *_next() returns 0. *has_next is set to 1 when
 * a rule was produced, or 0 when the iterator is exhausted (other
 * out-parameters are left unspecified). Returns non-zero on error.
 *
 * Limitation: *ruletype has the internal "enabled" bit masked off, and no
 * accessor currently exposes it. For a conditional rule that bit is the live
 * "in effect given the current boolean values" flag, so the true and false
 * lists of a condition are reported identically regardless of which branch is
 * active. Callers reproducing sesearch-style "currently enabled" output must
 * evaluate the condition themselves from the boolean states.
 */
extern int sepol_cond_rule_iter_next(sepol_handle_t *handle,
				     sepol_cond_rule_iter_t *iter,
				     uint32_t *ruletype, uint32_t *source_type,
				     uint32_t *target_type,
				     uint32_t *target_class, int *has_next);

/*
 * The rule data of the rule that sepol_cond_rule_iter_next() last
 * produced, with the same meaning and the same caveats as the
 * sepol_avtab_iter_get_*() getters in <sepol/av_rule.h>: 0 before the first
 * rule and after the last, and meaningful only for the kind of rule each
 * getter names.
 */
extern uint32_t
sepol_cond_rule_iter_get_av_data(const sepol_cond_rule_iter_t *iter);

extern uint32_t
sepol_cond_rule_iter_get_type_data(const sepol_cond_rule_iter_t *iter);

extern uint8_t
sepol_cond_rule_iter_get_xperm_type(const sepol_cond_rule_iter_t *iter);

extern uint8_t
sepol_cond_rule_iter_get_xperm_driver(const sepol_cond_rule_iter_t *iter);

/*
 * Create an xperm sub-iterator from the current conditional rule entry.
 * Reuses sepol_xperm_iter_t from av_rule.h. Fails if there is no current
 * entry or it is not an xperm rule.
 */
extern int sepol_cond_rule_xperm_iter_create(sepol_handle_t *handle,
					     const sepol_cond_rule_iter_t *iter,
					     sepol_xperm_iter_t **xperm_iter);

#ifdef __cplusplus
}
#endif

#endif
