#ifndef _SEPOL_USERS_H_
#define _SEPOL_USERS_H_

#include <sepol/policydb.h>
#include <sepol/user_record.h>
#include <sepol/handle.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Modify the user, or add it, if the key is not found. On failure the
 * policydb is left as it was.
 *
 * On a base or module policydb, a user that is added is declared in the
 * global block, so that link_modules() and expand_module() keep it. A
 * user that the policy only requires, without declaring it, is updated
 * but not declared, so link_modules() and expand_module() still leave it
 * out.
 *
 * An MLS module policydb is refused: a module numbers only the categories
 * it requires, so a user's categories cannot be stored there correctly.
 */
extern int sepol_user_modify(sepol_handle_t *handle, sepol_policydb_t *policydb,
			     const sepol_user_key_t *key,
			     const sepol_user_t *data);

/* Return the number of users */
extern int sepol_user_count(sepol_handle_t *handle, const sepol_policydb_t *p,
			    unsigned int *response);

/* Check if the specified user exists */
extern int sepol_user_exists(sepol_handle_t *handle,
			     const sepol_policydb_t *policydb,
			     const sepol_user_key_t *key, int *response);

/*
 * Query a user - returns the user or NULL if not found.
 *
 * On an MLS base or module policydb the MLS level and range of the
 * returned record can be missing (NULL): a user that a base policy only
 * requires has none, and for a user declared in a module they are only
 * available in semantic form. The same applies to sepol_user_iterate().
 * Such a record cannot be passed back to sepol_user_modify() unless the
 * level and range are set first.
 */
extern int sepol_user_query(sepol_handle_t *handle, const sepol_policydb_t *p,
			    const sepol_user_key_t *key,
			    sepol_user_t **response);

/* Iterate the users
 * The handler may return:
 * -1 to signal an error condition,
 * 1 to signal successful exit
 * 0 to signal continue */
extern int sepol_user_iterate(sepol_handle_t *handle,
			      const sepol_policydb_t *policydb,
			      int (*fn)(const sepol_user_t *user, void *fn_arg),
			      void *arg);

#ifdef __cplusplus
}
#endif

#endif
