#ifndef _SEPOL_ROLE_RECORD_INTERNAL_H_
#define _SEPOL_ROLE_RECORD_INTERNAL_H_

/*
 * Constructors and mutators for the role records. The library builds
 * these records itself; only their getters, clone, free and key
 * functions are public. Not installed.
 */

#include <stdint.h>

#include <sepol/handle.h>
#include <sepol/role_record.h>

extern int sepol_role_set_name(sepol_handle_t *handle, sepol_role_t *role,
			       const char *name);
extern int sepol_role_add_type(sepol_handle_t *handle, sepol_role_t *role,
			       const char *type);
extern int sepol_role_del_type(sepol_handle_t *handle, sepol_role_t *role,
			       const char *type);
extern int sepol_role_set_bounds(sepol_handle_t *handle, sepol_role_t *role,
				 const char *bounds);
extern int sepol_role_set_flavor(sepol_handle_t *handle, sepol_role_t *role,
				 uint32_t flavor);
extern int sepol_role_add_subrole(sepol_handle_t *handle, sepol_role_t *role,
				  const char *subrole);
extern int sepol_role_del_subrole(sepol_handle_t *handle, sepol_role_t *role,
				  const char *subrole);
extern int sepol_role_create(sepol_handle_t *handle, sepol_role_t **role_ptr);

#endif
