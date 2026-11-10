#ifndef _SEPOL_TYPE_RECORD_INTERNAL_H_
#define _SEPOL_TYPE_RECORD_INTERNAL_H_

/*
 * Constructors and mutators for the type records. The library builds
 * these records itself; only their getters, clone, free and key
 * functions are public. Not installed.
 */

#include <stdint.h>

#include <sepol/handle.h>
#include <sepol/type_record.h>

extern int sepol_type_set_name(sepol_handle_t *handle, sepol_type_t *type,
			       const char *name);
extern int sepol_type_set_flavor(sepol_handle_t *handle, sepol_type_t *type,
				 uint32_t flavor);
extern int sepol_type_add_subtype(sepol_handle_t *handle, sepol_type_t *type,
				  const char *subtype);
extern int sepol_type_del_subtype(sepol_handle_t *handle, sepol_type_t *type,
				  const char *subtype);
extern int sepol_type_set_flag(sepol_handle_t *handle, sepol_type_t *type,
			       uint32_t flag);
extern int sepol_type_unset_flag(sepol_handle_t *handle, sepol_type_t *type,
				 uint32_t flag);
extern int sepol_type_set_alias_of(sepol_handle_t *handle, sepol_type_t *type,
				   const char *name);
extern int sepol_type_set_bounds(sepol_handle_t *handle, sepol_type_t *type,
				 const char *bounds);
extern int sepol_type_create(sepol_handle_t *handle, sepol_type_t **type_ptr);

#endif
