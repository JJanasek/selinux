/* Authors: Karl MacMillan <kmacmillan@tresys.com>
 *
 * A set of utility functions that aid policy decision when dealing
 * with hierarchal namespaces.
 *
 * Copyright (C) 2006 Tresys Technology, LLC
 *
 *  This library is free software; you can redistribute it and/or
 *  modify it under the terms of the GNU Lesser General Public
 *  License as published by the Free Software Foundation; either
 *  version 2.1 of the License, or (at your option) any later version.
 *
 *  This library is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 *  Lesser General Public License for more details.
 *
 *  You should have received a copy of the GNU Lesser General Public
 *  License along with this library; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
 */

#ifndef __SEPOL_UTIL_H__
#define __SEPOL_UTIL_H__

#include <sepol/policydb/policydb.h>

#ifdef __cplusplus
extern "C" {
#endif

extern int add_i_to_a(uint32_t i, uint32_t *cnt, uint32_t **a);

extern char *sepol_av_to_string(const policydb_t *policydbp,
				sepol_security_class_t tclass,
				sepol_access_vector_t av);

extern char *
sepol_extended_perms_to_string(const avtab_extended_perms_t *xperms);

/*
 * The tokenize function may be used to
 * replace sscanf
 */
extern int tokenize(const char *line_buf, char delim, int num_args, ...);

extern int string_list_contains(char **const list, uint32_t num,
				const char *string);
extern int string_list_add(sepol_handle_t *handle, char ***list, uint32_t *num,
			   const char *string);
/*
 * Like string_list_add(), but a no-op success (STATUS_SUCCESS without
 * modifying the list) if string already appears in the list.
 */
extern int string_list_add_unique(sepol_handle_t *handle, char ***list,
				  uint32_t *num, const char *string);
extern int string_list_del(char **list, uint32_t *num, const char *string);
/*
 * Shallow copy: allocates a new array of `num` pointers, but the
 * pointers themselves alias the source list's strings rather than being
 * duplicated. The caller frees the returned array with free(); it must
 * not free the individual elements.
 *
 * The copy is therefore only valid for as long as the source list owns
 * those strings. Anything that frees an element of the source -
 * string_list_del(), or destroying the record that holds it -
 * invalidates the corresponding entry here. Callers handing this array
 * to a public getter must document the same borrowed lifetime.
 */
extern int string_list_scopy(sepol_handle_t *handle, char **list, uint32_t num,
			     const char ***copy, uint32_t *num_copy);

#ifdef __cplusplus
}
#endif

#endif
