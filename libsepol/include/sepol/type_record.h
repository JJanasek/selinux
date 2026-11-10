#ifndef _SEPOL_TYPE_RECORD_H_
#define _SEPOL_TYPE_RECORD_H_

#include <sepol/handle.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct sepol_type;
typedef struct sepol_type sepol_type_t;
struct sepol_type_key;
typedef struct sepol_type_key sepol_type_key_t;

/* Key */
extern int sepol_type_key_create(sepol_handle_t *handle, const char *name,
				 sepol_type_key_t **key);

extern void sepol_type_key_unpack(const sepol_type_key_t *key,
				  const char **name);

extern int sepol_type_key_extract(sepol_handle_t *handle,
				  const sepol_type_t *type,
				  sepol_type_key_t **key_ptr);

extern void sepol_type_key_free(sepol_type_key_t *key);

extern int sepol_type_compare(const sepol_type_t *type,
			      const sepol_type_key_t *key);

extern int sepol_type_compare2(const sepol_type_t *type,
			       const sepol_type_t *type2);

/* Name */
extern const char *sepol_type_get_name(const sepol_type_t *type);

/* Flavor */
#define SEPOL_TYPE_TYPE 0 /* regular type */
#define SEPOL_TYPE_ATTRIB 1 /* attribute */
#define SEPOL_TYPE_ALIAS 2 /* alias */

/* A NULL type also gives 0, which is SEPOL_TYPE_TYPE. */
extern uint32_t sepol_type_get_flavor(const sepol_type_t *type);

/*
 * Subtypes/Attributes
 *
 * sepol_type_get_subtypes() returns a freshly allocated array of
 * pointers that are BORROWED from the type: the strings still belong to
 * it. free() the array when done, never its elements, and do not use it
 * after sepol_type_free() on the same type.
 */
extern int sepol_type_has_subtype(const sepol_type_t *type,
				  const char *subtype);
extern int sepol_type_get_subtypes(sepol_handle_t *handle,
				   const sepol_type_t *type,
				   const char ***subtypes,
				   uint32_t *num_subtypes);

/*
 * Flags. An alias reports the flags of its primary type as well as its own.
 * On a base or module policy built by a checkmodule from before the
 * permissive and neveraudit statements honored optional blocks, such a
 * statement for an alias marks only the alias, not its primary type; the
 * kernel policy expanded from it marks both.
 */
#define SEPOL_TYPE_FLAGS_PERMISSIVE (1 << 0)
#define SEPOL_TYPE_FLAGS_NEVERAUDIT (1 << 3)
extern int sepol_type_has_flag(const sepol_type_t *type, uint32_t flag);

/* Primary names of aliases */
extern const char *sepol_type_get_alias_of(const sepol_type_t *type);

/* Bounds */
extern const char *sepol_type_get_bounds(const sepol_type_t *type);

/* Clone/Destroy */
extern int sepol_type_clone(sepol_handle_t *handle, const sepol_type_t *type,
			    sepol_type_t **type_ptr);

extern void sepol_type_free(sepol_type_t *type);

#ifdef __cplusplus
}
#endif

#endif
