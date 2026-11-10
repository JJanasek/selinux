#ifndef _SEPOL_CONSTANTS_H_
#define _SEPOL_CONSTANTS_H_

/*
 * Policy interpretation constants for public API consumers (e.g. SETools)
 * that need stable numeric tokens without pulling in full policydb, avtab,
 * or service API headers.
 *
 * Each SEPOL_X has the value of the internal X (AVTAB_*, AVTAB_XPERMS_*,
 * SECURITY_FS_USE_*, EXTENDED_PERMS_LEN) from the sepol/policydb/ headers,
 * which are unchanged; the build fails if the two ever differ.
 *
 * There are no neverallow kinds: the avtab of a policydb that was read or
 * expanded with sepol_expand_module() never holds neverallow rules. Only
 * expand_module_avrules(), which works on the policydb_t of the
 * sepol/policydb/ headers, can put them there, and those headers have the
 * internal names.
 */

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SEPOL_AVTAB_ALLOWED 0x0001
#define SEPOL_AVTAB_AUDITALLOW 0x0002
#define SEPOL_AVTAB_AUDITDENY 0x0004
#define SEPOL_AVTAB_AV \
	(SEPOL_AVTAB_ALLOWED | SEPOL_AVTAB_AUDITALLOW | SEPOL_AVTAB_AUDITDENY)
#define SEPOL_AVTAB_TRANSITION 0x0010
#define SEPOL_AVTAB_MEMBER 0x0020
#define SEPOL_AVTAB_CHANGE 0x0040
#define SEPOL_AVTAB_TYPE \
	(SEPOL_AVTAB_TRANSITION | SEPOL_AVTAB_MEMBER | SEPOL_AVTAB_CHANGE)
#define SEPOL_AVTAB_XPERMS_ALLOWED 0x0100
#define SEPOL_AVTAB_XPERMS_AUDITALLOW 0x0200
#define SEPOL_AVTAB_XPERMS_DONTAUDIT 0x0400
#define SEPOL_AVTAB_XPERMS                                            \
	(SEPOL_AVTAB_XPERMS_ALLOWED | SEPOL_AVTAB_XPERMS_AUDITALLOW | \
	 SEPOL_AVTAB_XPERMS_DONTAUDIT)

#define SEPOL_AVTAB_XPERMS_IOCTLFUNCTION 0x01
#define SEPOL_AVTAB_XPERMS_IOCTLDRIVER 0x02
#define SEPOL_AVTAB_XPERMS_NLMSG 0x03

#define SEPOL_SECURITY_FS_USE_XATTR 1
#define SEPOL_SECURITY_FS_USE_TRANS 2
#define SEPOL_SECURITY_FS_USE_TASK 3
#define SEPOL_SECURITY_FS_USE_GENFS 4
#define SEPOL_SECURITY_FS_USE_NONE 5

#define SEPOL_EXTENDED_PERMS_LEN 8

#ifdef __cplusplus
}
#endif

#endif /* _SEPOL_CONSTANTS_H_ */
