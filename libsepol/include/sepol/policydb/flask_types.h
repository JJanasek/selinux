/* -*- linux-c -*- */

/*
 * Author : Stephen Smalley, <stephen.smalley.work@gmail.com>
 */

#ifndef _SEPOL_POLICYDB_FLASK_TYPES_H_
#define _SEPOL_POLICYDB_FLASK_TYPES_H_

/*
 * The basic Flask types and constants.
 *
 * This header re-exports the public definitions from <sepol/flask.h>
 * for backward compatibility, and keeps the policy file magic numbers,
 * which are not part of the public API.
 */

/* Not needed here, but included before, so existing users keep building. */
#include <sys/types.h>

#include <sepol/flask.h>

#define SELINUX_MAGIC 0xf97cff8c
#define SELINUX_MOD_MAGIC 0xf97cff8d

#endif
