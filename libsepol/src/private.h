/* Private definitions for libsepol. */

/* Endian conversion for reading and writing binary policies */

#include <sepol/policydb/policydb.h>

#ifdef __APPLE__
#include <sys/types.h>
#include <machine/endian.h>
#else
#include <byteswap.h>
#include <endian.h>
#endif

#include <errno.h>

#ifdef __APPLE__
#define __BYTE_ORDER BYTE_ORDER
#define __LITTLE_ENDIAN LITTLE_ENDIAN
#endif

#if __BYTE_ORDER == __LITTLE_ENDIAN
#define cpu_to_le16(x) (x)
#define le16_to_cpu(x) (x)
#define cpu_to_le32(x) (x)
#define le32_to_cpu(x) (x)
#define cpu_to_le64(x) (x)
#define le64_to_cpu(x) (x)
#else
#define cpu_to_le16(x) bswap_16(x)
#define le16_to_cpu(x) bswap_16(x)
#define cpu_to_le32(x) bswap_32(x)
#define le32_to_cpu(x) bswap_32(x)
#define cpu_to_le64(x) bswap_64(x)
#define le64_to_cpu(x) bswap_64(x)
#endif

#undef min
#define min(a, b) (((a) < (b)) ? (a) : (b))

#undef max
#define max(a, b) ((a) >= (b) ? (a) : (b))

#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))

#define MAX_ALIAS_REPEATS 32

/*
 * Whether the binary policy stores filename transitions in the compressed
 * format introduced with POLICYDB_VERSION_COMP_FTRANS. Xen policy versions
 * have their own numbering and never had that format.
 */
#define policydb_has_comp_ftrans(p)                      \
	((p)->target_platform == SEPOL_TARGET_SELINUX && \
	 (p)->policyvers >= POLICYDB_VERSION_COMP_FTRANS)

#define PERMISSION_MASK(nprim)                          \
	((nprim) == PERM_SYMTAB_SIZE ? (~UINT32_C(0)) : \
				       ((UINT32_C(1) << (nprim)) - 1))

static inline int exceeds_available_bytes(const struct policy_file *fp,
					  size_t x, size_t req_elem_size)
{
	size_t req_size;

	/* Remaining input size is only available for mmap'ed memory */
	if (fp->type != PF_USE_MEMORY)
		return 0;

	if (__builtin_mul_overflow(x, req_elem_size, &req_size))
		return 1;

	return req_size > fp->len;
}

#define is_saturated(x) ((x) == (typeof(x))-1)

#define zero_or_saturated(x) (((x) == 0) || is_saturated(x))

#define spaceship_cmp(a, b) (((a) > (b)) - ((a) < (b)))

/* Use to ignore intentional unsigned under- and overflows while running under UBSAN. */
#if defined(__clang__) && defined(__clang_major__) && (__clang_major__ >= 4)
#if (__clang_major__ >= 12)
#define ignore_unsigned_overflow_                               \
	__attribute__((no_sanitize("unsigned-integer-overflow", \
				   "unsigned-shift-base")))
#else
#define ignore_unsigned_overflow_ \
	__attribute__((no_sanitize("unsigned-integer-overflow")))
#endif
#else
#define ignore_unsigned_overflow_
#endif

/* Policy compatibility information. */
struct policydb_compat_info {
	unsigned int type;
	unsigned int version;
	unsigned int sym_num;
	unsigned int ocon_num;
	unsigned int target_platform;
};

extern const struct policydb_compat_info *
policydb_lookup_compat(unsigned int version, unsigned int type,
		       unsigned int target_platform);

/* Reading from a policy "file". */
extern int next_entry(void *buf, struct policy_file *fp, size_t bytes);
extern size_t put_entry(const void *ptr, size_t size, size_t n,
			struct policy_file *fp);
extern int str_read(char **strp, struct policy_file *fp, size_t len);

/*
 * Unindexed policydbs
 * ===================
 * The reverse-lookup arrays (sym_val_to_name[] and the *_val_to_struct
 * arrays) are built by policydb_index_classes() and
 * policydb_index_others(), from policydb_read() and expand_module(). A
 * policydb from sepol_policydb_create() has none of them although
 * policydb_init() already declared object_r, sepol_user_modify() builds
 * only the user ones, and a failed read can leave some missing. Checking
 * a value against nprim is not enough to make indexing them safe.
 *
 * The public API reports a symbol kind whose arrays are missing as
 * empty: *_count() 0, *_exists() "not present", *_iter_create() an empty
 * iterator, *_query() and *_query_by_value() NULL with success, and
 * *_value_to_name() an error. policydb_sym_unindexed() is the one test
 * for this; it checks every array of the kind, so all functions for one
 * kind agree. Code that needs another kind's names (a user's roles, a
 * role's types) checks that kind where it uses it.
 */
static inline int policydb_sym_unindexed(const policydb_t *p, unsigned int sym)
{
	if (!p->symtab[sym].nprim)
		return 0;
	if (!p->sym_val_to_name[sym])
		return 1;
	switch (sym) {
	case SYM_CLASSES:
		return !p->class_val_to_struct;
	case SYM_ROLES:
		return !p->role_val_to_struct;
	case SYM_TYPES:
		return !p->type_val_to_struct;
	case SYM_USERS:
		return !p->user_val_to_struct;
	case SYM_BOOLS:
		return !p->bool_val_to_struct;
	default:
		return 0;
	}
}

/* Generate a sepol_*_value_to_name() for symbol kind `sym`. */
#define DEFINE_VALUE_TO_NAME(fn, desc, sym)                              \
	int fn(sepol_handle_t *handle, const sepol_policydb_t *p,        \
	       uint32_t value, const char **name)                        \
	{                                                                \
		if (!name)                                               \
			return STATUS_ERR;                               \
		*name = NULL;                                            \
		if (!p)                                                  \
			return STATUS_ERR;                               \
		if (value < 1 || value > p->p.symtab[sym].nprim) {       \
			ERR(handle, "invalid " desc " value %u", value); \
			return STATUS_ERR;                               \
		}                                                        \
		if (policydb_sym_unindexed(&p->p, sym)) {                \
			ERR(handle,                                      \
			    "policy " desc " name index is not built");  \
			return STATUS_ERR;                               \
		}                                                        \
		*name = p->p.sym_val_to_name[sym][value - 1];            \
		if (!*name) {                                            \
			ERR(handle, "no " desc " has value %u", value);  \
			return STATUS_ERR;                               \
		}                                                        \
		return STATUS_SUCCESS;                                   \
	}

#ifndef HAVE_REALLOCARRAY
static inline void *reallocarray(void *ptr, size_t nmemb, size_t size)
{
	if (size && nmemb > (size_t)-1 / size) {
		errno = ENOMEM;
		return NULL;
	}

	return realloc(ptr, nmemb * size);
}
#endif
