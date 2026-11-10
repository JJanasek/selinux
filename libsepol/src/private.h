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
 * A policydb's reverse-lookup indexes - p->TYPE_val_to_struct and the
 * p->sym_val_to_name[] arrays - are built by policydb_index_classes() and
 * policydb_index_others(), which run as part of policydb_read() and of
 * expand_module(). Between sepol_policydb_create() and that point every one
 * of those arrays is NULL, while the symtab nprim counters may already be
 * non-zero: policydb_init() declares object_r, so p_roles.nprim == 1 on a
 * freshly created policydb.
 *
 * Bounds-checking a value against nprim is therefore NOT sufficient to make
 * indexing a reverse-lookup array safe; the array pointer itself has to be
 * checked. Introspection APIs report an unindexed policydb as an empty
 * symbol space, consistently across all of them:
 *
 *   *_count()           -> 0, STATUS_SUCCESS
 *   *_exists()          -> *response = 0, STATUS_SUCCESS ("not present")
 *   *_iter_create()     -> an empty iterator (get_count() 0, next() NULL)
 *   *_query_by_value()  -> *response = NULL, STATUS_SUCCESS ("not found")
 *   *_query()           -> *response = NULL, STATUS_SUCCESS ("not found")
 *   *_value_to_name()   -> *name = NULL, STATUS_ERR (as for an invalid value)
 *
 * so a caller can never be told a symbol exists, or obtain a non-zero count
 * for it, and then be unable to retrieve it. Note *_exists() answers "not
 * present" even though the symbol may be in the hashtab - object_r is, on a
 * freshly created policydb - precisely to keep that guarantee.
 *
 * Note that a NULL reverse-lookup array is only evidence of an unindexed
 * policydb when the symbol table claims entries: policydb_index_others()
 * allocates these arrays with nprim elements, so a legitimately indexed
 * but empty symbol table can have a NULL array too. The two predicates
 * below keep that distinction.
 */

/* True when the index exists and has at least one slot to look at. */
#define POLICYDB_SYM_INDEXED(p, nprim_field, index_field) \
	((p)->index_field != NULL && (p)->nprim_field.nprim > 0)

/*
 * True when the index is missing although the symbol table claims
 * entries - i.e. genuinely unindexed, as opposed to indexed-but-empty.
 */
#define POLICYDB_SYM_UNINDEXED(p, nprim_field, index_field) \
	((p)->index_field == NULL && (p)->nprim_field.nprim > 0)

/*
 * Generate a sepol_*_value_to_name() implementation: bounds-check "value"
 * against p->p.NPRIM_FIELD.nprim and index p->p.VAL_TO_NAME_FIELD[value - 1].
 * All sepol_*_value_to_name() functions share this exact shape, differing
 * only in which symbol table / reverse-lookup array they use.
 */
#define DEFINE_VALUE_TO_NAME(fn, desc, nprim_field, val_to_name_field)   \
	int fn(sepol_handle_t *handle, const sepol_policydb_t *p,        \
	       uint32_t value, const char **name)                        \
	{                                                                \
		if (!name)                                               \
			return STATUS_ERR;                               \
                                                                         \
		if (!p) {                                                \
			*name = NULL;                                    \
			return STATUS_ERR;                               \
		}                                                        \
                                                                         \
		if (value < 1 || value > p->p.nprim_field.nprim) {       \
			ERR(handle, "invalid " desc " value %u", value); \
			*name = NULL;                                    \
			return STATUS_ERR;                               \
		}                                                        \
                                                                         \
		/* See "Unindexed policydbs" above. */                   \
		if (POLICYDB_SYM_UNINDEXED(&p->p, nprim_field,           \
					   val_to_name_field)) {         \
			ERR(handle,                                      \
			    "policy " desc " name index is not built");  \
			*name = NULL;                                    \
			return STATUS_ERR;                               \
		}                                                        \
                                                                         \
		*name = p->p.val_to_name_field[value - 1];               \
		return STATUS_SUCCESS;                                   \
	}

/* Process-global active SID table (services.c); used by sid_table wrappers. */
sidtab_t *sepol_get_sidtab(void);

/*
 * Reinstall the library's built-in default SID table as the process-global
 * one. Used by sepol_sid_table_free() to preserve the invariant that the
 * global sidtab is never NULL, which the rest of services.c relies on.
 */
void sepol_reset_sidtab(void);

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
