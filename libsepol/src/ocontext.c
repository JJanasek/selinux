#include <sepol/ocontext.h>

#include <sepol/policydb/context.h>
#include <sepol/policydb/policydb.h>
#include <stddef.h>
#include <stdlib.h>

#include "context.h"
#include "debug.h"
#include "initial_sids.h"

/*
 * Define the context accessor of an ocontext iterator: it converts
 * context[CTX_IDX] of the most recently yielded node (iter->last) into
 * a caller-owned sepol_context_t. netifcon has a second, message
 * context at index 1.
 */
#define DEFINE_OCON_CONTEXT_GETTER(FN, ITER_TYPE, CTX_IDX)                    \
	int FN(sepol_handle_t *handle, const ITER_TYPE *iter,                 \
	       sepol_context_t **ctx)                                         \
	{                                                                     \
		if (!ctx)                                                     \
			return STATUS_ERR;                                    \
		*ctx = NULL;                                                  \
		if (!iter || !iter->last) {                                   \
			ERR(handle, "iterator has no current item");          \
			return STATUS_ERR;                                    \
		}                                                             \
		return context_to_record(handle, iter->policydb,              \
					 &iter->last->context[CTX_IDX], ctx); \
	}

static size_t ocon_list_count(const ocontext_t *c)
{
	size_t n = 0;
	while (c) {
		n++;
		c = c->next;
	}
	return n;
}

static size_t genfscon_list_count(const genfs_t *g)
{
	size_t n = 0;
	for (; g; g = g->next) {
		for (const ocontext_t *c = g->head; c; c = c->next)
			n++;
	}
	return n;
}

/* ---- Initial SID iterator ---- */

struct sepol_isid_iter {
	const policydb_t *policydb;
	const ocontext_t *cur;
	const ocontext_t *last;
	int target_platform;
	size_t count;
};

int sepol_isid_iter_create(sepol_handle_t *handle, const sepol_policydb_t *p,
			   sepol_isid_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_isid_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	tmp->cur = p->p.ocontexts[OCON_ISID];
	tmp->last = NULL;
	tmp->policydb = &p->p;
	tmp->target_platform = p->p.target_platform;

	tmp->count = ocon_list_count(tmp->cur);
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_isid_iter_destroy(sepol_isid_iter_t *iter)
{
	free(iter);
}

size_t sepol_isid_iter_get_count(const sepol_isid_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_isid_iter_next(sepol_handle_t *handle __attribute__((unused)),
			 sepol_isid_iter_t *iter, uint32_t *sid, int *has_next)
{
	if (!iter || !sid || !has_next)
		return STATUS_ERR;

	if (!iter->cur) {
		iter->last = NULL;
		*sid = 0;
		*has_next = 0;
		return STATUS_SUCCESS;
	}

	iter->last = iter->cur;
	*sid = iter->cur->sid[0];
	*has_next = 1;
	iter->cur = iter->cur->next;

	return STATUS_SUCCESS;
}

DEFINE_OCON_CONTEXT_GETTER(sepol_isid_iter_get_context, sepol_isid_iter_t, 0)

const char *sepol_isid_iter_get_name(const sepol_isid_iter_t *iter)
{
	uint32_t sid;

	if (!iter || !iter->last)
		return NULL;

	sid = iter->last->sid[0];

	if (iter->target_platform == SEPOL_TARGET_XEN) {
		if (sid < XEN_SID_SZ)
			return xen_sid_to_str[sid];
		return NULL;
	}

	if (sid < SELINUX_SID_SZ)
		return selinux_sid_to_str[sid];
	return NULL;
}

/* ---- fs_use iterator ---- */

struct sepol_fsuse_iter {
	const policydb_t *policydb;
	const ocontext_t *cur;
	const ocontext_t *last;
	size_t count;
};

int sepol_fsuse_iter_create(sepol_handle_t *handle, const sepol_policydb_t *p,
			    sepol_fsuse_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	if (p->p.target_platform == SEPOL_TARGET_XEN) {
		ERR(handle, "fsuse requires a SELinux policy");
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_fsuse_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	tmp->cur = p->p.ocontexts[OCON_FSUSE];
	tmp->last = NULL;
	tmp->policydb = &p->p;

	tmp->count = ocon_list_count(tmp->cur);
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_fsuse_iter_destroy(sepol_fsuse_iter_t *iter)
{
	free(iter);
}

size_t sepol_fsuse_iter_get_count(const sepol_fsuse_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_fsuse_iter_next(sepol_handle_t *handle __attribute__((unused)),
			  sepol_fsuse_iter_t *iter, const char **name,
			  uint32_t *behavior, int *has_next)
{
	if (!iter || !name || !behavior || !has_next)
		return STATUS_ERR;

	*has_next = 0;

	if (!iter->cur) {
		iter->last = NULL;
		*name = NULL;
		*behavior = 0;
		return STATUS_SUCCESS;
	}

	iter->last = iter->cur;
	*name = iter->cur->u.name;
	*behavior = iter->cur->v.behavior;
	iter->cur = iter->cur->next;

	*has_next = 1;
	return STATUS_SUCCESS;
}

DEFINE_OCON_CONTEXT_GETTER(sepol_fsuse_iter_get_context, sepol_fsuse_iter_t, 0)

/* ---- genfscon iterator ---- */

struct sepol_genfscon_iter {
	const policydb_t *policydb;
	const genfs_t *cur_genfs;
	const ocontext_t *cur_ocon;
	const ocontext_t *last;
	size_t count;
};

int sepol_genfscon_iter_create(sepol_handle_t *handle,
			       const sepol_policydb_t *p,
			       sepol_genfscon_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_genfscon_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	/*
	 * No Xen rejection here, unlike the other SELinux-only families in
	 * this file: those index ocontexts[] at a slot Xen reuses for a
	 * different union member, so reading it on a Xen policy would
	 * misinterpret the data. genfscon lives in its own p->genfs list,
	 * which a Xen policy simply never populates, so the natural result
	 * is an empty iterator rather than a misread one.
	 */
	tmp->cur_genfs = p->p.genfs;
	while (tmp->cur_genfs && !tmp->cur_genfs->head)
		tmp->cur_genfs = tmp->cur_genfs->next;
	tmp->cur_ocon = tmp->cur_genfs ? tmp->cur_genfs->head : NULL;
	tmp->last = NULL;
	tmp->policydb = &p->p;

	tmp->count = genfscon_list_count(p->p.genfs);
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_genfscon_iter_destroy(sepol_genfscon_iter_t *iter)
{
	free(iter);
}

size_t sepol_genfscon_iter_get_count(const sepol_genfscon_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_genfscon_iter_next(sepol_handle_t *handle __attribute__((unused)),
			     sepol_genfscon_iter_t *iter, const char **fstype,
			     const char **path, uint32_t *sclass, int *has_next)
{
	if (!iter || !fstype || !path || !sclass || !has_next)
		return STATUS_ERR;

	*has_next = 0;

	if (!iter->cur_ocon) {
		iter->last = NULL;
		*fstype = NULL;
		*path = NULL;
		*sclass = 0;
		return STATUS_SUCCESS;
	}

	iter->last = iter->cur_ocon;
	*fstype = iter->cur_genfs->fstype;
	*path = iter->cur_ocon->u.name;
	*sclass = iter->cur_ocon->v.sclass;

	iter->cur_ocon = iter->cur_ocon->next;
	if (!iter->cur_ocon) {
		iter->cur_genfs = iter->cur_genfs->next;
		while (iter->cur_genfs && !iter->cur_genfs->head)
			iter->cur_genfs = iter->cur_genfs->next;
		if (iter->cur_genfs)
			iter->cur_ocon = iter->cur_genfs->head;
	}

	*has_next = 1;
	return STATUS_SUCCESS;
}

DEFINE_OCON_CONTEXT_GETTER(sepol_genfscon_iter_get_context,
			   sepol_genfscon_iter_t, 0)

/* ---- Xen pirqcon iterator ---- */

struct sepol_pirqcon_iter {
	const policydb_t *policydb;
	const ocontext_t *cur;
	const ocontext_t *last;
	size_t count;
};

int sepol_pirqcon_iter_create(sepol_handle_t *handle, const sepol_policydb_t *p,
			      sepol_pirqcon_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	if (p->p.target_platform != SEPOL_TARGET_XEN) {
		ERR(handle, "pirqcon requires a Xen policy");
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_pirqcon_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	tmp->cur = p->p.ocontexts[OCON_XEN_PIRQ];
	tmp->last = NULL;
	tmp->policydb = &p->p;

	tmp->count = ocon_list_count(tmp->cur);
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_pirqcon_iter_destroy(sepol_pirqcon_iter_t *iter)
{
	free(iter);
}

size_t sepol_pirqcon_iter_get_count(const sepol_pirqcon_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_pirqcon_iter_next(sepol_handle_t *handle __attribute__((unused)),
			    sepol_pirqcon_iter_t *iter, uint32_t *irq,
			    int *has_next)
{
	if (!iter || !irq || !has_next)
		return STATUS_ERR;

	if (!iter->cur) {
		iter->last = NULL;
		*irq = 0;
		*has_next = 0;
		return STATUS_SUCCESS;
	}

	iter->last = iter->cur;
	*irq = iter->cur->u.pirq;
	iter->cur = iter->cur->next;
	*has_next = 1;

	return STATUS_SUCCESS;
}

DEFINE_OCON_CONTEXT_GETTER(sepol_pirqcon_iter_get_context, sepol_pirqcon_iter_t,
			   0)

/* ---- Xen iomemcon iterator ---- */

struct sepol_iomemcon_iter {
	const policydb_t *policydb;
	const ocontext_t *cur;
	const ocontext_t *last;
	size_t count;
};

int sepol_iomemcon_iter_create(sepol_handle_t *handle,
			       const sepol_policydb_t *p,
			       sepol_iomemcon_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	if (p->p.target_platform != SEPOL_TARGET_XEN) {
		ERR(handle, "iomemcon requires a Xen policy");
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_iomemcon_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	tmp->cur = p->p.ocontexts[OCON_XEN_IOMEM];
	tmp->last = NULL;
	tmp->policydb = &p->p;

	tmp->count = ocon_list_count(tmp->cur);
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_iomemcon_iter_destroy(sepol_iomemcon_iter_t *iter)
{
	free(iter);
}

size_t sepol_iomemcon_iter_get_count(const sepol_iomemcon_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_iomemcon_iter_next(sepol_handle_t *handle __attribute__((unused)),
			     sepol_iomemcon_iter_t *iter, uint64_t *low_iomem,
			     uint64_t *high_iomem, int *has_next)
{
	if (!iter || !low_iomem || !high_iomem || !has_next)
		return STATUS_ERR;

	if (!iter->cur) {
		iter->last = NULL;
		*low_iomem = 0;
		*high_iomem = 0;
		*has_next = 0;
		return STATUS_SUCCESS;
	}

	iter->last = iter->cur;
	*low_iomem = iter->cur->u.iomem.low_iomem;
	*high_iomem = iter->cur->u.iomem.high_iomem;
	iter->cur = iter->cur->next;
	*has_next = 1;

	return STATUS_SUCCESS;
}

DEFINE_OCON_CONTEXT_GETTER(sepol_iomemcon_iter_get_context,
			   sepol_iomemcon_iter_t, 0)

/* ---- Xen ioportcon iterator ---- */

struct sepol_ioportcon_iter {
	const policydb_t *policydb;
	const ocontext_t *cur;
	const ocontext_t *last;
	size_t count;
};

int sepol_ioportcon_iter_create(sepol_handle_t *handle,
				const sepol_policydb_t *p,
				sepol_ioportcon_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	if (p->p.target_platform != SEPOL_TARGET_XEN) {
		ERR(handle, "ioportcon requires a Xen policy");
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_ioportcon_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	tmp->cur = p->p.ocontexts[OCON_XEN_IOPORT];
	tmp->last = NULL;
	tmp->policydb = &p->p;

	tmp->count = ocon_list_count(tmp->cur);
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_ioportcon_iter_destroy(sepol_ioportcon_iter_t *iter)
{
	free(iter);
}

size_t sepol_ioportcon_iter_get_count(const sepol_ioportcon_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_ioportcon_iter_next(sepol_handle_t *handle __attribute__((unused)),
			      sepol_ioportcon_iter_t *iter,
			      uint32_t *low_ioport, uint32_t *high_ioport,
			      int *has_next)
{
	if (!iter || !low_ioport || !high_ioport || !has_next)
		return STATUS_ERR;

	if (!iter->cur) {
		iter->last = NULL;
		*low_ioport = 0;
		*high_ioport = 0;
		*has_next = 0;
		return STATUS_SUCCESS;
	}

	iter->last = iter->cur;
	*low_ioport = iter->cur->u.ioport.low_ioport;
	*high_ioport = iter->cur->u.ioport.high_ioport;
	iter->cur = iter->cur->next;
	*has_next = 1;

	return STATUS_SUCCESS;
}

DEFINE_OCON_CONTEXT_GETTER(sepol_ioportcon_iter_get_context,
			   sepol_ioportcon_iter_t, 0)

/* ---- Xen pcidevicecon iterator ---- */

struct sepol_pcidevicecon_iter {
	const policydb_t *policydb;
	const ocontext_t *cur;
	const ocontext_t *last;
	size_t count;
};

int sepol_pcidevicecon_iter_create(sepol_handle_t *handle,
				   const sepol_policydb_t *p,
				   sepol_pcidevicecon_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	if (p->p.target_platform != SEPOL_TARGET_XEN) {
		ERR(handle, "pcidevicecon requires a Xen policy");
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_pcidevicecon_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	tmp->cur = p->p.ocontexts[OCON_XEN_PCIDEVICE];
	tmp->last = NULL;
	tmp->policydb = &p->p;

	tmp->count = ocon_list_count(tmp->cur);
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_pcidevicecon_iter_destroy(sepol_pcidevicecon_iter_t *iter)
{
	free(iter);
}

size_t sepol_pcidevicecon_iter_get_count(const sepol_pcidevicecon_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_pcidevicecon_iter_next(sepol_handle_t *handle __attribute__((unused)),
				 sepol_pcidevicecon_iter_t *iter,
				 uint32_t *device, int *has_next)
{
	if (!iter || !device || !has_next)
		return STATUS_ERR;

	if (!iter->cur) {
		iter->last = NULL;
		*device = 0;
		*has_next = 0;
		return STATUS_SUCCESS;
	}

	iter->last = iter->cur;
	*device = iter->cur->u.device;
	iter->cur = iter->cur->next;
	*has_next = 1;

	return STATUS_SUCCESS;
}

DEFINE_OCON_CONTEXT_GETTER(sepol_pcidevicecon_iter_get_context,
			   sepol_pcidevicecon_iter_t, 0)

/* ---- Xen devicetreecon iterator ---- */

struct sepol_devicetreecon_iter {
	const policydb_t *policydb;
	const ocontext_t *cur;
	const ocontext_t *last;
	size_t count;
};

int sepol_devicetreecon_iter_create(sepol_handle_t *handle,
				    const sepol_policydb_t *p,
				    sepol_devicetreecon_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	if (p->p.target_platform != SEPOL_TARGET_XEN) {
		ERR(handle, "devicetreecon requires a Xen policy");
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_devicetreecon_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	tmp->cur = p->p.ocontexts[OCON_XEN_DEVICETREE];
	tmp->last = NULL;
	tmp->policydb = &p->p;

	tmp->count = ocon_list_count(tmp->cur);
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_devicetreecon_iter_destroy(sepol_devicetreecon_iter_t *iter)
{
	free(iter);
}

size_t
sepol_devicetreecon_iter_get_count(const sepol_devicetreecon_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_devicetreecon_iter_next(sepol_handle_t *handle
				  __attribute__((unused)),
				  sepol_devicetreecon_iter_t *iter,
				  const char **path, int *has_next)
{
	if (!iter || !path || !has_next)
		return STATUS_ERR;

	*has_next = 0;

	if (!iter->cur) {
		iter->last = NULL;
		*path = NULL;
		return STATUS_SUCCESS;
	}

	iter->last = iter->cur;
	*path = iter->cur->u.name;
	iter->cur = iter->cur->next;

	*has_next = 1;
	return STATUS_SUCCESS;
}

DEFINE_OCON_CONTEXT_GETTER(sepol_devicetreecon_iter_get_context,
			   sepol_devicetreecon_iter_t, 0)

/* ---- portcon iterator ---- */

struct sepol_portcon_iter {
	const policydb_t *policydb;
	const ocontext_t *cur;
	const ocontext_t *last;
	size_t count;
};

int sepol_portcon_iter_create(sepol_handle_t *handle, const sepol_policydb_t *p,
			      sepol_portcon_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	if (p->p.target_platform == SEPOL_TARGET_XEN) {
		ERR(handle, "portcon requires a SELinux policy");
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_portcon_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	tmp->cur = p->p.ocontexts[OCON_PORT];
	tmp->last = NULL;
	tmp->policydb = &p->p;

	tmp->count = ocon_list_count(tmp->cur);
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_portcon_iter_destroy(sepol_portcon_iter_t *iter)
{
	free(iter);
}

size_t sepol_portcon_iter_get_count(const sepol_portcon_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_portcon_iter_next(sepol_handle_t *handle __attribute__((unused)),
			    sepol_portcon_iter_t *iter, uint8_t *protocol,
			    uint16_t *low_port, uint16_t *high_port,
			    int *has_next)
{
	if (!iter || !protocol || !low_port || !high_port || !has_next)
		return STATUS_ERR;

	if (!iter->cur) {
		iter->last = NULL;
		*protocol = 0;
		*low_port = 0;
		*high_port = 0;
		*has_next = 0;
		return STATUS_SUCCESS;
	}

	iter->last = iter->cur;
	*protocol = iter->cur->u.port.protocol;
	*low_port = iter->cur->u.port.low_port;
	*high_port = iter->cur->u.port.high_port;
	iter->cur = iter->cur->next;
	*has_next = 1;

	return STATUS_SUCCESS;
}

DEFINE_OCON_CONTEXT_GETTER(sepol_portcon_iter_get_context, sepol_portcon_iter_t,
			   0)

/* ---- netifcon iterator ---- */

struct sepol_netifcon_iter {
	const policydb_t *policydb;
	const ocontext_t *cur;
	const ocontext_t *last;
	size_t count;
};

int sepol_netifcon_iter_create(sepol_handle_t *handle,
			       const sepol_policydb_t *p,
			       sepol_netifcon_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	if (p->p.target_platform == SEPOL_TARGET_XEN) {
		ERR(handle, "netifcon requires a SELinux policy");
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_netifcon_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	tmp->cur = p->p.ocontexts[OCON_NETIF];
	tmp->last = NULL;
	tmp->policydb = &p->p;

	tmp->count = ocon_list_count(tmp->cur);
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_netifcon_iter_destroy(sepol_netifcon_iter_t *iter)
{
	free(iter);
}

size_t sepol_netifcon_iter_get_count(const sepol_netifcon_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_netifcon_iter_next(sepol_handle_t *handle __attribute__((unused)),
			     sepol_netifcon_iter_t *iter, const char **name,
			     int *has_next)
{
	if (!iter || !name || !has_next)
		return STATUS_ERR;

	*has_next = 0;

	if (!iter->cur) {
		iter->last = NULL;
		*name = NULL;
		return STATUS_SUCCESS;
	}

	iter->last = iter->cur;
	*name = iter->cur->u.name;
	iter->cur = iter->cur->next;

	*has_next = 1;
	return STATUS_SUCCESS;
}

DEFINE_OCON_CONTEXT_GETTER(sepol_netifcon_iter_get_context,
			   sepol_netifcon_iter_t, 0)
DEFINE_OCON_CONTEXT_GETTER(sepol_netifcon_iter_get_msg_context,
			   sepol_netifcon_iter_t, 1)

/* ---- nodecon IPv4 iterator ---- */

struct sepol_nodecon_iter {
	const policydb_t *policydb;
	const ocontext_t *cur;
	const ocontext_t *last;
	size_t count;
};

int sepol_nodecon_iter_create(sepol_handle_t *handle, const sepol_policydb_t *p,
			      sepol_nodecon_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	if (p->p.target_platform == SEPOL_TARGET_XEN) {
		ERR(handle, "nodecon requires a SELinux policy");
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_nodecon_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	tmp->cur = p->p.ocontexts[OCON_NODE];
	tmp->last = NULL;
	tmp->policydb = &p->p;

	tmp->count = ocon_list_count(tmp->cur);
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_nodecon_iter_destroy(sepol_nodecon_iter_t *iter)
{
	free(iter);
}

size_t sepol_nodecon_iter_get_count(const sepol_nodecon_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_nodecon_iter_next(sepol_handle_t *handle __attribute__((unused)),
			    sepol_nodecon_iter_t *iter, uint32_t *addr,
			    uint32_t *mask, int *has_next)
{
	if (!iter || !addr || !mask || !has_next)
		return STATUS_ERR;

	if (!iter->cur) {
		iter->last = NULL;
		*addr = 0;
		*mask = 0;
		*has_next = 0;
		return STATUS_SUCCESS;
	}

	iter->last = iter->cur;
	*addr = iter->cur->u.node.addr;
	*mask = iter->cur->u.node.mask;
	iter->cur = iter->cur->next;
	*has_next = 1;

	return STATUS_SUCCESS;
}

DEFINE_OCON_CONTEXT_GETTER(sepol_nodecon_iter_get_context, sepol_nodecon_iter_t,
			   0)

/* ---- nodecon6 IPv6 iterator ---- */

struct sepol_nodecon6_iter {
	const policydb_t *policydb;
	const ocontext_t *cur;
	const ocontext_t *last;
	size_t count;
};

int sepol_nodecon6_iter_create(sepol_handle_t *handle,
			       const sepol_policydb_t *p,
			       sepol_nodecon6_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	if (p->p.target_platform == SEPOL_TARGET_XEN) {
		ERR(handle, "nodecon6 requires a SELinux policy");
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_nodecon6_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	tmp->cur = p->p.ocontexts[OCON_NODE6];
	tmp->last = NULL;
	tmp->policydb = &p->p;

	tmp->count = ocon_list_count(tmp->cur);
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_nodecon6_iter_destroy(sepol_nodecon6_iter_t *iter)
{
	free(iter);
}

size_t sepol_nodecon6_iter_get_count(const sepol_nodecon6_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_nodecon6_iter_next(sepol_handle_t *handle __attribute__((unused)),
			     sepol_nodecon6_iter_t *iter, const uint32_t **addr,
			     const uint32_t **mask, int *has_next)
{
	if (!iter || !addr || !mask || !has_next)
		return STATUS_ERR;

	*has_next = 0;

	if (!iter->cur) {
		iter->last = NULL;
		*addr = NULL;
		*mask = NULL;
		return STATUS_SUCCESS;
	}

	iter->last = iter->cur;
	*addr = iter->cur->u.node6.addr;
	*mask = iter->cur->u.node6.mask;
	iter->cur = iter->cur->next;

	*has_next = 1;
	return STATUS_SUCCESS;
}

DEFINE_OCON_CONTEXT_GETTER(sepol_nodecon6_iter_get_context,
			   sepol_nodecon6_iter_t, 0)

/* ---- ibpkeycon iterator ---- */

struct sepol_ibpkeycon_iter {
	const policydb_t *policydb;
	const ocontext_t *cur;
	const ocontext_t *last;
	size_t count;
};

int sepol_ibpkeycon_iter_create(sepol_handle_t *handle,
				const sepol_policydb_t *p,
				sepol_ibpkeycon_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	if (p->p.target_platform == SEPOL_TARGET_XEN) {
		ERR(handle, "ibpkeycon requires a SELinux policy");
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_ibpkeycon_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	tmp->cur = p->p.ocontexts[OCON_IBPKEY];
	tmp->last = NULL;
	tmp->policydb = &p->p;

	tmp->count = ocon_list_count(tmp->cur);
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_ibpkeycon_iter_destroy(sepol_ibpkeycon_iter_t *iter)
{
	free(iter);
}

size_t sepol_ibpkeycon_iter_get_count(const sepol_ibpkeycon_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_ibpkeycon_iter_next(sepol_handle_t *handle __attribute__((unused)),
			      sepol_ibpkeycon_iter_t *iter,
			      uint64_t *subnet_prefix, uint16_t *low_pkey,
			      uint16_t *high_pkey, int *has_next)
{
	if (!iter || !subnet_prefix || !low_pkey || !high_pkey || !has_next)
		return STATUS_ERR;

	if (!iter->cur) {
		iter->last = NULL;
		*subnet_prefix = 0;
		*low_pkey = 0;
		*high_pkey = 0;
		*has_next = 0;
		return STATUS_SUCCESS;
	}

	iter->last = iter->cur;
	*subnet_prefix = iter->cur->u.ibpkey.subnet_prefix;
	*low_pkey = iter->cur->u.ibpkey.low_pkey;
	*high_pkey = iter->cur->u.ibpkey.high_pkey;
	iter->cur = iter->cur->next;
	*has_next = 1;

	return STATUS_SUCCESS;
}

DEFINE_OCON_CONTEXT_GETTER(sepol_ibpkeycon_iter_get_context,
			   sepol_ibpkeycon_iter_t, 0)

/* ---- ibendportcon iterator ---- */

struct sepol_ibendportcon_iter {
	const policydb_t *policydb;
	const ocontext_t *cur;
	const ocontext_t *last;
	size_t count;
};

int sepol_ibendportcon_iter_create(sepol_handle_t *handle,
				   const sepol_policydb_t *p,
				   sepol_ibendportcon_iter_t **iter)
{
	if (!iter)
		return STATUS_ERR;
	if (!p) {
		*iter = NULL;
		return STATUS_ERR;
	}

	if (p->p.target_platform == SEPOL_TARGET_XEN) {
		ERR(handle, "ibendportcon requires a SELinux policy");
		*iter = NULL;
		return STATUS_ERR;
	}

	sepol_ibendportcon_iter_t *tmp = malloc(sizeof(*tmp));
	if (!tmp) {
		ERR(handle, "out of memory");
		*iter = NULL;
		return STATUS_ERR;
	}

	tmp->cur = p->p.ocontexts[OCON_IBENDPORT];
	tmp->last = NULL;
	tmp->policydb = &p->p;

	tmp->count = ocon_list_count(tmp->cur);
	*iter = tmp;
	return STATUS_SUCCESS;
}

void sepol_ibendportcon_iter_destroy(sepol_ibendportcon_iter_t *iter)
{
	free(iter);
}

size_t sepol_ibendportcon_iter_get_count(const sepol_ibendportcon_iter_t *iter)
{
	if (!iter)
		return 0;
	return iter->count;
}

int sepol_ibendportcon_iter_next(sepol_handle_t *handle __attribute__((unused)),
				 sepol_ibendportcon_iter_t *iter,
				 const char **dev_name, uint8_t *port,
				 int *has_next)
{
	if (!iter || !dev_name || !port || !has_next)
		return STATUS_ERR;

	*has_next = 0;

	if (!iter->cur) {
		iter->last = NULL;
		*dev_name = NULL;
		*port = 0;
		return STATUS_SUCCESS;
	}

	iter->last = iter->cur;
	*dev_name = iter->cur->u.ibendport.dev_name;
	*port = iter->cur->u.ibendport.port;
	iter->cur = iter->cur->next;

	*has_next = 1;
	return STATUS_SUCCESS;
}

DEFINE_OCON_CONTEXT_GETTER(sepol_ibendportcon_iter_get_context,
			   sepol_ibendportcon_iter_t, 0)
