/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * service.c		Port to service name resolution
 */

#include <netdb.h>
#include <stdlib.h>
#include <string.h>

#include "ss.h"
#include "rt_names.h"

#if HAVE_RPC
#include <rpc/rpc.h>
#include <rpc/xdr.h>
#endif

const char *TCP_PROTO = "tcp";
const char *UDP_PROTO = "udp";
#ifdef HAVE_RPC
static const char *TCP6_PROTO = "tcp6";
static const char *UDP6_PROTO = "udp6";
static const char *SCTP_PROTO = "sctp";
#endif
const char *RAW_PROTO = "raw";
const char *dg_proto;
#define ephemeral_ports_open()	generic_proc_open("PROC_IP_LOCAL_PORT_RANGE", \
					"sys/net/ipv4/ip_local_port_range")

struct scache {
	struct scache *next;
	int port;
	char *name;
	const char *proto;
};

static struct scache *rlist;

#ifdef HAVE_RPC
static CLIENT *rpc_client_create(rpcprog_t prog, rpcvers_t vers)
{
	struct netbuf nbuf;
	struct sockaddr_un saddr;
	int sock;

	memset(&saddr, 0, sizeof(saddr));
	sock = socket(AF_LOCAL, SOCK_STREAM, 0);
	if (sock < 0)
		return NULL;

	saddr.sun_family = AF_LOCAL;
	strcpy(saddr.sun_path, _PATH_RPCBINDSOCK);
	nbuf.len = SUN_LEN(&saddr);
	nbuf.maxlen = sizeof(struct sockaddr_un);
	nbuf.buf = &saddr;

	return clnt_vc_create(sock, &nbuf, prog, vers, 0, 0);
}

void init_service_resolver(void)
{
	struct rpcblist *rhead = NULL;
	struct timeval timeout;
	struct rpcent *rpc;
	enum clnt_stat res;
	CLIENT *client;

	timeout.tv_sec = 5;
	timeout.tv_usec = 0;

	client = rpc_client_create(PMAPPROG, RPCBVERS4);
	if (!client)
		return;

	res = clnt_call(client, RPCBPROC_DUMP, (xdrproc_t)xdr_void, NULL,
			(xdrproc_t)xdr_rpcblist_ptr, (char *)&rhead,
			timeout);
	if (res != RPC_SUCCESS)
		return;

	for (; rhead; rhead = rhead->rpcb_next) {
		const char *proto;
		char prog[128];
		struct scache *c;
		int hport, lport;

		if (sscanf(rhead->rpcb_map.r_addr, "::.%d.%d",
			   &hport, &lport) != 2 &&
		    sscanf(rhead->rpcb_map.r_addr, "0.0.0.0.%d.%d",
			   &hport, &lport) != 2)
			continue;

		if (strcmp(rhead->rpcb_map.r_netid, TCP_PROTO) == 0 ||
		    strcmp(rhead->rpcb_map.r_netid, TCP6_PROTO) == 0)
			proto = TCP_PROTO;
		else if (strcmp(rhead->rpcb_map.r_netid, UDP_PROTO) == 0 ||
			 strcmp(rhead->rpcb_map.r_netid, UDP6_PROTO) == 0)
			proto = UDP_PROTO;
		else if (strcmp(rhead->rpcb_map.r_netid, SCTP_PROTO) == 0)
			proto = SCTP_PROTO;
		else
			continue;

		rpc = getrpcbynumber(rhead->rpcb_map.r_prog);
		if (rpc)
			snprintf(prog, sizeof(prog), "rpc.%s", rpc->r_name);
		else
			snprintf(prog, sizeof(prog), "rpc.%lu",
				 (unsigned long)rhead->rpcb_map.r_prog);

		c = malloc(sizeof(*c));
		if (!c)
			continue;

		c->port = hport << 8 | lport;
		c->proto = proto;
		c->name = strdup(prog);
		if (!c->name) {
			free(c);
			continue;
		}

		c->next = rlist;
		rlist = c;
	}
}
#endif

/* Even do not try default linux ephemeral port ranges:
 * default /etc/services contains so much of useless crap
 * wouldbe "allocated" to this area that resolution
 * is really harmful. I shrug each time when seeing
 * "socks" or "cfinger" in dumps.
 */
int is_ephemeral(int port)
{
	static int min = 0, max;

	if (!min) {
		FILE *f = ephemeral_ports_open();

		if (!f || fscanf(f, "%d %d", &min, &max) < 2) {
			min = 1024;
			max = 4999;
		}
		if (f)
			fclose(f);
	}
	return port >= min && port <= max;
}


static const char *__resolve_service(int port)
{
	struct scache *c;

	for (c = rlist; c; c = c->next) {
		if (c->port == port && c->proto == dg_proto)
			return c->name;
	}

	if (!is_ephemeral(port)) {
		static int notfirst;
		struct servent *se;

		if (!notfirst) {
			setservent(1);
			notfirst = 1;
		}
		se = getservbyport(htons(port), dg_proto);
		if (se)
			return se->s_name;
	}

	return NULL;
}

#define SCACHE_BUCKETS 1024
static struct scache *cache_htab[SCACHE_BUCKETS];

const char *resolve_service(int port)
{
	static char buf[128];
	struct scache *c;
	const char *res;
	int hash;

	if (port == 0) {
		buf[0] = '*';
		buf[1] = 0;
		return buf;
	}

	if (numeric)
		goto do_numeric;

	if (dg_proto == RAW_PROTO)
		return inet_proto_n2a(port, buf, sizeof(buf));


	hash = (port^(((unsigned long)dg_proto)>>2)) % SCACHE_BUCKETS;

	for (c = cache_htab[hash]; c; c = c->next) {
		if (c->port == port && c->proto == dg_proto)
			goto do_cache;
	}

	c = malloc(sizeof(*c));
	if (!c)
		goto do_numeric;
	res = __resolve_service(port);
	c->port = port;
	c->name = res ? strdup(res) : NULL;
	c->proto = dg_proto;
	c->next = cache_htab[hash];
	cache_htab[hash] = c;

do_cache:
	if (c->name)
		return c->name;

do_numeric:
	sprintf(buf, "%u", port);
	return buf;
}

/* Port of an rpc service by name: 0 if unknown, -1 if ambiguous */
int rpc_service_port(const char *name, bool udp, bool tcp)
{
	struct scache *s;
	int port = 0;

	for (s = rlist; s; s = s->next) {
		if (!((s->proto == UDP_PROTO && udp) ||
		      (s->proto == TCP_PROTO && tcp)))
			continue;

		if (s->name && strcmp(s->name, name) == 0) {
			if (port > 0 && port != s->port)
				return -1;
			port = s->port;
		}
	}

	return port;
}
