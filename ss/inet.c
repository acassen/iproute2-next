/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * inet.c		IPv4 and IPv6 sockets
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <linux/tcp.h>

#include "ss.h"
#include "cg_map.h"

static void inet_addr_print(const inet_prefix *a, int port,
			    unsigned int ifindex, bool v6only)
{
	char buf[1024];
	const char *ap = buf;
	const char *ifname = NULL;

	if (a->family == AF_INET) {
		ap = format_host(AF_INET, 4, a->data);
	} else {
		if (!v6only &&
		    !memcmp(a->data, &in6addr_any, sizeof(in6addr_any))) {
			buf[0] = '*';
			buf[1] = 0;
		} else {
			ap = format_host(a->family, 16, a->data);

			/* Numeric IPv6 addresses should be bracketed */
			if (strchr(ap, ':')) {
				snprintf(buf, sizeof(buf),
					 "[%s]", ap);
				ap = buf;
			}
		}
	}

	if (ifindex)
		ifname = ll_index_to_name(ifindex);

	sock_addr_print(ap, ":", resolve_service(port), ifname);
}

static void inet_stats_print(struct sockstat *s, bool v6only)
{
	sock_state_print(s);

	inet_addr_print(&s->local, s->lport, s->iface, v6only);
	inet_addr_print(&s->remote, s->rport, 0, v6only);

	proc_ctx_print(s);
}

static void parse_diag_msg(struct nlmsghdr *nlh, struct sockstat *s)
{
	struct rtattr *tb[INET_DIAG_MAX+1];
	struct inet_diag_msg *r = NLMSG_DATA(nlh);

	parse_rtattr(tb, INET_DIAG_MAX, (struct rtattr *)(r+1),
		     nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*r)));

	s->state	= r->idiag_state;
	s->local.family	= s->remote.family = r->idiag_family;
	s->lport	= ntohs(r->id.idiag_sport);
	s->rport	= ntohs(r->id.idiag_dport);
	s->wq		= r->idiag_wqueue;
	s->rq		= r->idiag_rqueue;
	s->ino		= r->idiag_inode;
	s->uid		= r->idiag_uid;
	s->iface	= r->id.idiag_if;
	s->sk		= cookie_sk_get(&r->id.idiag_cookie[0]);

	s->mark = 0;
	if (tb[INET_DIAG_MARK])
		s->mark = rta_getattr_u32(tb[INET_DIAG_MARK]);
	s->cgroup_id = 0;
	if (tb[INET_DIAG_CGROUP_ID])
		s->cgroup_id = rta_getattr_u64(tb[INET_DIAG_CGROUP_ID]);
	if (tb[INET_DIAG_PROTOCOL])
		s->raw_prot = rta_getattr_u8(tb[INET_DIAG_PROTOCOL]);
	else
		s->raw_prot = 0;

	if (s->local.family == AF_INET)
		s->local.bytelen = s->remote.bytelen = 4;
	else
		s->local.bytelen = s->remote.bytelen = 16;

	memcpy(s->local.data, r->id.idiag_src, s->local.bytelen);
	memcpy(s->remote.data, r->id.idiag_dst, s->local.bytelen);
}

static int inet_show_sock(struct nlmsghdr *nlh,
			  struct sockstat *s)
{
	struct rtattr *tb[INET_DIAG_MAX+1];
	struct inet_diag_msg *r = NLMSG_DATA(nlh);
	unsigned char v6only = 0;

	parse_rtattr_flags(tb, INET_DIAG_MAX, (struct rtattr *)(r+1),
			   nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*r)),
			   NLA_F_NESTED);

	if (tb[INET_DIAG_PROTOCOL])
		s->type = rta_getattr_u8(tb[INET_DIAG_PROTOCOL]);

	if (s->local.family == AF_INET6 && tb[INET_DIAG_SKV6ONLY])
		v6only = rta_getattr_u8(tb[INET_DIAG_SKV6ONLY]);

	/* SCTP assocs share the inode number of their endpoint; only
	 * assocs carry INET_DIAG_PEERS, and only for those is the state
	 * an SCTP_STATE_* value.
	 */
	s->sctp_assoc = s->type == IPPROTO_SCTP && tb[INET_DIAG_PEERS];

	inet_stats_print(s, v6only);

	if (show_options) {
		struct tcpstat t = {};

		t.timer = r->idiag_timer;
		t.timeout = r->idiag_expires;
		t.retrans = r->idiag_retrans;
		if (s->type == IPPROTO_SCTP)
			sctp_timer_print(&t);
		else
			tcp_timer_print(&t);
	}

	if (show_details) {
		sock_details_print(s);
		if (s->local.family == AF_INET6 && tb[INET_DIAG_SKV6ONLY])
			out(" v6only:%u", v6only);

		if (tb[INET_DIAG_SHUTDOWN]) {
			unsigned char mask;

			mask = rta_getattr_u8(tb[INET_DIAG_SHUTDOWN]);
			out(" %c-%c",
			    mask & 1 ? '-' : '<', mask & 2 ? '-' : '>');
		}
	}

	if (show_tos) {
		if (tb[INET_DIAG_TOS])
			out(" tos:%#x", rta_getattr_u8(tb[INET_DIAG_TOS]));
		if (tb[INET_DIAG_TCLASS])
			out(" tclass:%#x", rta_getattr_u8(tb[INET_DIAG_TCLASS]));
		if (tb[INET_DIAG_CLASS_ID])
			out(" class_id:%#x", rta_getattr_u32(tb[INET_DIAG_CLASS_ID]));
	}

	if (show_cgroup) {
		if (tb[INET_DIAG_CGROUP_ID])
			out(" cgroup:%s", cg_id_to_path(rta_getattr_u64(tb[INET_DIAG_CGROUP_ID])));
	}

	if (show_inet_sockopt) {
		if (tb[INET_DIAG_SOCKOPT] && RTA_PAYLOAD(tb[INET_DIAG_SOCKOPT]) >=
		    sizeof(struct inet_diag_sockopt)) {
			const struct inet_diag_sockopt *sockopt =
					RTA_DATA(tb[INET_DIAG_SOCKOPT]);
			if (!oneline)
				out("\n\tinet-sockopt: (");
			else
				out(" inet-sockopt: (");
			if (sockopt->recverr)
				out(" recverr");
			if (sockopt->is_icsk)
				out(" is_icsk");
			if (sockopt->freebind)
				out(" freebind");
			if (sockopt->hdrincl)
				out(" hdrincl");
			if (sockopt->mc_loop)
				out(" mc_loop");
			if (sockopt->transparent)
				out(" transparent");
			if (sockopt->mc_all)
				out(" mc_all");
			if (sockopt->nodefrag)
				out(" nodefrag");
			if (sockopt->bind_address_no_port)
				out(" bind_addr_no_port");
			if (sockopt->recverr_rfc4884)
				out(" recverr_rfc4884");
			if (sockopt->defer_connect)
				out(" defer_connect");
			out(")");
		}
	}

	if (show_mem || (show_tcpinfo && s->type != IPPROTO_UDP)) {
		if (!oneline)
			out("\n\t");
		if (s->type == IPPROTO_SCTP)
			sctp_show_info(nlh, r, tb);
		else if (s->type == IPPROTO_MPTCP)
			mptcp_show_info(nlh, r, tb);
		else
			tcp_show_info(nlh, r, tb);
	}

	if (tb[INET_DIAG_SK_BPF_STORAGES])
		show_sk_bpf_storages(tb[INET_DIAG_SK_BPF_STORAGES]);

	return 0;
}

static int sockdiag_send(int family, int fd, int protocol, struct filter *f)
{
	struct sockaddr_nl nladdr = { .nl_family = AF_NETLINK };
	DIAG_REQUEST(req, struct inet_diag_req_v2 r);
	struct rtattr *bpf_rta = NULL;
	char    *bc = NULL;
	int	bclen;
	__u32	proto;
	struct msghdr msg;
	struct rtattr rta_bc;
	struct rtattr rta_proto;
	struct iovec iov[6];
	int iovlen = 1;

	memset(&req.r, 0, sizeof(req.r));
	req.r.sdiag_family = family;
	req.r.sdiag_protocol = protocol;
	req.r.idiag_states = f->states;
	if (show_mem) {
		req.r.idiag_ext |= (1<<(INET_DIAG_MEMINFO-1));
		req.r.idiag_ext |= (1<<(INET_DIAG_SKMEMINFO-1));
	}

	if (show_tcpinfo) {
		req.r.idiag_ext |= (1<<(INET_DIAG_INFO-1));
		req.r.idiag_ext |= (1<<(INET_DIAG_VEGASINFO-1));
		req.r.idiag_ext |= (1<<(INET_DIAG_CONG-1));
	}

	if (show_tos) {
		req.r.idiag_ext |= (1<<(INET_DIAG_TOS-1));
		req.r.idiag_ext |= (1<<(INET_DIAG_TCLASS-1));
	}

	iov[0] = (struct iovec){
		.iov_base = &req,
		.iov_len = sizeof(req)
	};
	if (f->f) {
		bclen = ssfilter_bytecompile(f->f, &bc);
		if (bclen) {
			rta_bc.rta_type = INET_DIAG_REQ_BYTECODE;
			rta_bc.rta_len = RTA_LENGTH(bclen);
			iov[1] = (struct iovec){ &rta_bc, sizeof(rta_bc) };
			iov[2] = (struct iovec){ bc, bclen };
			req.nlh.nlmsg_len += RTA_LENGTH(bclen);
			iovlen = 3;
		}
	}

	/* put extended protocol attribute, if required */
	if (protocol > 255) {
		rta_proto.rta_type = INET_DIAG_REQ_PROTOCOL;
		rta_proto.rta_len = RTA_LENGTH(sizeof(proto));
		proto = protocol;
		iov[iovlen] = (struct iovec){ &rta_proto, sizeof(rta_proto) };
		iov[iovlen + 1] = (struct iovec){ &proto, sizeof(proto) };
		req.nlh.nlmsg_len += RTA_LENGTH(sizeof(proto));
		iovlen += 2;
	}

	if (bpf_map_opts_is_enabled()) {
		bpf_rta = bpf_map_opts_alloc_rta();
		if (!bpf_rta) {
			fprintf(stderr,
				"ss: cannot alloc request for --bpf-map\n");
			return -1;
		}

		iov[iovlen++] = (struct iovec){ bpf_rta, bpf_rta->rta_len };
		req.nlh.nlmsg_len += bpf_rta->rta_len;
	}

	msg = (struct msghdr) {
		.msg_name = (void *)&nladdr,
		.msg_namelen = sizeof(nladdr),
		.msg_iov = iov,
		.msg_iovlen = iovlen,
	};

	if (sendmsg(fd, &msg, 0) < 0) {
		free(bpf_rta);
		return -1;
	}

	free(bpf_rta);

	return 0;
}

static int kill_inet_sock(struct nlmsghdr *h, void *arg, struct sockstat *s)
{
	struct inet_diag_msg *d = NLMSG_DATA(h);
	struct inet_diag_arg *diag_arg = arg;
	struct rtnl_handle *rth = diag_arg->rth;

	DIAG_REQUEST(req, struct inet_diag_req_v2 r);

	req.nlh.nlmsg_type = SOCK_DESTROY;
	req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	req.nlh.nlmsg_seq = ++rth->seq;
	req.r.sdiag_family = d->idiag_family;
	req.r.sdiag_protocol = diag_arg->protocol;
	req.r.id = d->id;

	if (diag_arg->protocol == IPPROTO_RAW) {
		struct inet_diag_req_raw *raw = (void *)&req.r;

		BUILD_BUG_ON(sizeof(req.r) != sizeof(*raw));
		raw->sdiag_raw_protocol = s->raw_prot;
	}

	return rtnl_talk(rth, &req.nlh, NULL);
}

int show_one_inet_sock(struct nlmsghdr *h, void *arg)
{
	int err;
	struct inet_diag_arg *diag_arg = arg;
	struct inet_diag_msg *r = NLMSG_DATA(h);
	struct sockstat s = {};

	if (!(diag_arg->f->families & FAMILY_MASK(r->idiag_family)))
		return 0;

	parse_diag_msg(h, &s);
	s.type = diag_arg->protocol;

	if (diag_arg->f->f && run_ssfilter(diag_arg->f->f, &s) == 0)
		return 0;

	if (diag_arg->f->kill && kill_inet_sock(h, arg, &s) != 0) {
		if (errno == EOPNOTSUPP || errno == ENOENT) {
			/* Socket can't be closed, or is already closed. */
			return 0;
		} else {
			perror("SOCK_DESTROY answers");
			return -1;
		}
	}

	err = inet_show_sock(h, &s);
	if (err < 0)
		return err;

	return 0;
}

int inet_show_netlink(struct filter *f, FILE *dump_fp, int protocol)
{
	int err = 0;
	struct rtnl_handle rth, rth2;
	int family = PF_INET;
	struct inet_diag_arg arg = { .f = f, .protocol = protocol };

	if (rtnl_open_byproto(&rth, 0, NETLINK_SOCK_DIAG))
		return -1;

	if (f->kill) {
		if (rtnl_open_byproto(&rth2, 0, NETLINK_SOCK_DIAG)) {
			rtnl_close(&rth);
			return -1;
		}
		arg.rth = &rth2;
	}

	rth.dump = MAGIC_SEQ;
	rth.dump_fp = dump_fp;
	if (preferred_family == PF_INET6)
		family = PF_INET6;

	/* Suppress netlink errors. Older kernels do not support extended
	 * protocol requests using INET_DIAG_REQ_PROTOCOL, and some protocols
	 * may not be available in the running kernel (e.g. SCTP).
	 * In both cases the kernel returns EINVAL which would cause
	 * rtnl_dump_error() to print a confusing "RTNETLINK answers" error.
	 */
	rth.flags |= RTNL_HANDLE_F_SUPPRESS_NLERR;

again:
	if ((err = sockdiag_send(family, rth.fd, protocol, f)))
		goto Exit;

	if ((err = rtnl_dump_filter(&rth, show_one_inet_sock, &arg)))
		goto Exit;
	if (family == PF_INET && preferred_family != PF_INET) {
		family = PF_INET6;
		goto again;
	}

Exit:
	rtnl_close(&rth);
	if (arg.rth)
		rtnl_close(arg.rth);
	return err;
}

/* Bigger than any netlink message the kernel sends */
#define TCPDIAG_FILE_MAX_RECORD	(1 << 20)

static int tcp_show_netlink_file(struct filter *f)
{
	struct nlmsghdr *h = NULL;
	size_t buflen = 0;
	FILE	*fp;
	int	err = -1;

	if ((fp = fopen(getenv("TCPDIAG_FILE"), "r")) == NULL) {
		perror("fopen($TCPDIAG_FILE)");
		return err;
	}

	while (1) {
		int err2;
		size_t status, nitems;
		struct nlmsghdr hdr;
		struct sockstat s = {};

		status = fread(&hdr, 1, sizeof(hdr), fp);
		if (status != sizeof(hdr)) {
			if (ferror(fp))
				perror("Reading header from $TCPDIAG_FILE");
			else if (status || err)
				fprintf(stderr, "Unexpected EOF reading $TCPDIAG_FILE\n");
			break;
		}

		/* The recording holds whole datagrams, which can be bigger
		 * than any fixed buffer; the length is not trusted either.
		 */
		if (hdr.nlmsg_len < sizeof(hdr) ||
		    hdr.nlmsg_len > TCPDIAG_FILE_MAX_RECORD) {
			fprintf(stderr, "Malformed message in $TCPDIAG_FILE: len=%u\n",
				hdr.nlmsg_len);
			break;
		}

		if (NLMSG_ALIGN(hdr.nlmsg_len) > buflen) {
			void *nbuf = realloc(h, NLMSG_ALIGN(hdr.nlmsg_len));

			if (!nbuf) {
				perror("Reading $TCPDIAG_FILE");
				break;
			}
			h = nbuf;
			buflen = NLMSG_ALIGN(hdr.nlmsg_len);
		}
		*h = hdr;

		nitems = NLMSG_ALIGN(h->nlmsg_len) - sizeof(*h);
		status = fread(h+1, 1, nitems, fp);

		if (status != nitems) {
			if (ferror(fp))
				perror("Reading $TCPDIAG_FILE");
			if (feof(fp))
				fprintf(stderr, "Unexpected EOF reading $TCPDIAG_FILE\n");
			err = -1;
			break;
		}

		/* One dump per address family; the file ends after a DONE */
		if (h->nlmsg_type == NLMSG_DONE) {
			err = 0;
			continue;
		}
		err = -1;

		if (h->nlmsg_type == NLMSG_ERROR) {
			struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(h);

			if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
				fprintf(stderr, "ERROR truncated\n");
			} else {
				errno = -err->error;
				perror("TCPDIAG answered");
			}
			break;
		}

		if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct inet_diag_msg))) {
			fprintf(stderr, "Truncated message in $TCPDIAG_FILE: len=%u\n",
				h->nlmsg_len);
			break;
		}

		parse_diag_msg(h, &s);
		s.type = IPPROTO_TCP;

		if (f && !filter_af_get(f, s.local.family))
			continue;

		if (f && f->f && run_ssfilter(f->f, &s) == 0)
			continue;

		err2 = inet_show_sock(h, &s);
		if (err2 < 0) {
			err = err2;
			break;
		}
	}

	free(h);
	fclose(fp);
	return err;
}

int tcp_show(struct filter *f)
{
	if (!filter_af_get(f, AF_INET) && !filter_af_get(f, AF_INET6))
		return 0;

	dg_proto = TCP_PROTO;

	if (getenv("TCPDIAG_FILE"))
		return tcp_show_netlink_file(f);

	if (inet_show_netlink(f, NULL, IPPROTO_TCP))
		return sock_diag_error("TCP");
	return 0;
}

int mptcp_show(struct filter *f)
{
	if (!filter_af_get(f, AF_INET) && !filter_af_get(f, AF_INET6))
		return 0;

	if (inet_show_netlink(f, NULL, IPPROTO_MPTCP))
		return sock_diag_error("MPTCP");
	return 0;
}

int sctp_show(struct filter *f)
{
	if (!filter_af_get(f, AF_INET) && !filter_af_get(f, AF_INET6))
		return 0;

	if (inet_show_netlink(f, NULL, IPPROTO_SCTP))
		return sock_diag_error("SCTP");
	return 0;
}

int udp_show(struct filter *f)
{
	if (!filter_af_get(f, AF_INET) && !filter_af_get(f, AF_INET6))
		return 0;

	dg_proto = UDP_PROTO;

	if (inet_show_netlink(f, NULL, IPPROTO_UDP))
		return sock_diag_error("UDP");
	return 0;
}

int raw_show(struct filter *f)
{
	if (!filter_af_get(f, AF_INET) && !filter_af_get(f, AF_INET6))
		return 0;

	dg_proto = RAW_PROTO;

	if (inet_show_netlink(f, NULL, IPPROTO_RAW))
		return sock_diag_error("RAW");
	return 0;
}
