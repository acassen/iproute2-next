/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * ss.h		Definitions shared by the parts of ss
 */
#ifndef __SS_H__
#define __SS_H__

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "utils.h"
#include "libnetlink.h"
#include "ss_util.h"
#include "ssfilter.h"

#include <bpf/libbpf.h>

/* AF_VSOCK/PF_VSOCK is only provided since glibc 2.18 */
#ifndef PF_VSOCK
#define PF_VSOCK 40
#endif
#ifndef AF_VSOCK
#define AF_VSOCK PF_VSOCK
#endif

#ifndef IPPROTO_MPTCP
#define IPPROTO_MPTCP 262
#endif

/* Display options from the command line */
extern int show_options;
extern int show_queues;
extern int show_processes;
extern int show_threads;
extern int show_mem;
extern int show_tcpinfo;
extern int show_bpf;
extern int show_proc_ctx;
extern int show_sock_ctx;
extern int show_tipcinfo;
extern int show_tos;
extern int show_cgroup;
extern int show_inet_sockopt;

/* Protocol names for service lookups, compared by pointer */
extern const char *TCP_PROTO;
extern const char *UDP_PROTO;
extern const char *RAW_PROTO;
/* Protocol of the sockets being listed */
extern const char *dg_proto;

enum col_id {
	COL_NETID,
	COL_STATE,
	COL_RECVQ,
	COL_SENDQ,
	COL_ADDR,
	COL_SERV,
	COL_RADDR,
	COL_RSERV,
	COL_PROC,
	COL_EXT,
	COL_MAX
};

enum {
	TCP_DB,
	MPTCP_DB,
	UDP_DB,
	RAW_DB,
	UNIX_DG_DB,
	UNIX_ST_DB,
	UNIX_SQ_DB,
	PACKET_DG_DB,
	PACKET_R_DB,
	NETLINK_DB,
	SCTP_DB,
	VSOCK_ST_DB,
	VSOCK_DG_DB,
	TIPC_DB,
	XDP_DB,
	MAX_DB
};

#define PACKET_DBM ((1<<PACKET_DG_DB)|(1<<PACKET_R_DB))
#define UNIX_DBM ((1<<UNIX_DG_DB)|(1<<UNIX_ST_DB)|(1<<UNIX_SQ_DB))
#define ALL_DB ((1<<MAX_DB)-1)
#define INET_L4_DBM ((1<<TCP_DB)|(1<<MPTCP_DB)|(1<<UDP_DB)|(1<<SCTP_DB))
#define INET_DBM (INET_L4_DBM | (1<<RAW_DB))
#define VSOCK_DBM ((1<<VSOCK_ST_DB)|(1<<VSOCK_DG_DB))

enum {
	SS_UNKNOWN,
	SS_ESTABLISHED,
	SS_SYN_SENT,
	SS_SYN_RECV,
	SS_FIN_WAIT1,
	SS_FIN_WAIT2,
	SS_TIME_WAIT,
	SS_CLOSE,
	SS_CLOSE_WAIT,
	SS_LAST_ACK,
	SS_LISTEN,
	SS_CLOSING,
	SS_NEW_SYN_RECV, /* Kernel only value, not for use in user space */
	SS_BOUND_INACTIVE,
	SS_MAX
};

enum {
	SCTP_STATE_CLOSED		= 0,
	SCTP_STATE_COOKIE_WAIT		= 1,
	SCTP_STATE_COOKIE_ECHOED	= 2,
	SCTP_STATE_ESTABLISHED		= 3,
	SCTP_STATE_SHUTDOWN_PENDING	= 4,
	SCTP_STATE_SHUTDOWN_SENT	= 5,
	SCTP_STATE_SHUTDOWN_RECEIVED	= 6,
	SCTP_STATE_SHUTDOWN_ACK_SENT	= 7,
};

#define SS_ALL ((1 << SS_MAX) - 1)
#define SS_CONN (SS_ALL & ~((1<<SS_LISTEN)|(1<<SS_CLOSE)|(1<<SS_TIME_WAIT)|(1<<SS_SYN_RECV)))
#define TIPC_SS_CONN ((1<<SS_ESTABLISHED)|(1<<SS_LISTEN)|(1<<SS_CLOSE))

struct filter {
	int dbs;
	int states;
	uint64_t families;
	struct ssfilter *f;
	bool kill;
	struct rtnl_handle *rth_for_killing;
};

#define FAMILY_MASK(family) ((uint64_t)1 << (family))

/* Sockets selected by the command line */
extern struct filter current_filter;
/* No table, family or state selected yet, use the defaults */
extern int do_default;

#define MAX_PATH_LEN	1024

enum entry_types {
	USERS,
	PROC_CTX,
	PROC_SOCK_CTX
};

#define ENTRY_BUF_SIZE 512

/* Names indexed by a value from the kernel, which may be out of range */
static inline const char *table_name(const char * const *names, size_t n,
				     unsigned int i)
{
	return i < n && names[i] ? names[i] : "UNKNOWN";
}

#define TABLE_NAME(names, i)	table_name(names, ARRAY_SIZE(names), i)

struct sockstat {
	struct sockstat	   *next;
	unsigned int	    type;
	uint16_t	    prot;
	uint16_t	    raw_prot;
	inet_prefix	    local;
	inet_prefix	    remote;
	long		    lport;
	long		    rport;
	int		    state;
	int		    rq, wq;
	unsigned int ino;
	unsigned int uid;
	int		    refcnt;
	unsigned int	    iface;
	unsigned long long  sk;
	char *name;
	char *peer_name;
	__u32		    mark;
	__u64		    cgroup_id;
	bool		    sctp_assoc;
};

struct dctcpstat {
	unsigned int	ce_state;
	unsigned int	alpha;
	unsigned int	ab_ecn;
	unsigned int	ab_tot;
	bool		enabled;
};

struct tcpstat {
	struct sockstat	    ss;
	unsigned int	    timer;
	unsigned int	    timeout;
	int		    probes;
	char		    cong_alg[16];
	double		    rto, ato, rtt, rttvar;
	int		    qack, ssthresh, backoff;
	double		    send_bps;
	int		    snd_wscale;
	int		    rcv_wscale;
	int		    mss;
	int		    rcv_mss;
	int		    advmss;
	unsigned int	    pmtu;
	unsigned int	    cwnd;
	unsigned int	    lastsnd;
	unsigned int	    lastrcv;
	unsigned int	    lastack;
	double		    pacing_rate;
	double		    pacing_rate_max;
	double		    delivery_rate;
	unsigned long long  bytes_acked;
	unsigned long long  bytes_received;
	unsigned int	    segs_out;
	unsigned int	    segs_in;
	unsigned int	    data_segs_out;
	unsigned int	    data_segs_in;
	unsigned int	    unacked;
	unsigned int	    retrans;
	unsigned int	    retrans_total;
	unsigned int	    lost;
	unsigned int	    sacked;
	unsigned int	    fackets;
	unsigned int	    reordering;
	unsigned int	    not_sent;
	unsigned int	    delivered;
	unsigned int	    delivered_ce;
	unsigned int	    dsack_dups;
	unsigned int	    reord_seen;
	double		    rcv_rtt;
	double		    min_rtt;
	unsigned int 	    rcv_ooopack;
	unsigned int	    snd_wnd;
	unsigned int	    rcv_wnd;
	unsigned int	    rehash;
	int		    rcv_space;
	unsigned int        rcv_ssthresh;
	unsigned long long  busy_time;
	unsigned long long  rwnd_limited;
	unsigned long long  sndbuf_limited;
	unsigned long long  bytes_sent;
	unsigned long long  bytes_retrans;
	bool		    has_ts_opt;
	bool		    has_usec_ts_opt;
	bool		    has_sack_opt;
	bool		    has_ecn_opt;
	bool		    has_ecnseen_opt;
	bool		    has_fastopen_opt;
	bool		    has_wscale_opt;
	bool		    app_limited;
	struct dctcpstat    *dctcp;
	struct tcp_bbr_info *bbr_info;
};

struct inet_diag_arg {
	struct filter *f;
	int protocol;
	struct rtnl_handle *rth;
};

/* output.c */
void vout(const char *fmt, va_list args)
	__attribute__((format(printf, 1, 0)));
void out(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void render(void);
void field_next(void);
void field_set(enum col_id id);
void field_disable(enum col_id id);
void print_header(void);
void out_escape_buf(const __u8 *buf, size_t len, const char *escape);

/* sock.c */
void sock_state_print(struct sockstat *s);
void sock_details_print(struct sockstat *s);
void sock_addr_print(const char *addr, char *delim, const char *port,
		     const char *ifname);
int handle_netlink_request(struct filter *f, struct nlmsghdr *req,
			   size_t size, rtnl_filter_t show_one_sock);
void print_skmeminfo(struct rtattr *tb[], int attrtype);
int sock_diag_error(const char *what);
unsigned long long cookie_sk_get(const uint32_t *cookie);
const char *print_ms_timer(unsigned int timeout);

/* filter.c */
int filter_af_get(struct filter *f, int af);
int run_ssfilter(struct ssfilter *f, struct sockstat *s);
void vsock_set_inet_prefix(inet_prefix *a, __u32 cid);
const char *xll_index_to_name(int index);
int ssfilter_bytecompile(struct ssfilter *f, char **bytecode);
void filter_db_set(struct filter *f, int db, bool enable);
int filter_db_parse(struct filter *f, const char *s);
void filter_af_set(struct filter *f, int af);
void filter_states_set(struct filter *f, int states);
void filter_merge_defaults(struct filter *f);

/* users.c */
void proc_ctx_print(struct sockstat *s);
void user_ent_destroy(void);
void user_ent_hash_build(void);

/* service.c */
const char *resolve_service(int port);
void init_service_resolver(void);
int is_ephemeral(int port);
int rpc_service_port(const char *name, bool udp, bool tcp);

/* inet.c */
int show_one_inet_sock(struct nlmsghdr *h, void *arg);
int inet_show_netlink(struct filter *f, FILE *dump_fp, int protocol);
int tcp_show(struct filter *f);
int mptcp_show(struct filter *f);
int sctp_show(struct filter *f);
int udp_show(struct filter *f);
int raw_show(struct filter *f);

/* tcp.c */
void tcp_timer_print(struct tcpstat *s);
void tcp_show_info(const struct nlmsghdr *nlh, struct inet_diag_msg *r,
		   struct rtattr *tb[]);
void mptcp_show_info(const struct nlmsghdr *nlh, struct inet_diag_msg *r,
		     struct rtattr *tb[]);

/* sctp.c */
const char *sctp_state_name(unsigned int state);
void sctp_timer_print(struct tcpstat *s);
void sctp_show_info(const struct nlmsghdr *nlh, struct inet_diag_msg *r,
		    struct rtattr *tb[]);

/* unix.c */
int unix_show_sock(struct nlmsghdr *nlh, void *arg);
int unix_show(struct filter *f);

/* packet.c */
int packet_show_sock(struct nlmsghdr *nlh, void *arg);
int packet_show(struct filter *f);

/* xdp.c */
int xdp_show_sock(struct nlmsghdr *nlh, void *arg);
int xdp_show(struct filter *f);

/* netlink.c */
int netlink_show_sock(struct nlmsghdr *nlh, void *arg);
int netlink_show(struct filter *f);

/* vsock.c */
int vsock_show_sock(struct nlmsghdr *nlh, void *arg);
int vsock_show(struct filter *f);

/* tipc.c */
int tipc_show(struct filter *f);

/* bpf.c */
int bpf_map_opts_show_all(void);
int bpf_map_opts_add_id(const char *optarg);
void bpf_map_opts_destroy(void);
struct rtattr *bpf_map_opts_alloc_rta(void);
void show_sk_bpf_storages(struct rtattr *bpf_stgs);
bool bpf_map_opts_is_enabled(void);

/* events.c */
int handle_follow_request(struct filter *f);

/* summary.c */
int print_summary(void);

#endif /* __SS_H__ */
