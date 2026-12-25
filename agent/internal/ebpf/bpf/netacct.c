// SPDX-License-Identifier: GPL-2.0
// NexTrace per-process network accounting (CO-RE). Counts payload bytes per (process, socket
// 5-tuple) at the socket layer:
//   TCP  tx: return value of tcp_sendmsg      rx: "copied" argument of tcp_cleanup_rbuf
//   UDP  tx: return value of udp(v6)_sendmsg   rx: return value of udp(v6)_recvmsg
// Kernel structures are declared minimally with preserve_access_index, so field offsets are
// relocated against the running kernel's BTF at load time (no vmlinux.h, no kernel headers).
// Read-only observation: the programs never modify packets or kernel state.

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long s64;

#define SEC(n) __attribute__((section(n), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#define CORE __attribute__((preserve_access_index))

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_ANY 0
#define AF_INET 2
#define AF_INET6 10

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, u64 flags) = (void *)2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_probe_read_kernel)(void *dst, u32 size, const void *src) = (void *)113;

#if defined(__TARGET_ARCH_x86)
struct pt_regs { unsigned long di; unsigned long si; unsigned long dx; unsigned long ax; } CORE;
#define PARM1(x) ((x)->di)
#define PARM2(x) ((x)->si)
#define PARM3(x) ((x)->dx)
#define RC(x) ((x)->ax)
#elif defined(__TARGET_ARCH_arm64)
struct user_pt_regs { u64 regs[31]; } CORE;
struct pt_regs { struct user_pt_regs user_regs; } CORE;
#define PARM1(x) ((x)->user_regs.regs[0])
#define PARM2(x) ((x)->user_regs.regs[1])
#define PARM3(x) ((x)->user_regs.regs[2])
#define RC(x) ((x)->user_regs.regs[0])
#else
#error "unsupported architecture"
#endif

struct in6_addr { union { u8 u6_addr8[16]; } in6_u; } CORE;
struct sock_common {
	union { struct { u32 skc_daddr; u32 skc_rcv_saddr; }; };
	union { struct { u16 skc_dport; u16 skc_num; }; };
	unsigned short skc_family;
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
} CORE;
struct sock { struct sock_common __sk_common; } CORE;
struct msghdr { void *msg_name; int msg_namelen; } CORE;
struct sockaddr_in { u16 sin_family; u16 sin_port; u32 sin_addr; };
struct sockaddr_in6 { u16 sin6_family; u16 sin6_port; u32 sin6_flowinfo; u8 sin6_addr[16]; };

struct flow_key {
	u32 tgid;
	u8 family;
	u8 proto; // 6 tcp, 17 udp
	u16 lport;
	u16 rport;
	u16 pad;
	u8 laddr[16];
	u8 raddr[16];
};
struct flow_val {
	u64 rx;
	u64 tx;
	u64 last_ns;
};
struct args {
	struct sock *sk;
	struct msghdr *msg;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct flow_key);
	__type(value, struct flow_val);
} flows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, u64);
	__type(value, struct args);
} inflight SEC(".maps");

#define RD(dst, src) bpf_probe_read_kernel(&(dst), sizeof(dst), &(src))

static __attribute__((always_inline)) int fill_key(struct flow_key *k, struct sock *sk, struct msghdr *msg, u8 proto) {
	u16 family = 0;
	RD(family, sk->__sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return -1;
	k->family = family == AF_INET ? 4 : 6;
	k->proto = proto;
	RD(k->lport, sk->__sk_common.skc_num);
	u16 dport = 0;
	RD(dport, sk->__sk_common.skc_dport);
	k->rport = __builtin_bswap16(dport);
	if (family == AF_INET) {
		RD(*(u32 *)k->laddr, sk->__sk_common.skc_rcv_saddr);
		RD(*(u32 *)k->raddr, sk->__sk_common.skc_daddr);
	} else {
		RD(k->laddr, sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		RD(k->raddr, sk->__sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}
	// Unconnected UDP: the peer is in msg_name (destination on send, source after recv).
	if (proto == 17 && k->rport == 0 && msg) {
		void *name = 0;
		RD(name, msg->msg_name);
		if (name) {
			if (family == AF_INET) {
				struct sockaddr_in sa = {};
				bpf_probe_read_kernel(&sa, sizeof(sa), name);
				if (sa.sin_family == AF_INET) {
					*(u32 *)k->raddr = sa.sin_addr;
					k->rport = __builtin_bswap16(sa.sin_port);
				}
			} else {
				struct sockaddr_in6 sa6 = {};
				bpf_probe_read_kernel(&sa6, sizeof(sa6), name);
				if (sa6.sin6_family == AF_INET6) {
					__builtin_memcpy(k->raddr, sa6.sin6_addr, 16);
					k->rport = __builtin_bswap16(sa6.sin6_port);
				}
			}
		}
	}
	return 0;
}

static __attribute__((always_inline)) void account(struct sock *sk, struct msghdr *msg, u8 proto, s64 bytes, int tx) {
	if (bytes <= 0 || !sk)
		return;
	struct flow_key k = {};
	k.tgid = bpf_get_current_pid_tgid() >> 32;
	if (fill_key(&k, sk, msg, proto) < 0)
		return;
	struct flow_val *v = bpf_map_lookup_elem(&flows, &k);
	if (!v) {
		struct flow_val nv = {};
		bpf_map_update_elem(&flows, &k, &nv, BPF_ANY);
		v = bpf_map_lookup_elem(&flows, &k);
		if (!v)
			return;
	}
	if (tx)
		__sync_fetch_and_add(&v->tx, bytes);
	else
		__sync_fetch_and_add(&v->rx, bytes);
	v->last_ns = bpf_ktime_get_ns();
}

static __attribute__((always_inline)) int stash(struct pt_regs *ctx) {
	u64 id = bpf_get_current_pid_tgid();
	struct args a = {.sk = (struct sock *)PARM1(ctx), .msg = (struct msghdr *)PARM2(ctx)};
	bpf_map_update_elem(&inflight, &id, &a, BPF_ANY);
	return 0;
}

static __attribute__((always_inline)) int finish(struct pt_regs *ctx, u8 proto, int tx) {
	u64 id = bpf_get_current_pid_tgid();
	struct args *a = bpf_map_lookup_elem(&inflight, &id);
	if (!a)
		return 0;
	struct sock *sk = a->sk;
	struct msghdr *msg = a->msg;
	bpf_map_delete_elem(&inflight, &id);
	account(sk, msg, proto, (s64)RC(ctx), tx);
	return 0;
}

SEC("kprobe/tcp_sendmsg") int tcp_sendmsg_entry(struct pt_regs *ctx) { return stash(ctx); }
SEC("kretprobe/tcp_sendmsg") int tcp_sendmsg_exit(struct pt_regs *ctx) { return finish(ctx, 6, 1); }

SEC("kprobe/tcp_cleanup_rbuf") int tcp_cleanup_rbuf_entry(struct pt_regs *ctx) {
	account((struct sock *)PARM1(ctx), 0, 6, (s64)(int)PARM2(ctx), 0);
	return 0;
}

SEC("kprobe/udp_sendmsg") int udp_sendmsg_entry(struct pt_regs *ctx) { return stash(ctx); }
SEC("kretprobe/udp_sendmsg") int udp_sendmsg_exit(struct pt_regs *ctx) { return finish(ctx, 17, 1); }
SEC("kprobe/udp_recvmsg") int udp_recvmsg_entry(struct pt_regs *ctx) { return stash(ctx); }
SEC("kretprobe/udp_recvmsg") int udp_recvmsg_exit(struct pt_regs *ctx) { return finish(ctx, 17, 0); }
SEC("kprobe/udpv6_sendmsg") int udpv6_sendmsg_entry(struct pt_regs *ctx) { return stash(ctx); }
SEC("kretprobe/udpv6_sendmsg") int udpv6_sendmsg_exit(struct pt_regs *ctx) { return finish(ctx, 17, 1); }
SEC("kprobe/udpv6_recvmsg") int udpv6_recvmsg_entry(struct pt_regs *ctx) { return stash(ctx); }
SEC("kretprobe/udpv6_recvmsg") int udpv6_recvmsg_exit(struct pt_regs *ctx) { return finish(ctx, 17, 0); }

// fentry/fexit variants (BPF trampolines): preferred where available. Arguments arrive as an
// array of u64; fexit also receives the return value after the arguments. udp(v6)_recvmsg lost an
// argument in Linux 5.19, so there is one variant per signature and the loader keeps the one that
// matches the running kernel's BTF.
SEC("fexit/tcp_sendmsg") int fx_tcp_sendmsg(u64 *ctx) {
	account((struct sock *)ctx[0], 0, 6, (s64)(int)ctx[3], 1);
	return 0;
}
SEC("fentry/tcp_cleanup_rbuf") int fe_tcp_cleanup_rbuf(u64 *ctx) {
	account((struct sock *)ctx[0], 0, 6, (s64)(int)ctx[1], 0);
	return 0;
}
SEC("fexit/udp_sendmsg") int fx_udp_sendmsg(u64 *ctx) {
	account((struct sock *)ctx[0], (struct msghdr *)ctx[1], 17, (s64)(int)ctx[3], 1);
	return 0;
}
SEC("fexit/udpv6_sendmsg") int fx_udpv6_sendmsg(u64 *ctx) {
	account((struct sock *)ctx[0], (struct msghdr *)ctx[1], 17, (s64)(int)ctx[3], 1);
	return 0;
}
SEC("fexit/udp_recvmsg") int fx_udp_recvmsg5(u64 *ctx) {
	account((struct sock *)ctx[0], (struct msghdr *)ctx[1], 17, (s64)(int)ctx[5], 0);
	return 0;
}
SEC("fexit/udp_recvmsg") int fx_udp_recvmsg6(u64 *ctx) {
	account((struct sock *)ctx[0], (struct msghdr *)ctx[1], 17, (s64)(int)ctx[6], 0);
	return 0;
}
SEC("fexit/udpv6_recvmsg") int fx_udpv6_recvmsg5(u64 *ctx) {
	account((struct sock *)ctx[0], (struct msghdr *)ctx[1], 17, (s64)(int)ctx[5], 0);
	return 0;
}
SEC("fexit/udpv6_recvmsg") int fx_udpv6_recvmsg6(u64 *ctx) {
	account((struct sock *)ctx[0], (struct msghdr *)ctx[1], 17, (s64)(int)ctx[6], 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
