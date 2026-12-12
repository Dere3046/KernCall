// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/poll.h>
#include <linux/skbuff.h>
#include <linux/socket.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/version.h>
#include <net/sock.h>

#include "sc_sock.h"

struct sc_sock {
	struct sock sk;
	struct list_head list;
	void *priv;
};

static const struct sc_sock_consumer_ops *g_ops;

static int sc_sock_create(struct net *net, struct socket *sock, int protocol,
			  int kern);

static struct proto sc_sock_proto = {
	.name = "KERNSC",
	.owner = THIS_MODULE,
	.obj_size = sizeof(struct sc_sock),
};

static struct net_proto_family sc_sock_family_ops = {
	.family = AF_DECnet,
	.create = sc_sock_create,
	.owner = THIS_MODULE,
};

static struct proto_ops sc_sock_proto_ops;

static int sc_sock_family_nr = -1;
static atomic_t sc_sock_nr = ATOMIC_INIT(0);
static atomic_t sc_sock_users = ATOMIC_INIT(0);
static bool sc_sock_exiting;
static bool sc_sock_proto_reg;
static bool sc_sock_proto_defer;
static LIST_HEAD(sc_sock_list);
static DEFINE_SPINLOCK(sc_sock_lock);
static DEFINE_MUTEX(sc_sock_init_lock);

static void sc_sock_maybe_unreg_proto(void)
{
	mutex_lock(&sc_sock_init_lock);
	if (sc_sock_proto_defer && sc_sock_proto_reg &&
	    atomic_read(&sc_sock_users) == 0) {
		proto_unregister(&sc_sock_proto);
		sc_sock_proto_reg = false;
		sc_sock_proto_defer = false;
	}
	mutex_unlock(&sc_sock_init_lock);
}

static int sc_sock_create(struct net *net, struct socket *sock, int protocol,
			  int kern)
{
	struct sc_sock *ss;
	struct sock *sk;
	unsigned long flags;
	int fam;
	int ret;

	atomic_inc(&sc_sock_users);
	smp_mb__after_atomic();
	if (READ_ONCE(sc_sock_exiting)) {
		ret = -ENODEV;
		goto err_user;
	}
	fam = READ_ONCE(sc_sock_family_ops.family);
	if (!capable(CAP_NET_BIND_SERVICE)) {
		ret = -EACCES;
		goto err_user;
	}
	if (sock->type != SOCK_RAW) {
		ret = -EOPNOTSUPP;
		goto err_user;
	}
	if (protocol != SC_SOCK_PROTO) {
		ret = -EPROTONOSUPPORT;
		goto err_user;
	}
	if (!try_module_get(THIS_MODULE)) {
		ret = -ENODEV;
		goto err_user;
	}

	sock->state = SS_UNCONNECTED;
	sk = sk_alloc(net, fam, GFP_KERNEL, &sc_sock_proto, kern);
	if (!sk) {
		module_put(THIS_MODULE);
		ret = -ENOBUFS;
		goto err_user;
	}

	sock->ops = &sc_sock_proto_ops;
	sock_init_data(sock, sk);

	ss = (struct sc_sock *)sk;
	ss->priv = NULL;
	INIT_LIST_HEAD(&ss->list);

	spin_lock_irqsave(&sc_sock_lock, flags);
	list_add_tail(&ss->list, &sc_sock_list);
	atomic_inc(&sc_sock_nr);
	spin_unlock_irqrestore(&sc_sock_lock, flags);

	return 0;

err_user:
	if (atomic_dec_and_test(&sc_sock_users) &&
	    unlikely(READ_ONCE(sc_sock_exiting))) {
		sc_sock_maybe_unreg_proto();
	}
	return ret;
}

static int sc_sock_release(struct socket *sock)
{
	struct sc_sock *ss;
	struct sock *sk;
	unsigned long flags;

	spin_lock_irqsave(&sc_sock_lock, flags);
	sk = READ_ONCE(sock->sk);
	if (!sk) {
		spin_unlock_irqrestore(&sc_sock_lock, flags);
		return 0;
	}

	ss = (struct sc_sock *)sk;
	list_del_init(&ss->list);
	atomic_dec(&sc_sock_nr);
	WRITE_ONCE(sock->sk, NULL);
	spin_unlock_irqrestore(&sc_sock_lock, flags);

	skb_queue_purge(&sk->sk_receive_queue);
	sock_orphan(sk);
	sock_put(sk);
	if (atomic_dec_and_test(&sc_sock_users) &&
	    unlikely(READ_ONCE(sc_sock_exiting))) {
		sc_sock_maybe_unreg_proto();
	}
	module_put(THIS_MODULE);
	return 0;
}

static void sc_sock_enqueue_locked(struct sock *sk, struct sk_buff *skb)
{
	while (skb_queue_len(&sk->sk_receive_queue) >= SC_SOCK_QUEUE_MAX) {
		kfree_skb(skb_dequeue(&sk->sk_receive_queue));
	}
	skb_queue_tail(&sk->sk_receive_queue, skb);
	sk->sk_data_ready(sk);
}

int sc_sock_send_event_to(const void *data, size_t len, struct socket *sock)
{
	struct sock *sk;
	struct sk_buff *skb;
	unsigned long flags;

	if (READ_ONCE(sc_sock_family_nr) < 0) {
		return -ENODEV;
	}
	if (!data || !len || len > SC_SOCK_EVENT_MAX) {
		return -EINVAL;
	}
	if (!sock) {
		return -EINVAL;
	}

	skb = alloc_skb(len, GFP_ATOMIC);
	if (!skb)
		return -ENOMEM;
	skb_put_data(skb, data, len);

	spin_lock_irqsave(&sc_sock_lock, flags);
	sk = READ_ONCE(sock->sk);
	if (!sk || list_empty(&((struct sc_sock *)sk)->list)) {
		spin_unlock_irqrestore(&sc_sock_lock, flags);
		kfree_skb(skb);
		return -EINVAL;
	}
	sc_sock_enqueue_locked(sk, skb);
	spin_unlock_irqrestore(&sc_sock_lock, flags);

	return 0;
}

int sc_sock_send_event(const void *data, size_t len)
{
	struct sc_sock *ss;
	struct sk_buff *clone;
	struct sk_buff *skb;
	unsigned long flags;
	int ret = 0;

	if (READ_ONCE(sc_sock_family_nr) < 0) {
		return -ENODEV;
	}
	if (!data || !len || len > SC_SOCK_EVENT_MAX) {
		return -EINVAL;
	}
	if (atomic_read(&sc_sock_nr) == 0) {
		return 0;
	}

	skb = alloc_skb(len, GFP_ATOMIC);
	if (!skb)
		return -ENOMEM;
	skb_put_data(skb, data, len);

	spin_lock_irqsave(&sc_sock_lock, flags);
	list_for_each_entry(ss, &sc_sock_list, list) {
		if (list_is_last(&ss->list, &sc_sock_list)) {
			sc_sock_enqueue_locked(&ss->sk, skb);
			skb = NULL;
			break;
		}
		clone = skb_clone(skb, GFP_ATOMIC);
		if (!clone) {
			ret = -ENOMEM;
			continue;
		}
		sc_sock_enqueue_locked(&ss->sk, clone);
	}
	spin_unlock_irqrestore(&sc_sock_lock, flags);

	if (skb) {
		kfree_skb(skb);
	}
	return ret;
}

static int sc_sock_recvmsg(struct socket *sock, struct msghdr *msg, size_t len,
			   int flags)
{
	struct sock *sk = sock ? READ_ONCE(sock->sk) : NULL;
	struct sk_buff *skb;
	size_t copied;
	int ret;

	if (!sk) {
		return -EINVAL;
	}

	skb = skb_dequeue(&sk->sk_receive_queue);
	if (!skb) {
		if (flags & MSG_DONTWAIT)
			return -EAGAIN;
		if (wait_event_interruptible(*sk_sleep(sk),
					     !skb_queue_empty(&sk->sk_receive_queue)))
			return -EINTR;
		skb = skb_dequeue(&sk->sk_receive_queue);
		if (!skb)
			return -EAGAIN;
	}

	copied = min_t(size_t, len, skb->len);
	if (copied < skb->len) {
		msg->msg_flags |= MSG_TRUNC;
	}
	ret = skb_copy_datagram_msg(skb, 0, msg, copied);
	if (ret == 0)
		ret = (flags & MSG_TRUNC) ? skb->len : copied;
	kfree_skb(skb);
	return ret;
}

static int sc_sock_sendmsg(struct socket *sock, struct msghdr *msg, size_t len)
{
	const struct sc_sock_consumer_ops *ops = READ_ONCE(g_ops);

	if (ops && ops->sendmsg)
		return ops->sendmsg(sock, msg, len);
	return -EOPNOTSUPP;
}

static int sc_sock_getsockopt(struct socket *sock, int level, int optname,
			      char __user *optval, int __user *optlen)
{
	const struct sc_sock_consumer_ops *ops = READ_ONCE(g_ops);
	int val;
	int len;

	if (level != SC_SOCK_LEVEL)
		return -ENOPROTOOPT;

	switch (optname) {
	case SC_SOCK_OPT_HELLO:
		val = 0x53434831;
		break;
	case SC_SOCK_OPT_FAMILY:
		val = READ_ONCE(sc_sock_proto_ops.family);
		break;
	default:
		if (ops && ops->getsockopt)
			return ops->getsockopt(sock, level, optname, optval,
					      optlen);
		return -ENOPROTOOPT;
	}

	if (get_user(len, optlen))
		return -EFAULT;
	if (len < 0 || (unsigned int)len < sizeof(val)) {
		return -EINVAL;
	}
	if (copy_to_user(optval, &val, sizeof(val))) {
		return -EFAULT;
	}
	return put_user((int)sizeof(val), optlen);
}

static int sc_sock_setsockopt(struct socket *sock, int level, int optname,
			      sockptr_t optval, unsigned int optlen)
{
	const struct sc_sock_consumer_ops *ops = READ_ONCE(g_ops);

	if (ops && ops->setsockopt) {
		return ops->setsockopt(sock, level, optname, optval, optlen);
	}
	return -ENOPROTOOPT;
}

static int sc_sock_ioctl(struct socket *sock, unsigned int cmd,
			 unsigned long arg)
{
	const struct sc_sock_consumer_ops *ops = READ_ONCE(g_ops);

	if (ops && ops->ioctl) {
		return ops->ioctl(sock, cmd, arg);
	}
	return -ENOTTY;
}

static __poll_t sc_sock_poll(struct file *file, struct socket *sock,
			     poll_table *wait)
{
	struct sock *sk = sock ? READ_ONCE(sock->sk) : NULL;
	__poll_t mask = 0;

	if (!sk) {
		return EPOLLERR;
	}

	poll_wait(file, sk_sleep(sk), wait);
	if (!skb_queue_empty(&sk->sk_receive_queue)) {
		mask |= EPOLLIN | EPOLLRDNORM;
	}
	return mask;
}

static int sc_sock_bind(struct socket *sock, struct sockaddr *addr, int len)
{
	return -EOPNOTSUPP;
}

static int sc_sock_connect(struct socket *sock, struct sockaddr *addr, int len,
			   int flags)
{
	return -EOPNOTSUPP;
}

static int sc_sock_socketpair(struct socket *sock1, struct socket *sock2)
{
	return -EOPNOTSUPP;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
static int sc_sock_accept(struct socket *sock, struct socket *newsock,
			  struct proto_accept_arg *arg)
{
	return -EOPNOTSUPP;
}
#else
static int sc_sock_accept(struct socket *sock, struct socket *newsock,
			  int flags, bool kern)
{
	return -EOPNOTSUPP;
}
#endif

static int sc_sock_getname(struct socket *sock, struct sockaddr *addr,
			   int peer)
{
	return -EOPNOTSUPP;
}

static int sc_sock_listen(struct socket *sock, int backlog)
{
	return -EOPNOTSUPP;
}

static int sc_sock_shutdown(struct socket *sock, int how)
{
	return -EOPNOTSUPP;
}

static int sc_sock_mmap(struct file *file, struct socket *sock,
			struct vm_area_struct *vma)
{
	const struct sc_sock_consumer_ops *ops = READ_ONCE(g_ops);

	if (ops && ops->mmap) {
		return ops->mmap(file, sock, vma);
	}
	return -EOPNOTSUPP;
}

static struct proto_ops sc_sock_proto_ops = {
	.family = AF_DECnet,
	.owner = THIS_MODULE,
	.release = sc_sock_release,
	.bind = sc_sock_bind,
	.connect = sc_sock_connect,
	.socketpair = sc_sock_socketpair,
	.accept = sc_sock_accept,
	.getname = sc_sock_getname,
	.poll = sc_sock_poll,
	.ioctl = sc_sock_ioctl,
	.listen = sc_sock_listen,
	.shutdown = sc_sock_shutdown,
	.setsockopt = sc_sock_setsockopt,
	.getsockopt = sc_sock_getsockopt,
	.sendmsg = sc_sock_sendmsg,
	.recvmsg = sc_sock_recvmsg,
	.mmap = sc_sock_mmap,
};

int sc_sock_init(const struct sc_sock_consumer_ops *ops)
{
	int fam;
	int ret;

	mutex_lock(&sc_sock_init_lock);
	if (READ_ONCE(sc_sock_family_nr) >= 0) {
		ret = -EALREADY;
		goto out;
	}
	if (sc_sock_proto_reg) {
		ret = -EBUSY;
		goto out;
	}

	WRITE_ONCE(g_ops, ops);
	ret = proto_register(&sc_sock_proto, 1);
	if (ret) {
		WRITE_ONCE(g_ops, NULL);
		goto out;
	}

	sc_sock_proto_reg = true;
	sc_sock_proto_defer = false;
	WRITE_ONCE(sc_sock_exiting, false);

	for (fam = AF_DECnet; fam < NPROTO; fam++) {
		sc_sock_family_ops.family = fam;
		sc_sock_proto_ops.family = fam;
		/* publish the family before socket creation */
		smp_wmb();
		if (sock_register(&sc_sock_family_ops) == 0) {
			WRITE_ONCE(sc_sock_family_nr, fam);
			pr_info("[kerncall] sc_sock family=%d\n", fam);
			ret = 0;
			goto out;
		}
	}

	sc_sock_proto_ops.family = AF_DECnet;
	proto_unregister(&sc_sock_proto);
	sc_sock_proto_reg = false;
	WRITE_ONCE(g_ops, NULL);
	ret = -EADDRINUSE;
out:
	mutex_unlock(&sc_sock_init_lock);
	return ret;
}

void sc_sock_exit(void)
{
	int fam;

	mutex_lock(&sc_sock_init_lock);
	fam = READ_ONCE(sc_sock_family_nr);
	if (fam < 0) {
		goto out;
	}

	WRITE_ONCE(sc_sock_exiting, true);
	smp_mb();
	sock_unregister(fam);
	WRITE_ONCE(sc_sock_family_nr, -1);
	WRITE_ONCE(g_ops, NULL);
	sc_sock_proto_defer = true;
	smp_mb();
	if (atomic_read(&sc_sock_users) == 0 && sc_sock_proto_reg) {
		proto_unregister(&sc_sock_proto);
		sc_sock_proto_reg = false;
		sc_sock_proto_defer = false;
	} else if (sc_sock_proto_reg) {
		pr_warn("[kerncall] sc_sock_exit deferred proto_unregister while sockets remain open\n");
	}
out:
	mutex_unlock(&sc_sock_init_lock);
}

int sc_sock_family(void)
{
	return READ_ONCE(sc_sock_family_nr);
}

void *sc_sock_priv(struct socket *sock)
{
	struct sock *sk = sock ? READ_ONCE(sock->sk) : NULL;
	struct sc_sock *ss;

	if (!sk) {
		return NULL;
	}
	ss = (struct sc_sock *)sk;
	return READ_ONCE(ss->priv);
}

int sc_sock_set_priv(struct socket *sock, void *priv)
{
	struct sock *sk = sock ? READ_ONCE(sock->sk) : NULL;
	struct sc_sock *ss;

	if (!sk) {
		return -EINVAL;
	}
	ss = (struct sc_sock *)sk;
	WRITE_ONCE(ss->priv, priv);
	return 0;
}

struct file *sc_sock_file(struct socket *sock)
{
	if (!sock)
		return NULL;
	return sock->file;
}
