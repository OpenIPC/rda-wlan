/* SPDX-License-Identifier: ISC */
#ifndef WLAND_COMPAT_H
#define WLAND_COMPAT_H

#include <linux/etherdevice.h>
#include <linux/netdevice.h>
#include <linux/timer.h>
#include <linux/version.h>
#include <net/cfg80211.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 2, 0)
#define timer_delete_sync(timer)	del_timer_sync(timer)
#endif

#ifndef timer_container_of
#define timer_container_of(var, timer, field)	from_timer(var, timer, field)
#endif

static inline void wland_rx_to_stack(struct sk_buff *skb)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 18, 0)
	if (!in_interrupt()) {
		netif_rx_ni(skb);
		return;
	}
#endif
	netif_rx(skb);
}

static inline void wland_set_dev_addr(struct net_device *ndev, const u8 *addr)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
	eth_hw_addr_set(ndev, addr);
#else
	memcpy(ndev->dev_addr, addr, ETH_ALEN);
#endif
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 1, 0)
#define wland_sta_dev(ndev)	((ndev)->ieee80211_ptr)
#else
#define wland_sta_dev(ndev)	(ndev)
#endif

#endif
