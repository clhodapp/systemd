/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "in-addr-util.h"
#include "resolved-forward.h"

typedef enum DnsStubListenerMode {
        DNS_STUB_LISTENER_NO,
        DNS_STUB_LISTENER_UDP = 1 << 0,
        DNS_STUB_LISTENER_TCP = 1 << 1,
        DNS_STUB_LISTENER_YES = DNS_STUB_LISTENER_UDP | DNS_STUB_LISTENER_TCP,
        _DNS_STUB_LISTENER_MODE_MAX,
        _DNS_STUB_LISTENER_MODE_INVALID = -EINVAL,
} DnsStubListenerMode;

typedef enum DnsStubListenerFamily {
        DNS_STUB_LISTENER_FAMILY_IPV4,  /* 127.0.0.53 and 127.0.0.54 */
        DNS_STUB_LISTENER_FAMILY_IPV6,  /* fc53:5353::5353 and fc53:5353::5354 */
        DNS_STUB_LISTENER_FAMILY_BOTH,
        _DNS_STUB_LISTENER_FAMILY_MAX,
        _DNS_STUB_LISTENER_FAMILY_INVALID = -EINVAL,
} DnsStubListenerFamily;

/* How an IPv6 stub address is routed. The default is what resolved assumes before checking. */
typedef enum DnsStubRoute {
        DNS_STUB_ROUTE_LOCAL,        /* routed to the local host, with ::1 as preferred source address */
        DNS_STUB_ROUTE_UNREACHABLE,  /* queries fail locally, e.g. through the unreachable rule */
        DNS_STUB_ROUTE_OFF_HOST,     /* queries would leave the host */
        _DNS_STUB_ROUTE_MAX,
        _DNS_STUB_ROUTE_INVALID = -EINVAL,
} DnsStubRoute;

static inline bool dns_stub_listener_family_includes(DnsStubListenerFamily f, int family) {
        switch (family) {
        case AF_INET:
                return IN_SET(f, DNS_STUB_LISTENER_FAMILY_IPV4, DNS_STUB_LISTENER_FAMILY_BOTH);
        case AF_INET6:
                return IN_SET(f, DNS_STUB_LISTENER_FAMILY_IPV6, DNS_STUB_LISTENER_FAMILY_BOTH);
        default:
                return false;
        }
}

typedef struct DnsStubListenerExtra {
        Manager *manager;

        DnsStubListenerMode mode;

        int family;
        union in_addr_union address;
        uint16_t port;

        sd_event_source *udp_event_source;
        sd_event_source *tcp_event_source;

        Hashmap *queries_by_packet;
} DnsStubListenerExtra;

extern const struct hash_ops dns_stub_listener_extra_hash_ops;

int dns_stub_listener_extra_new(Manager *m, DnsStubListenerExtra **ret);
DnsStubListenerExtra *dns_stub_listener_extra_free(DnsStubListenerExtra *p);
static inline uint16_t dns_stub_listener_extra_port(DnsStubListenerExtra *p) {
        assert(p);

        return p->port > 0 ? p->port : 53;
}

void manager_dns_stub_stop(Manager *m);
int manager_dns_stub_start(Manager *m);
/* Only for test-dns-stub */
int dns_stub_patch_bypass_reply_packet(
                DnsPacket **ret,
                DnsPacket *original,
                DnsPacket *request,
                bool validated,
                bool authenticated);

DECLARE_STRING_TABLE_LOOKUP(dns_stub_listener_mode, DnsStubListenerMode);
DECLARE_STRING_TABLE_LOOKUP(dns_stub_listener_family, DnsStubListenerFamily);
