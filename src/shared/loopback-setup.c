/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <net/if.h>

#include "sd-netlink.h"

#include "errno-util.h"
#include "log.h"
#include "loopback-setup.h"
#include "missing-network.h"
#include "time-util.h"

#if ENABLE_RESOLVE
#include <linux/fib_rules.h>

#include "resolve-util.h"
#endif

#define LOOPBACK_SETUP_TIMEOUT_USEC (5 * USEC_PER_SEC)

struct state {
        unsigned n_messages;
        int rcode;
        const char *error_message;
        const char *success_message;
        const char *eexist_message;
};

static int generic_handler(sd_netlink *rtnl, sd_netlink_message *m, void *userdata) {
        struct state *s = ASSERT_PTR(userdata);
        int r;

        assert(s->n_messages > 0);
        s->n_messages--;

        errno = 0;

        r = sd_netlink_message_get_errno(m);
        if (r == -EEXIST && s->eexist_message)
                log_debug_errno(r, "%s", s->eexist_message);
        else if (r < 0)
                log_debug_errno(r, "%s: %m", s->error_message);
        else
                log_debug("%s", s->success_message);

        s->rcode = r;
        return 0;
}

static int start_loopback(sd_netlink *rtnl, struct state *s) {
        _cleanup_(sd_netlink_message_unrefp) sd_netlink_message *req = NULL;
        int r;

        assert(rtnl);
        assert(s);

        r = sd_rtnl_message_new_link(rtnl, &req, RTM_SETLINK, LOOPBACK_IFINDEX);
        if (r < 0)
                return r;

        r = sd_rtnl_message_link_set_flags(req, IFF_UP, IFF_UP);
        if (r < 0)
                return r;

        r = sd_netlink_call_async(rtnl, /* ret_slot= */ NULL, req, generic_handler, /* destroy_callback= */ NULL, s, LOOPBACK_SETUP_TIMEOUT_USEC, "systemd-start-loopback");
        if (r < 0)
                return r;

        s->n_messages++;
        return 0;
}

static int add_ipv4_address(sd_netlink *rtnl, struct state *s) {
        _cleanup_(sd_netlink_message_unrefp) sd_netlink_message *req = NULL;
        int r;

        assert(rtnl);
        assert(s);

        r = sd_rtnl_message_new_addr(rtnl, &req, RTM_NEWADDR, LOOPBACK_IFINDEX, AF_INET);
        if (r < 0)
                return r;

        r = sd_rtnl_message_addr_set_prefixlen(req, 8);
        if (r < 0)
                return r;

        r = sd_rtnl_message_addr_set_scope(req, RT_SCOPE_HOST);
        if (r < 0)
                return r;

        r = sd_netlink_message_append_u32(req, IFA_FLAGS, IFA_F_PERMANENT);
        if (r < 0)
                return r;

        r = sd_netlink_message_append_in_addr(req, IFA_LOCAL, &(struct in_addr) { .s_addr = htobe32(INADDR_LOOPBACK) } );
        if (r < 0)
                return r;

        r = sd_netlink_call_async(rtnl, /* ret_slot= */ NULL, req, generic_handler, /* destroy_callback= */ NULL, s, USEC_INFINITY, "systemd-loopback-ipv4");
        if (r < 0)
                return r;

        s->n_messages++;
        return 0;
}

static int add_ipv6_address(sd_netlink *rtnl, struct state *s) {
        _cleanup_(sd_netlink_message_unrefp) sd_netlink_message *req = NULL;
        int r;

        assert(rtnl);
        assert(s);

        r = sd_rtnl_message_new_addr(rtnl, &req, RTM_NEWADDR, LOOPBACK_IFINDEX, AF_INET6);
        if (r < 0)
                return r;

        r = sd_rtnl_message_addr_set_prefixlen(req, 128);
        if (r < 0)
                return r;

        /* The loopback interface does no duplicate address detection, so do not leave ::1 tentative. */
        uint32_t flags = IFA_F_PERMANENT|IFA_F_NOPREFIXROUTE|IFA_F_NODAD;
        r = sd_netlink_message_append_u32(req, IFA_FLAGS, flags);
        if (r < 0)
                return r;

        r = sd_rtnl_message_addr_set_scope(req, RT_SCOPE_HOST);
        if (r < 0)
                return r;

        r = sd_netlink_message_append_in6_addr(req, IFA_LOCAL, &in6addr_loopback);
        if (r < 0)
                return r;

        r = sd_netlink_call_async(rtnl, /* ret_slot= */ NULL, req, generic_handler, /* destroy_callback= */ NULL, s, USEC_INFINITY, "systemd-loopback-ipv6");
        if (r < 0)
                return r;

        s->n_messages++;
        return 0;
}

#if ENABLE_RESOLVE
static int add_ipv6_dns_stub_route(sd_netlink *rtnl, struct state *s, const struct in6_addr *address) {
        _cleanup_(sd_netlink_message_unrefp) sd_netlink_message *req = NULL;
        int r;

        assert(rtnl);
        assert(s);
        assert(address);

        /* Route an IPv6 DNS stub address to the loopback interface without assigning it, the way
         * 127.0.0.53 and 127.0.0.54 are covered by the 127.0.0.0/8 local route. systemd-resolved binds
         * it with IP_FREEBIND. */

        r = sd_rtnl_message_new_route(rtnl, &req, RTM_NEWROUTE, AF_INET6, RTPROT_BOOT);
        if (r < 0)
                return r;

        r = sd_rtnl_message_route_set_type(req, RTN_LOCAL);
        if (r < 0)
                return r;

        r = sd_rtnl_message_route_set_table(req, RT_TABLE_LOCAL);
        if (r < 0)
                return r;

        r = sd_rtnl_message_route_set_scope(req, RT_SCOPE_HOST);
        if (r < 0)
                return r;

        r = sd_rtnl_message_route_set_dst_prefixlen(req, 128);
        if (r < 0)
                return r;

        r = sd_netlink_message_append_in6_addr(req, RTA_DST, address);
        if (r < 0)
                return r;

        /* Make clients use ::1 as the source address, like they use 127.0.0.1 to reach 127.0.0.53.
         * systemd-resolved binds its sockets to the loopback interface, and its replies to any other
         * local address, e.g. a global address of another interface, could not leave through it. */
        r = sd_netlink_message_append_in6_addr(req, RTA_PREFSRC, &in6addr_loopback);
        if (r < 0)
                return r;

        r = sd_netlink_message_append_u32(req, RTA_OIF, LOOPBACK_IFINDEX);
        if (r < 0)
                return r;

        r = sd_netlink_call_async(rtnl, /* ret_slot= */ NULL, req, generic_handler, /* destroy_callback= */ NULL, s, USEC_INFINITY, "systemd-loopback-ipv6-dns-stub");
        if (r < 0)
                return r;

        s->n_messages++;
        return 0;
}

static int add_ipv6_dns_stub_rule(sd_netlink *rtnl, struct state *s, const struct in6_addr *address, uint8_t action) {
        _cleanup_(sd_netlink_message_unrefp) sd_netlink_message *req = NULL;
        int r;

        assert(rtnl);
        assert(s);
        assert(address);
        assert(IN_SET(action, FR_ACT_TO_TBL, FR_ACT_UNREACHABLE));

        /* Make an IPv6 DNS stub address unreachable unless the local table routes it, so that DNS queries
         * to it never follow another route off the host: first a rule that looks the address up in the
         * local table, then one that makes it unreachable. The first one makes this independent of where
         * the general rule for the local table sits, which some setups move. Unlike the local route, the
         * rules are not tied to the loopback interface, so they stay in place when the interface is taken
         * down or IPv6 is disabled on it. */

        r = sd_rtnl_message_new_routing_policy_rule(rtnl, &req, RTM_NEWRULE, AF_INET6);
        if (r < 0)
                return r;

        r = sd_rtnl_message_routing_policy_rule_set_action(req, action);
        if (r < 0)
                return r;

        if (action == FR_ACT_TO_TBL) {
                r = sd_rtnl_message_routing_policy_rule_set_table(req, RT_TABLE_LOCAL);
                if (r < 0)
                        return r;
        }

        r = sd_rtnl_message_routing_policy_rule_set_dst_prefixlen(req, 128);
        if (r < 0)
                return r;

        r = sd_netlink_message_append_in6_addr(req, FRA_DST, address);
        if (r < 0)
                return r;

        r = sd_netlink_message_append_u32(req, FRA_PRIORITY, DNS_STUB_IPV6_RULE_PRIORITY);
        if (r < 0)
                return r;

        r = sd_netlink_message_append_u8(req, FRA_PROTOCOL, RTPROT_BOOT);
        if (r < 0)
                return r;

        r = sd_netlink_call_async(rtnl, /* ret_slot= */ NULL, req, generic_handler, /* destroy_callback= */ NULL, s, USEC_INFINITY, "systemd-loopback-ipv6-dns-stub-rule");
        if (r < 0)
                return r;

        s->n_messages++;
        return 0;
}
#endif

static int check_loopback(sd_netlink *rtnl) {
        _cleanup_(sd_netlink_message_unrefp) sd_netlink_message *req = NULL, *reply = NULL;
        unsigned flags;
        int r;

        r = sd_rtnl_message_new_link(rtnl, &req, RTM_GETLINK, LOOPBACK_IFINDEX);
        if (r < 0)
                return r;

        r = sd_netlink_call(rtnl, req, USEC_INFINITY, &reply);
        if (r < 0)
                return r;

        r = sd_rtnl_message_link_get_flags(reply, &flags);
        if (r < 0)
                return r;

        return flags & IFF_UP;
}

int loopback_setup(void) {
        _cleanup_(sd_netlink_unrefp) sd_netlink *rtnl = NULL;
        struct state state_4 = {
                .error_message = "Failed to add address 127.0.0.1 to loopback interface",
                .success_message = "Successfully added address 127.0.0.1 to loopback interface",
                .eexist_message = "127.0.0.1 has already been added to loopback interface",
        }, state_6 = {
                .error_message = "Failed to add address ::1 to loopback interface",
                .success_message = "Successfully added address ::1 to loopback interface",
                .eexist_message = "::1 has already been added to loopback interface",
        }, state_up = {
                .error_message = "Failed to bring loopback interface up",
                .success_message = "Successfully brought loopback interface up",
        };
#if ENABLE_RESOLVE
        struct state state_stub_route = {
                .error_message = "Failed to add route for IPv6 DNS stub address to loopback interface",
                .success_message = "Successfully added route for IPv6 DNS stub address to loopback interface",
                .eexist_message = "Route for IPv6 DNS stub address has already been added to loopback interface",
        }, state_proxy_stub_route = {
                .error_message = "Failed to add route for IPv6 DNS proxy stub address to loopback interface",
                .success_message = "Successfully added route for IPv6 DNS proxy stub address to loopback interface",
                .eexist_message = "Route for IPv6 DNS proxy stub address has already been added to loopback interface",
        }, state_stub_lookup_rule = {
                .error_message = "Failed to add local lookup rule for IPv6 DNS stub address",
                .success_message = "Successfully added local lookup rule for IPv6 DNS stub address",
                .eexist_message = "Local lookup rule for IPv6 DNS stub address has already been added",
        }, state_proxy_stub_lookup_rule = {
                .error_message = "Failed to add local lookup rule for IPv6 DNS proxy stub address",
                .success_message = "Successfully added local lookup rule for IPv6 DNS proxy stub address",
                .eexist_message = "Local lookup rule for IPv6 DNS proxy stub address has already been added",
        }, state_stub_rule = {
                .error_message = "Failed to add unreachable rule for IPv6 DNS stub address",
                .success_message = "Successfully added unreachable rule for IPv6 DNS stub address",
                .eexist_message = "Unreachable rule for IPv6 DNS stub address has already been added",
        }, state_proxy_stub_rule = {
                .error_message = "Failed to add unreachable rule for IPv6 DNS proxy stub address",
                .success_message = "Successfully added unreachable rule for IPv6 DNS proxy stub address",
                .eexist_message = "Unreachable rule for IPv6 DNS proxy stub address has already been added",
        };
        struct state *stub_states[] = {
                &state_stub_route, &state_proxy_stub_route,
                &state_stub_lookup_rule, &state_proxy_stub_lookup_rule,
                &state_stub_rule, &state_proxy_stub_rule,
        };
#endif
        int r;

        /* Note, we, generally assume callers ignore the return code here (except test cases), hence only log add LOG_WARN level. */

        r = sd_netlink_open(&rtnl);
        if (r < 0)
                return log_warning_errno(r, "Failed to open netlink, ignoring: %m");

        /* Note that we add the IP addresses here explicitly even though the kernel does that too implicitly when
         * setting up the loopback device. The reason we do this here a second time (and possibly race against the
         * kernel) is that we want to synchronously wait until the IP addresses are set up correctly, see
         *
         * https://github.com/systemd/systemd/issues/5641 */

        r = add_ipv4_address(rtnl, &state_4);
        if (r < 0)
                return log_warning_errno(r, "Failed to enqueue IPv4 loopback address add request, ignoring: %m");

        r = add_ipv6_address(rtnl, &state_6);
        if (r < 0)
                return log_warning_errno(r, "Failed to enqueue IPv6 loopback address add request, ignoring: %m");

        r = start_loopback(rtnl, &state_up);
        if (r < 0)
                return log_warning_errno(r, "Failed to enqueue loopback interface start request, ignoring: %m");

#if ENABLE_RESOLVE
        /* Must be enqueued after the interface start request: the kernel refuses to add a route to an
         * interface that is down, and processes the requests in order. */
        r = add_ipv6_dns_stub_route(rtnl, &state_stub_route, &(struct in6_addr) IN6ADDR_DNS_STUB_INIT);
        if (r < 0)
                return log_warning_errno(r, "Failed to enqueue IPv6 DNS stub route add request, ignoring: %m");

        r = add_ipv6_dns_stub_route(rtnl, &state_proxy_stub_route, &(struct in6_addr) IN6ADDR_DNS_PROXY_STUB_INIT);
        if (r < 0)
                return log_warning_errno(r, "Failed to enqueue IPv6 DNS proxy stub route add request, ignoring: %m");

        /* The kernel adds rules after the existing ones with the same priority, and processes the requests
         * in order, so the lookup rules come before the unreachable rules. */
        r = add_ipv6_dns_stub_rule(rtnl, &state_stub_lookup_rule, &(struct in6_addr) IN6ADDR_DNS_STUB_INIT, FR_ACT_TO_TBL);
        if (r < 0)
                return log_warning_errno(r, "Failed to enqueue IPv6 DNS stub rule add request, ignoring: %m");

        r = add_ipv6_dns_stub_rule(rtnl, &state_proxy_stub_lookup_rule, &(struct in6_addr) IN6ADDR_DNS_PROXY_STUB_INIT, FR_ACT_TO_TBL);
        if (r < 0)
                return log_warning_errno(r, "Failed to enqueue IPv6 DNS proxy stub rule add request, ignoring: %m");

        r = add_ipv6_dns_stub_rule(rtnl, &state_stub_rule, &(struct in6_addr) IN6ADDR_DNS_STUB_INIT, FR_ACT_UNREACHABLE);
        if (r < 0)
                return log_warning_errno(r, "Failed to enqueue IPv6 DNS stub rule add request, ignoring: %m");

        r = add_ipv6_dns_stub_rule(rtnl, &state_proxy_stub_rule, &(struct in6_addr) IN6ADDR_DNS_PROXY_STUB_INIT, FR_ACT_UNREACHABLE);
        if (r < 0)
                return log_warning_errno(r, "Failed to enqueue IPv6 DNS proxy stub rule add request, ignoring: %m");
#endif

        for (;;) {
                unsigned n_messages = state_4.n_messages + state_6.n_messages + state_up.n_messages;
#if ENABLE_RESOLVE
                FOREACH_ELEMENT(s, stub_states)
                        n_messages += (*s)->n_messages;
#endif
                if (n_messages == 0)
                        break;

                r = sd_netlink_wait(rtnl, LOOPBACK_SETUP_TIMEOUT_USEC);
                if (r < 0)
                        return log_warning_errno(r, "Failed to wait for netlink event, ignoring: %m");

                r = sd_netlink_process(rtnl, /* ret= */ NULL);
                if (r < 0)
                        return log_warning_errno(r, "Failed to process netlink event, ignoring: %m");
        }

#if ENABLE_RESOLVE
        /* systemd-resolved warns while the route of an IPv6 DNS stub address is missing, but let's make
         * unexpected failures visible here too. Without IPv6 or without privileges they are expected. */
        FOREACH_ELEMENT(s, stub_states)
                if ((*s)->rcode < 0 &&
                    (*s)->rcode != -EEXIST &&
                    !ERRNO_IS_NEG_NOT_SUPPORTED((*s)->rcode) &&
                    !ERRNO_IS_NEG_PRIVILEGE((*s)->rcode))
                        log_warning_errno((*s)->rcode, "%s, ignoring: %m", (*s)->error_message);
#endif

        /* Note that we don't really care whether the addresses could be added or not */
        if (state_up.rcode != 0) {

                /* If we lack the permissions to configure the loopback device, but we find it to be already
                 * configured, let's exit cleanly, in order to supported unprivileged containers. */
                if (ERRNO_IS_PRIVILEGE(state_up.rcode)) {
                        r = check_loopback(rtnl);
                        if (r < 0)
                                log_debug_errno(r, "Failed to check if loopback device might already be up, ignoring: %m");
                        else if (r > 0) {
                                log_debug("Configuring loopback failed, but device is already up, suppressing failure.");
                                return 0;
                        }
                }

                return log_warning_errno(state_up.rcode, "Failed to configure loopback network device, ignoring: %m");
        }

        return 0;
}
