/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sched.h>
#include <stdlib.h>

#include "alloc-util.h"
#include "errno-util.h"
#include "log.h"
#include "loopback-setup.h"
#include "parse-util.h"
#include "path-util.h"
#include "socket-util.h"
#include "sysctl-util.h"
#include "tests.h"

TEST_RET(loopback_setup) {
        int r;

        if (unshare(CLONE_NEWUSER | CLONE_NEWNET) < 0) {
                if (ERRNO_IS_PRIVILEGE(errno) || ERRNO_IS_NOT_SUPPORTED(errno))
                        return log_tests_skipped("lacking privileges or namespaces not supported");
                return log_error_errno(errno, "Failed to create user+network namespace: %m");
        }

        r = loopback_setup();
        if (ERRNO_IS_NEG_PRIVILEGE(r))
                return log_tests_skipped("lacking privileges");
        if (r < 0)
                return log_error_errno(r, "loopback: %m");

        log_info("> ipv6 main");
        /* <0 → fork error, ==0 → success, >0 → error in child */
        ASSERT_OK_ERRNO(system("ip -6 route show table main"));

        log_info("> ipv6 local");
        ASSERT_OK_ERRNO(system("ip -6 route show table local"));

        log_info("> ipv4 main");
        ASSERT_OK_ERRNO(system("ip -4 route show table main"));

        log_info("> ipv4 local");
        ASSERT_OK_ERRNO(system("ip -4 route show table local"));

#if ENABLE_RESOLVE
        _cleanup_free_ char *disable_ipv6 = NULL;

        /* loopback_setup() ignores the errors from adding the stub routes and rules when IPv6 is not
         * available, also when it is disabled on the loopback interface of this namespace */
        if (!socket_ipv6_is_supported() || find_executable("ip", /* ret_filename= */ NULL) < 0 ||
            sysctl_read_ip_property(AF_INET6, "lo", "disable_ipv6", &disable_ipv6) < 0 ||
            parse_boolean(disable_ipv6) != 0)
                log_info("> ipv6 DNS stub routes and rules: skipped, no IPv6 or no ip(8)");
        else {
                log_info("> ipv6 DNS stub routes");
                /* Without policy routing support, the kernel keeps local routes in the main table */
                ASSERT_OK_ZERO_ERRNO(system("ip -6 route show table all type local dev lo | grep '^local fc53:5353::5353 ' >/dev/null"));
                ASSERT_OK_ZERO_ERRNO(system("ip -6 route show table all type local dev lo | grep '^local fc53:5353::5354 ' >/dev/null"));

                if (system("ip -6 rule show 2>/dev/null | grep 'lookup local' >/dev/null") != 0)
                        log_info("> ipv6 DNS stub rules: skipped, no IPv6 policy routing");
                else {
                        log_info("> ipv6 DNS stub rules");
                        ASSERT_OK_ZERO_ERRNO(system("ip -6 rule show | grep '^32765:.*to fc53:5353::5353 lookup local' >/dev/null"));
                        ASSERT_OK_ZERO_ERRNO(system("ip -6 rule show | grep '^32765:.*to fc53:5353::5354 lookup local' >/dev/null"));
                        ASSERT_OK_ZERO_ERRNO(system("ip -6 rule show | grep 'to fc53:5353::5353 unreachable' >/dev/null"));
                        ASSERT_OK_ZERO_ERRNO(system("ip -6 rule show | grep 'to fc53:5353::5354 unreachable' >/dev/null"));
                }
        }
#endif

        return EXIT_SUCCESS;
}

static int intro(void) {
        log_show_color(true);
        return EXIT_SUCCESS;
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_INFO, intro);
