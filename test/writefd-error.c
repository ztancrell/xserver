/* SPDX-License-Identifier: X11 OR MIT OR AGPL-3.0-or-later
 *
 * Copyright © 2026 Enrico Weigelt, metux IT consult <info@metux.net>
 */

#undef NDEBUG

#include <dix-config.h>

#include <assert.h>
#include <errno.h>
#include <stdbool.h>

#include "dix/dix_priv.h"
#include "include/dixstruct.h"
#include "os/Xtrans.h"
#include "os/Xtransint.h"
#include "os/client_priv.h"
#include "os/io_priv.h"
#include "tests-common.h"

#if XTRANS_SEND_FDS
static int writefd_test_errno;
static bool writefd_test_inject_failure;

int __real__XSERVTransSendFd(XtransConnInfo ciptr, int fd, int do_close);
int __wrap__XSERVTransSendFd(XtransConnInfo ciptr, int fd, int do_close);

int
__wrap__XSERVTransSendFd(XtransConnInfo ciptr, int fd, int do_close)
{
    if (!writefd_test_inject_failure) {
        return __real__XSERVTransSendFd(ciptr, fd, do_close);
    }

    errno = writefd_test_errno;
    return -1;
}

static void
test_writefd_queue_failure_marks_client_exception(void)
{
    ClientRec client = { 0 };
    OsCommRec oc = { 0 };

    client.osPrivate = &oc;

    writefd_test_inject_failure = true;
    writefd_test_errno = ENOMEM;
    assert(WriteFdToClient(&client, 10, FALSE) < 0);
    assert(client.noClientException != Success);

    client.noClientException = Success;
    writefd_test_errno = EINVAL;
    assert(WriteFdToClient(&client, 10, FALSE) < 0);
    assert(client.noClientException == Success);
    writefd_test_inject_failure = false;
}

/* A client may have 4096 fds queued (MAX_QUEUED_FDS in os/Xtranssock.c). */
static void
test_writefd_room_for_several_fds(void)
{
    static struct _XtransConnFd queue[4096];
    struct _XtransConnInfo conn = { 0 };
    OsCommRec oc = { .trans_conn = &conn };
    ClientRec client = { .osPrivate = &oc };

    assert(CanWriteFdsToClient(&client, 4));

    for (int i = 0; i < 4094; i++) {
        queue[i].next = &queue[i + 1];
    }
    conn.send_fds = queue;      /* 4095 queued: room for one, not for two */
    assert(CanWriteFdsToClient(&client, 1));
    assert(!CanWriteFdsToClient(&client, 2));

    queue[4094].next = &queue[4095];    /* full */
    assert(!CanWriteFdsToClient(&client, 1));
}
#endif

const testfunc_t *
writefd_error_test(void)
{
    static const testfunc_t testfuncs[] = {
#if XTRANS_SEND_FDS
        test_writefd_queue_failure_marks_client_exception,
        test_writefd_room_for_several_fds,
#endif
        NULL,
    };

    return testfuncs;
}
