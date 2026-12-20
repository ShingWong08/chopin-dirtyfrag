/*
 * Temporary UID-gated su broker daemon entry point for DirtyFrag.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#define _GNU_SOURCE
#include "common/su_protocol.h"
#include "rootd/daemon_log.h"
#include "rootd/overlay.h"
#include "rootd/shell_session.h"

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <unistd.h>

/* Pending connection queue length for the abstract broker socket. */
#define LISTEN_BACKLOG 16

/* Default Android mount namespace (PID 1) where APEX modules such as ART are mounted. */
#define INIT_MOUNT_NS_PATH "/proc/1/ns/mnt"

static int startDaemon(void);
static void enterInitMountNamespace(void);
static int createServerSocket(void);
static int serveRequests(
    int serverFd
);

/**
 * Refuse to run unless invoked with uid 0 by the bootstrap binary.
 *
 * Returns:
 *     int: Startup status code (0 on success, 1 on failure).
 */
int main(void) {
    if (getuid() != 0) {
        dprintf(STDERR_FILENO, "rootd must be started by the root bootstrap\n");
        return 1;
    }

    return startDaemon();
}

/**
 * Fork the background broker, report readiness through a pipe, and accept clients.
 *
 * Returns:
 *     int: 0 when the broker is ready, 1 when startup failed.
 */
static int startDaemon(void) {
    int statusPipe[2];
    if (pipe2(statusPipe, O_CLOEXEC) != 0) {
        return 1;
    }

    pid_t daemonPid = fork();
    if (daemonPid < 0) {
        close(statusPipe[0]);
        close(statusPipe[1]);
        return 1;
    }

    if (daemonPid > 0) {
        close(statusPipe[1]);
        int startupStatus = 1;
        if (readAll(statusPipe[0], &startupStatus, sizeof(startupStatus)) != 0) {
            startupStatus = 1;
        }
        close(statusPipe[0]);
        return startupStatus;
    }

    close(statusPipe[0]);
    setsid();
    prctl(PR_SET_NAME, "dirtyfragd", 0, 0, 0);
    signal(SIGPIPE, SIG_IGN);

    int nullFd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (nullFd >= 0) {
        dup2(nullFd, STDIN_FILENO);
        dup2(nullFd, STDOUT_FILENO);
        dup2(nullFd, STDERR_FILENO);
        if (nullFd > STDERR_FILENO) {
            close(nullFd);
        }
    }

    clearLog();
    logLine("starting su broker");
    enterInitMountNamespace();
    int startupStatus = 1;
    if (setupSuOverlay() == 0) {
        int serverFd = createServerSocket();
        if (serverFd < 0) {
            logFailure("bind su broker socket");
        } else {
            startupStatus = 0;
            logLine("su broker ready; unknown UIDs are denied");
            writeAll(statusPipe[1], &startupStatus, sizeof(startupStatus));
            close(statusPipe[1]);
            if (serveRequests(serverFd) != 0) {
                logFailure("accept su connection");
            }
            close(serverFd);
            _exit(1);
        }
    }
    writeAll(statusPipe[1], &startupStatus, sizeof(startupStatus));
    close(statusPipe[1]);
    _exit(1);
}

/**
 * Switch into Android's default mount namespace (PID 1) so child processes
 * see mounted APEX modules such as /apex/com.android.art.
 */
static void enterInitMountNamespace(void) {
    int mountNsFd = open(INIT_MOUNT_NS_PATH, O_RDONLY | O_CLOEXEC);
    if (mountNsFd < 0) {
        logFailure("open init mount namespace");
        return;
    }

    if (setns(mountNsFd, CLONE_NEWNS) != 0) {
        logFailure("enter init mount namespace");
    } else if (chdir("/") < 0) {
        logFailure("change directory to root");
    }

    close(mountNsFd);
}

/**
 * Bind and listen on the abstract Unix domain socket for su clients.
 *
 * Returns:
 *     int: Listening socket descriptor, or -1 on failure.
 */
static int createServerSocket(void) {
    int serverFd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (serverFd < 0) {
        return -1;
    }

    struct sockaddr_un socketAddress;
    socklen_t addressLength = createSuSocketAddress(&socketAddress);
    if (bind(serverFd, (struct sockaddr *)&socketAddress, addressLength) != 0 ||
        listen(serverFd, LISTEN_BACKLOG) != 0) {
        close(serverFd);
        return -1;
    }

    return serverFd;
}

/**
 * Accept connections forever and fork one short-lived worker per client.
 *
 * Parameters:
 *     Mandatory:
 *         - serverFd (int): Listening broker socket.
 * Returns:
 *     int: -1 only on a fatal accept error.
 */
static int serveRequests(
    int serverFd
) {
    signal(SIGCHLD, SIG_IGN);
    for (;;) {
        int clientFd = accept4(serverFd, NULL, NULL, SOCK_CLOEXEC);
        if (clientFd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) {
                continue;
            }
            return -1;
        }

        pid_t workerPid = fork();
        if (workerPid < 0) {
            close(clientFd);
            continue;
        }
        if (workerPid == 0) {
            close(serverFd);
            signal(SIGCHLD, SIG_DFL);
            handleClient(clientFd);
            _exit(0);
        }
        close(clientFd);
    }
}
