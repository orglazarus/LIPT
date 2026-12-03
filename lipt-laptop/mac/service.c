// SPDX-License-Identifier: MPL-2.0
// launchd owns the listener. Every admitted connection gets a fresh worker
// with its own utun, PF state and teardown. No executable paths cross the IPC.
#include <Security/Security.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <errno.h>
#include <fcntl.h>
#include <launch.h>
#include <libproc.h>
#include <poll.h>
#include <spawn.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/stat.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include "service.h"

static int installed_signature(int fd) {
    audit_token_t token;
    socklen_t len = sizeof token;
    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &len) || len != sizeof token) return 0;
    CFDataRef audit = CFDataCreate(NULL, (const UInt8 *)&token, sizeof token);
    if (!audit) return 0;
    const void *keys[] = { kSecGuestAttributeAudit }, *values[] = { audit };
    CFDictionaryRef attributes = CFDictionaryCreate(NULL, keys, values, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFURLRef path = CFURLCreateWithFileSystemPath(NULL, CFSTR(LIPT_RUNTIME "lipt-session"),
        kCFURLPOSIXPathStyle, false);
    SecCodeRef client = NULL;
    SecStaticCodeRef installed = NULL;
    CFDictionaryRef liveInfo = NULL, diskInfo = NULL;
    int valid = 0;
    if (attributes && path &&
        SecCodeCopyGuestWithAttributes(NULL, attributes, kSecCSDefaultFlags, &client) == errSecSuccess &&
        SecCodeCheckValidity(client, kSecCSDefaultFlags, NULL) == errSecSuccess &&
        SecStaticCodeCreateWithPath(path, kSecCSDefaultFlags, &installed) == errSecSuccess &&
        SecCodeCopySigningInformation(client, kSecCSSigningInformation, &liveInfo) == errSecSuccess &&
        SecCodeCopySigningInformation(installed, kSecCSSigningInformation, &diskInfo) == errSecSuccess) {
        CFDataRef live = CFDictionaryGetValue(liveInfo, kSecCodeInfoUnique);
        CFDataRef disk = CFDictionaryGetValue(diskInfo, kSecCodeInfoUnique);
        valid = live && disk && CFEqual(live, disk);
    }
    if (liveInfo) CFRelease(liveInfo);
    if (diskInfo) CFRelease(diskInfo);
    if (installed) CFRelease(installed);
    if (client) CFRelease(client);
    if (path) CFRelease(path);
    if (attributes) CFRelease(attributes);
    CFRelease(audit);
    return valid;
}

static int installed_owner(uid_t uid) {
    int fd = open(LIPT_RUNTIME "owner.uid", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    struct stat st;
    char data[32], expected[32];
    int length = snprintf(expected, sizeof expected, "%u\n", uid);
    int ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == 0 &&
        !(st.st_mode & 0022) && st.st_size == length &&
        read(fd, data, sizeof data) == length && !memcmp(data, expected, length);
    close(fd);
    return ok;
}

int lipt_console_broker(int fd, uid_t *uid) {
    pid_t pid;
    socklen_t len = sizeof pid;
    char executable[PROC_PIDPATHINFO_MAXSIZE];
    gid_t gid;
    if (getpeereid(fd, uid, &gid) || *uid == 0 ||
        getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) || len != sizeof pid || pid <= 0 ||
        proc_pidpath(pid, executable, sizeof executable) <= 0 ||
        strcmp(executable, LIPT_RUNTIME "lipt-session")) return 0;
    uid_t console;
    CFStringRef user = SCDynamicStoreCopyConsoleUser(NULL, &console, NULL);
    if (!user) return 0;
    CFRelease(user);
    return *uid == console && installed_owner(*uid) && installed_signature(fd);
}

static int spawn_worker(int peer) {
    posix_spawn_file_actions_t actions;
    int e = posix_spawn_file_actions_init(&actions);
    if (e) return e;
    e = posix_spawn_file_actions_adddup2(&actions, peer, 3);
    if (!e && peer != 3) e = posix_spawn_file_actions_addclose(&actions, peer);
    char *args[] = { LIPT_RUNTIME "lipt-network", "--connection", NULL };
    char *env[] = { "PATH=/usr/bin:/bin:/usr/sbin:/sbin", NULL };
    pid_t child;
    if (!e) e = posix_spawn(&child, args[0], &actions, NULL, args, env);
    posix_spawn_file_actions_destroy(&actions);
    return e;
}

int lipt_service(void) {
    int *sockets = NULL;
    size_t count = 0;
    if (geteuid() || launch_activate_socket("Listener", &sockets, &count) || count != 1) return 1;
    int listener = sockets[0];
    free(sockets);
    if (fcntl(listener, F_SETFD, FD_CLOEXEC)) return 1;
    unsigned workers = 0;
    for (;;) {
        while (waitpid(-1, NULL, WNOHANG) > 0) workers--;
        struct pollfd event = { listener, POLLIN, 0 };
        int n = poll(&event, 1, workers ? 1000 : 30000);
        if (!n && !workers) return 0;
        if (!n || (n < 0 && errno == EINTR)) continue;
        if (n < 0 || !(event.revents & POLLIN)) return 1;
        int peer = accept(listener, NULL, NULL);
        if (peer < 0) { if (errno == EINTR || errno == ECONNABORTED) continue; return 1; }
        uid_t uid;
        if (workers < 8 && !fcntl(peer, F_SETFD, FD_CLOEXEC) && lipt_console_broker(peer, &uid) &&
            !spawn_worker(peer)) workers++;
        close(peer);
    }
}
