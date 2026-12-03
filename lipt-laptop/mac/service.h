// SPDX-License-Identifier: MPL-2.0
#ifndef LIPT_SERVICE_H
#define LIPT_SERVICE_H
#define LIPT_RUNTIME "/Library/Application Support/LIPT/Runtime/"
#define LIPT_NETWORK_SOCKET "/private/var/run/local.lipt.network.sock"
#define LIPT_OPEN_SESSION 'S'
#define LIPT_RELEASE_GUARD 'R'
int lipt_service(void);
int lipt_console_broker(int fd, uid_t *uid);
#endif
