// SPDX-License-Identifier: MPL-2.0
#include <SystemConfiguration/SystemConfiguration.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <errno.h>
#include <string.h>

// Scope only the encrypted outer socket. A new dial resolves the uplink again.
int lipt_scope_ipv4(int fd) {
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("LIPT uplink"), NULL, NULL);
    if (!store) return ENETDOWN;
    CFDictionaryRef state = SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/IPv4"));
    CFRelease(store);
    if (!state) return ENETDOWN;
    CFStringRef primary = CFDictionaryGetValue(state, kSCDynamicStorePropNetPrimaryInterface);
    char name[IF_NAMESIZE];
    unsigned index = 0;
    if (primary && CFGetTypeID(primary) == CFStringGetTypeID()
        && CFStringGetCString(primary,name,sizeof name,kCFStringEncodingASCII)
        && strncmp(name,"utun",4) != 0)
        index = if_nametoindex(name);
    CFRelease(state);
    if (!index) return ENETUNREACH;
    return setsockopt(fd,IPPROTO_IP,IP_BOUND_IF,&index,sizeof index) == 0 ? 0 : errno;
}
