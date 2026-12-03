// SPDX-License-Identifier: MPL-2.0
#include <Security/Security.h>
#include <arpa/inet.h>
#include <errno.h>
#include <libproc.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>

// The descriptor comes from the isolated socket factory. Its socket credential
// is distinct from the console user and is the only one permitted by the split PF rule.
int lipt_split_socket(int family) {
    char request=family==AF_INET?'4':'6', reply;
    if(send(3,&request,1,0)!=1)return -1;
    struct iovec vec={&reply,1};
    char aux[CMSG_SPACE(sizeof(int))]={0};
    struct msghdr m={.msg_iov=&vec,.msg_iovlen=1,.msg_control=aux,.msg_controllen=sizeof aux};
    if(recvmsg(3,&m,0)!=1)return -1;
    struct cmsghdr *c=CMSG_FIRSTHDR(&m);
    if(reply!='Y'||m.msg_flags&MSG_CTRUNC||!c||c->cmsg_level!=SOL_SOCKET||
       c->cmsg_type!=SCM_RIGHTS||c->cmsg_len!=CMSG_LEN(sizeof(int))){errno=ENETUNREACH;return -1;}
    int fd;memcpy(&fd,CMSG_DATA(c),sizeof fd);return fd;
}
// Do not allow the system proxy to be used as a path into a directly
// connected LAN, even when that LAN uses publicly allocated addresses.
int lipt_split_offlink(int family,const unsigned char *dest){
    struct ifaddrs *list=NULL;if(getifaddrs(&list))return 0;
    int ok=1;
    for(struct ifaddrs *i=list;i && ok;i=i->ifa_next){
        if(!i->ifa_addr||!i->ifa_netmask || i->ifa_addr->sa_family!=family ||
           !(i->ifa_flags&IFF_UP))continue;
        const unsigned char *a,*m;int n;
        if(family==AF_INET){
            a=(void*)&((struct sockaddr_in*)i->ifa_addr)->sin_addr;
            m=(void*)&((struct sockaddr_in*)i->ifa_netmask)->sin_addr;n=4;
        }else{
            a=(void*)&((struct sockaddr_in6*)i->ifa_addr)->sin6_addr;
            m=(void*)&((struct sockaddr_in6*)i->ifa_netmask)->sin6_addr;n=16;
        }
        int same=1,has_mask=0;
        for(int j=0;j<n;j++){has_mask|=m[j];if((dest[j]^a[j])&m[j])same=0;}
        if(same && has_mask)ok=0;
    }
    freeifaddrs(list);return ok;
}
static int owns(pid_t pid, unsigned short client,unsigned short listener) {
    int size=proc_pidinfo(pid,PROC_PIDLISTFDS,0,NULL,0);
    if(size<=0||size>4*1024*1024)return 0;
    struct proc_fdinfo *list=malloc(size);
    if(!list)return 0;
    int count=proc_pidinfo(pid,PROC_PIDLISTFDS,0,list,size)/(int)sizeof *list, match=0;
    for(int i=0;i<count && !match;i++){
        if(list[i].proc_fdtype!=PROX_FDTYPE_SOCKET)continue;
        struct socket_fdinfo f;
        if(proc_pidfdinfo(pid,list[i].proc_fd,PROC_PIDFDSOCKETINFO,&f,sizeof f)!=sizeof f ||
           f.psi.soi_kind!=SOCKINFO_TCP)continue;
        struct in_sockinfo *s=&f.psi.soi_proto.pri_tcp.tcpsi_ini;
        match=(s->insi_vflag&INI_IPV4) && s->insi_lport==htons(client) && s->insi_fport==htons(listener) &&
            s->insi_laddr.ina_46.i46a_addr4.s_addr==htonl(INADDR_LOOPBACK) &&
            s->insi_faddr.ina_46.i46a_addr4.s_addr==htonl(INADDR_LOOPBACK);
    }
    free(list);return match;
}
// Use the signed owner of the actual loopback TCP socket. An unsigned process,
// shared descriptor or unidentified networking helper provides no app evidence.
int lipt_split_owner(unsigned short client,unsigned short listener,char *id,size_t cap){
    int bytes=proc_listpids(PROC_UID_ONLY,getuid(),NULL,0);
    if(bytes<=0||bytes>4*1024*1024)return 0;
    bytes+=512*sizeof(pid_t);
    pid_t *pids=malloc(bytes), found=0;if(!pids)return 0;
    int used=proc_listpids(PROC_UID_ONLY,getuid(),pids,bytes);
    if(used<=0||used>=bytes){free(pids);return 0;}
    for(int i=0;i<used/(int)sizeof(pid_t);i++)if(pids[i]>0 && owns(pids[i],client,listener)){
        if(found){free(pids);return 0;}found=pids[i];
    }
    free(pids);if(!found)return 0;
    CFNumberRef num=CFNumberCreate(NULL,kCFNumberIntType,&found);
    if(!num)return 0;
    const void *keys[]={kSecGuestAttributePid},*vals[]={num};
    CFDictionaryRef attrs=CFDictionaryCreate(NULL,keys,vals,1,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    SecCodeRef code=NULL;SecRequirementRef req=NULL;CFDictionaryRef info=NULL;
    int ok=0;
    if(attrs && SecCodeCopyGuestWithAttributes(NULL,attrs,0,&code)==errSecSuccess &&
       SecRequirementCreateWithString(CFSTR("anchor apple generic"),0,&req)==errSecSuccess &&
       SecCodeCheckValidity(code,0,req)==errSecSuccess &&
       SecCodeCopySigningInformation(code,kSecCSSigningInformation,&info)==errSecSuccess){
        CFStringRef identifier=CFDictionaryGetValue(info,kSecCodeInfoIdentifier);
        CFStringRef team=CFDictionaryGetValue(info,kSecCodeInfoTeamIdentifier);
        char signer[80],bundle[512];
        if(identifier && CFStringGetCString(identifier,bundle,sizeof bundle,kCFStringEncodingUTF8)){
            if(team && CFStringGetCString(team,signer,sizeof signer,kCFStringEncodingUTF8)){
                int n=snprintf(id,cap,"%s:%s",signer,bundle);ok=n>0 && (size_t)n<cap;
            }else{
                SecRequirementRef apple=NULL;
                if(SecRequirementCreateWithString(CFSTR("anchor apple"),0,&apple)==errSecSuccess){
                    ok=SecCodeCheckValidity(code,0,apple)==errSecSuccess && strlcpy(id,bundle,cap)<cap;CFRelease(apple);
                }
            }
        }
    }
    if(info)CFRelease(info);if(req)CFRelease(req);if(code)CFRelease(code);if(attrs)CFRelease(attrs);CFRelease(num);
    return owns(found,client,listener) ? (ok ? 2 : 1) : 0;
}
