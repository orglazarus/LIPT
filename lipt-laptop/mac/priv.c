// SPDX-License-Identifier: MPL-2.0
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <arpa/inet.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <sys/file.h>
#include <libproc.h>
#include <fcntl.h>
#include <poll.h>
#include "service.h"

static char nic[IFNAMSIZ], physical[IFNAMSIZ], gateway[INET_ADDRSTRLEN];
static char hosts[16][INET_ADDRSTRLEN];
static unsigned host_count;
static int added[4], utun=-1;
static const char *blocks[]={"0.0.0.0/1","128.0.0.0/1","::/1","8000::/1"};
static SCDynamicStoreRef store;
int dns_install(SCDynamicStoreRef,CFStringRef);
int dns_restore(void);
int doh_start(const char*);
int doh_worker(const char*);
int doh_alive(void);
void doh_stop(void);
static CFStringRef dns_service;
static int restore_dns, guarded;
int guard_arm(const char*,unsigned,unsigned,char*);
int guard_release(void);
int guard_hold(void);

static char split_hash[65];
static uid_t console_uid;
static int split_running,split_routes[4];
static char split_v6_gateway[INET6_ADDRSTRLEN+IFNAMSIZ+2];
int split_start(uid_t,const char*,const char*,const char*);
void split_close(void);
void split_pause(void);
unsigned split_uid(void);
int split_alive(void);
int guard_split(const char*,unsigned);
int split_proxy_settings(CFStringRef);
static int command(const char *path, ...) {
    char *argv[20]={(char *)path}; va_list ap; va_start(ap,path);
    for(int i=1;i<19;i++) {argv[i]=va_arg(ap,char *); if(!argv[i])break;}
    va_end(ap);pid_t p=fork();if(p<0)return -1;
    if(p==0){execv(path,argv);_exit(127);}
    int s;while(waitpid(p,&s,0)<0){if(errno!=EINTR)return -1;}
    return WIFEXITED(s)?WEXITSTATUS(s):-1;
}
static void fail(const char *msg){fprintf(stderr,"network helper: %s (%d)\n",msg,errno);exit(1);}
static void cleanup(void) {
    if(guarded && !guard_hold())fprintf(stderr,"network helper: could not narrow remaining guard rules\n");
    split_close();
    for(int i=3;i>=0;i--)if(split_routes[i])
        command("/sbin/route","-n","delete",i<2?"-inet":"-inet6","-ifscope",physical,"-net",blocks[i],
                i<2?gateway:split_v6_gateway,NULL);
    if(restore_dns && !dns_restore())fprintf(stderr,"Could not restore DNS preferences\n");
    doh_stop();
    if(dns_service)CFRelease(dns_service);
    for(int i=3;i>=0;i--)if(added[i])
        command("/sbin/route","-n","delete",i<2?"-inet":"-inet6","-net",blocks[i],"-interface",nic,NULL);
    while(host_count)command("/sbin/route","-n","delete","-inet","-ifscope",physical,
                             "-host",hosts[--host_count],gateway,NULL);
    if(utun>=0)close(utun);
}
static void interface_open(void) {
    utun=socket(PF_SYSTEM,SOCK_DGRAM,SYSPROTO_CONTROL);
    struct ctl_info ctl={0};strlcpy(ctl.ctl_name,UTUN_CONTROL_NAME,sizeof ctl.ctl_name);
    if(utun<0||ioctl(utun,CTLIOCGINFO,&ctl)<0)fail("utun control");
    struct sockaddr_ctl a={0};a.sc_len=sizeof a;a.sc_family=AF_SYSTEM;a.ss_sysaddr=AF_SYS_CONTROL;a.sc_id=ctl.ctl_id;
    if(connect(utun,(struct sockaddr*)&a,sizeof a))fail("utun connect");
    socklen_t n=sizeof nic;
    if(getsockopt(utun,SYSPROTO_CONTROL,UTUN_OPT_IFNAME,nic,&n))fail("utun name");
    if(command("/sbin/ifconfig",nic,"inet","192.0.2.1","192.0.2.2","mtu","1280","up",NULL) ||
       command("/sbin/ifconfig",nic,"inet6","fd3a::1","prefixlen","128","alias",NULL))fail("interface setup");
}
static void send_fd(int sock) {
    struct iovec v={nic,strlen(nic)};char control[CMSG_SPACE(sizeof(int))]={0};
    struct msghdr m={0};m.msg_iov=&v;m.msg_iovlen=1;m.msg_control=control;m.msg_controllen=sizeof control;
    struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c),&utun,sizeof utun);if(sendmsg(sock,&m,0)<0)fail("send utun");
}
static void install(char *addresses){
    store=SCDynamicStoreCreate(NULL,CFSTR("LIPT personal session"),NULL,NULL);
    if(!store)fail("dynamic store");
    CFDictionaryRef global=SCDynamicStoreCopyValue(store,CFSTR("State:/Network/Global/IPv4"));
    if(!global)fail("primary IPv4 service");
    CFStringRef service=CFDictionaryGetValue(global,CFSTR("PrimaryService"));
    if(!service)fail("primary service");
    CFStringRef iface=CFDictionaryGetValue(global,kSCDynamicStorePropNetPrimaryInterface);
    CFStringRef router=CFDictionaryGetValue(global,kSCPropNetIPv4Router);
    struct in_addr addr;
    if(!iface || !router || !CFStringGetCString(iface,physical,sizeof physical,kCFStringEncodingASCII)
       || !if_nametoindex(physical) || !CFStringGetCString(router,gateway,sizeof gateway,kCFStringEncodingASCII)
       || inet_pton(AF_INET,gateway,&addr)!=1)fail("physical IPv4 route");
    char *state=NULL;int has_local=0;
    for(char *ip=strtok_r(addresses," ",&state);ip;ip=strtok_r(NULL," ",&state)){
        if(host_count==16 || inet_pton(AF_INET,ip,&addr)!=1)fail("invalid gateway address");
        if((ntohl(addr.s_addr)>>24)==127){has_local=1;continue;}
        if(command("/sbin/route","-n","add","-inet","-ifscope",physical,"-host",ip,gateway,NULL))
            fail("scoped gateway route");
        strlcpy(hosts[host_count++],ip,INET_ADDRSTRLEN);
    }
    if(!host_count&&!has_local)fail("no signed gateway addresses");
    for(int i=0;i<4;i++){
        if(command("/sbin/route","-n","add",i<2?"-inet":"-inet6","-net",blocks[i],"-interface",nic,NULL))fail("split default route");
        added[i]=1;
    }
    if(!doh_start(nic))fail("cannot start loopback DoH service");
    dns_service=CFRetain(service);
    restore_dns=1;
    if(!dns_install(store,service))fail("default DNS did not switch");
    CFRelease(global);
}
static void split_paths(void){
    // Darwin's unscoped /1 utun routes shadow the physical default even for
    // IP_BOUND_IF sockets. Scoped /1 peers supply only the explicit uplink path.
    CFDictionaryRef v6=SCDynamicStoreCopyValue(store,CFSTR("State:/Network/Global/IPv6"));
    if(v6){
        CFStringRef router=CFDictionaryGetValue(v6,kSCPropNetIPv6Router);
        CFStringRef iface=CFDictionaryGetValue(v6,kSCDynamicStorePropNetPrimaryInterface);
        char name[IFNAMSIZ],via[INET6_ADDRSTRLEN];struct in6_addr ip;
        if(iface && router && CFStringGetCString(iface,name,sizeof name,kCFStringEncodingASCII) &&
           !strcmp(name,physical) && CFStringGetCString(router,via,sizeof via,kCFStringEncodingASCII) &&
           inet_pton(AF_INET6,via,&ip)==1){
            if(IN6_IS_ADDR_LINKLOCAL(&ip))snprintf(split_v6_gateway,sizeof split_v6_gateway,"%s%%%s",via,name);
            else strlcpy(split_v6_gateway,via,sizeof split_v6_gateway);
        }
        CFRelease(v6);
    }
    for(int i=0;i<(split_v6_gateway[0]?4:2);i++){
        if(command("/sbin/route","-n","add",i<2?"-inet":"-inet6","-ifscope",physical,"-net",blocks[i],
                   i<2?gateway:split_v6_gateway,NULL))fail("cannot install scoped physical split route");
        split_routes[i]=1;
    }
}
static void start_split(void){
    if(!split_start(console_uid,nic,physical,split_hash) || (guarded && !guard_split(physical,split_uid())))
        fail("split worker or scoped packet filter");
    split_running=1;
}
static void pause_split(void){
    if(guarded && !guard_split(physical,0))fail("close direct egress");
    split_pause();split_running=0;
}
static void refresh_uplink(void){
    CFDictionaryRef global=SCDynamicStoreCopyValue(store,CFSTR("State:/Network/Global/IPv4"));
    if(!global)return;
    CFStringRef iface=CFDictionaryGetValue(global,kSCDynamicStorePropNetPrimaryInterface);
    CFStringRef router=CFDictionaryGetValue(global,kSCPropNetIPv4Router);
    char next[IFNAMSIZ],via[INET_ADDRSTRLEN];struct in_addr ip;
    int valid=iface && router && CFStringGetCString(iface,next,sizeof next,kCFStringEncodingASCII)
        && CFStringGetCString(router,via,sizeof via,kCFStringEncodingASCII)
        && if_nametoindex(next) && strncmp(next,"utun",4) && inet_pton(AF_INET,via,&ip)==1;
    CFStringRef service=CFDictionaryGetValue(global,CFSTR("PrimaryService"));
    if(split_hash[0] && (!valid || !service || !CFEqual(service,dns_service) ||
        strcmp(next,physical) || strcmp(via,gateway)))fail("network changed during split session");
    if(valid && service && !CFEqual(service,dns_service)){
        if(!dns_restore()||!dns_install(store,service))fail("switch primary DoH service");
        CFRelease(dns_service);dns_service=CFRetain(service);
    }
    CFRelease(global);
    if(!valid || (!strcmp(next,physical)&&!strcmp(via,gateway)))return;
    // The transport socket is interface-scoped. Update only our original host routes.
    for(unsigned i=0;i<host_count;i++){
        if(!strcmp(next,physical) && !command("/sbin/route","-n","change","-inet","-ifscope",next,
            "-host",hosts[i],via,NULL))continue;
        if(command("/sbin/route","-n","add","-inet","-ifscope",next,"-host",hosts[i],via,NULL))
            fail("could not update scoped uplink");
        if(strcmp(next,physical))
            command("/sbin/route","-n","delete","-inet","-ifscope",physical,"-host",hosts[i],gateway,NULL);
    }
    strlcpy(physical,next,sizeof physical);strlcpy(gateway,via,sizeof gateway);
}
int main(int argc,char **argv){
    if(argc==3 && !strcmp(argv[1],"--doh-worker"))return doh_worker(argv[2]);
    if(argc!=2 || geteuid()!=0)return 2;
    signal(SIGPIPE,SIG_IGN);
    if(!strcmp(argv[1],"--launchd"))return lipt_service();
    if(strcmp(argv[1],"--connection"))return 2;
    const int ctl=3;
    uid_t uid;
    if(fcntl(ctl,F_SETFD,FD_CLOEXEC) || !lipt_console_broker(ctl,&uid))fail("untrusted session broker");
    struct pollfd first={ctl,POLLIN,0};char operation;
    if(poll(&first,1,5000)!=1 || read(ctl,&operation,1)!=1 ||
       (operation!=LIPT_OPEN_SESSION && operation!=LIPT_RELEASE_GUARD))return 2;
    int lock=open("/var/run/lipt-personal.lock",O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW,0600);
    if(lock<0 || flock(lock,LOCK_EX|LOCK_NB))fail("another VPN session is active or lock unavailable");
    if(operation==LIPT_RELEASE_GUARD){
        return guard_release() && write(ctl,"Y",1)==1 ? 0 : 1;
    }
    if(!dns_restore())fail("recover previous DNS settings");
    atexit(cleanup);interface_open();send_fd(ctl);
    char cmd;
    if(read(ctl,&cmd,1)!=1)return 1;
    if(cmd=='G'){
        char line[640];size_t used=0;
        while(used<sizeof line-1 && read(ctl,&cmd,1)==1 && cmd!='\n')line[used++]=cmd;
        if(cmd!='\n'||used==sizeof line-1)fail("incomplete guard request");
        line[used]=0;char *end;unsigned long base=strtoul(line,&end,10);
        if(*end!=' '||base>65528||!guard_arm(nic,uid,(unsigned)base,end+1))fail("cannot arm kernel filter");
        guarded=1;
        if(write(ctl,"Y",1)!=1||read(ctl,&cmd,1)!=1)return 1;

    }
    if(cmd=='S'){
        for(int i=0;i<64;i++)if(read(ctl,&split_hash[i],1)!=1||!strchr("0123456789abcdef",split_hash[i])||!split_hash[i])fail("split digest");
        if(read(ctl,&cmd,1)!=1||cmd!='\n'||read(ctl,&cmd,1)!=1)fail("split setup");
        console_uid=uid;
    }
    if(cmd!='A')return 1;
    char addresses[257];size_t used=0;
    for(;;){
        if(used==sizeof addresses-1 || read(ctl,&cmd,1)!=1)fail("incomplete gateway addresses");
        if(cmd=='\n')break;
        if(!strchr("0123456789. ",cmd)||!cmd)fail("invalid address character");
        addresses[used++]=cmd;
    }
    addresses[used]=0;
    install(addresses);
    if(split_hash[0]){
        split_paths();start_split();
        if(!split_proxy_settings(dns_service))fail("could not activate temporary system SOCKS settings");
    }
    if(write(ctl,"Y",1)!=1)return 1;
    for(;;){
        struct pollfd event={ctl,POLLIN,0};int n=poll(&event,1,1000);
        if(n<0){if(errno==EINTR)continue;fail("control poll");}
        if(split_running && !split_alive())fail("split worker stopped");
        if(!doh_alive())fail("local DoH resolver stopped");
        if(n==0){refresh_uplink();continue;}
        if(read(ctl,&cmd,1)!=1)break;
        if(!split_hash[0])fail("unexpected active-session command");
        if(cmd=='P' && split_running)pause_split();
        else if(cmd=='R' && !split_running)start_split();
        else fail("unexpected split state");
        if(write(ctl,"Y",1)!=1)break;
    }
    return 0;
}
