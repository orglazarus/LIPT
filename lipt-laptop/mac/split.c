// SPDX-License-Identifier: MPL-2.0
// Helper-owned listener and socket factory. Only the socket factory receives
// the disposable UID used by PF. Neither child runs as root after startup.
#include <SystemConfiguration/SystemConfiguration.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <net/if.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#define CORE "/Library/Application Support/LIPT/Runtime/lipt"
static int listener=-1,port;
static pid_t engine=-1,factory=-1;
static uid_t socket_uid;
static SCDynamicStoreRef proxy_store;
static CFStringRef proxy_key;
static void kill_child(pid_t *pid){
    if(*pid<=0)return;
    kill(*pid,SIGKILL);
    while(waitpid(*pid,NULL,0)<0 && errno==EINTR){}
    *pid=-1;
}
void split_pause(void){kill_child(&engine);kill_child(&factory);}
static void unset_proxy(void){
    // Releasing this dynamic-store session removes only keys owned by it.
    if(proxy_key){CFRelease(proxy_key);proxy_key=NULL;}
    if(proxy_store){CFRelease(proxy_store);proxy_store=NULL;}
}
void split_close(void){
    unset_proxy();split_pause();
    if(listener>=0){close(listener);listener=-1;}
}
static int prepare(void){
    if(listener>=0)return 1;
    struct sockaddr_in sa={.sin_len=sizeof sa,.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    listener=socket(AF_INET,SOCK_STREAM,0);
    socklen_t len=sizeof sa;
    if(listener<0||bind(listener,(void*)&sa,sizeof sa)||listen(listener,64)||
       getsockname(listener,(void*)&sa,&len))return 0;
    port=ntohs(sa.sin_port);
    for(int i=0;i<32;i++){
        unsigned id=1000000000U+arc4random_uniform(800000000);
        if(!getpwuid(id)){socket_uid=id;return 1;}
    }
    return 0;
}
static int enabled(CFDictionaryRef config,CFStringRef key){
    CFTypeRef value=CFDictionaryGetValue(config,key);
    if(!value)return 0;
    int n=0;
    return CFGetTypeID(value)!=CFNumberGetTypeID() || !CFNumberGetValue(value,kCFNumberIntType,&n) || n!=0;
}
int split_proxy_settings(CFStringRef service){
    unset_proxy();
    proxy_store=SCDynamicStoreCreate(NULL,CFSTR("LIPT temporary SOCKS settings"),NULL,NULL);
    if(!proxy_store || !service)return 0;
    CFDictionaryRef old=SCDynamicStoreCopyProxies(proxy_store);
    if(!old)return 0;
    CFStringRef modes[]={kSCPropNetProxiesHTTPEnable,kSCPropNetProxiesHTTPSEnable,kSCPropNetProxiesSOCKSEnable,
        kSCPropNetProxiesProxyAutoConfigEnable,kSCPropNetProxiesProxyAutoDiscoveryEnable};
    int conflict=0;for(size_t i=0;i<sizeof modes/sizeof *modes;i++)conflict|=enabled(old,modes[i]);
    CFRelease(old);
    if(conflict)return 0;
    proxy_key=SCDynamicStoreKeyCreateNetworkServiceEntity(NULL,kSCDynamicStoreDomainState,service,kSCEntNetProxies);
    int one=1;
    CFNumberRef on=CFNumberCreate(NULL,kCFNumberIntType,&one),num=CFNumberCreate(NULL,kCFNumberIntType,&port);
    const void *keys[]={kSCPropNetProxiesSOCKSEnable,kSCPropNetProxiesSOCKSProxy,kSCPropNetProxiesSOCKSPort};
    const void *values[]={on,CFSTR("127.0.0.1"),num};
    CFDictionaryRef cfg=CFDictionaryCreate(NULL,keys,values,3,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    // Session-scoped setting disappears even on SIGKILL. Never replace a foreign key.
    int ok=proxy_key && SCDynamicStoreAddTemporaryValue(proxy_store,proxy_key,cfg);
    CFRelease(cfg);CFRelease(on);CFRelease(num);
    for(int i=0;ok && i<40;i++){
        CFDictionaryRef now=SCDynamicStoreCopyProxies(proxy_store);
        if(now){
            CFNumberRef number=CFDictionaryGetValue(now,kSCPropNetProxiesSOCKSPort);
            CFStringRef host=CFDictionaryGetValue(now,kSCPropNetProxiesSOCKSProxy);
            int found=0;
            int match=enabled(now,kSCPropNetProxiesSOCKSEnable)&&host&&CFEqual(host,CFSTR("127.0.0.1"))
                &&number&&CFGetTypeID(number)==CFNumberGetTypeID()&&CFNumberGetValue(number,kCFNumberIntType,&found)&&found==port;
            CFRelease(now);if(match)return 1;
        }
        usleep(100000);
    }
    // In particular, do not remove an existing foreign key if add failed.
    if(!ok && proxy_key){CFRelease(proxy_key);proxy_key=NULL;}
    unset_proxy();return 0;
}
static void close_after(int first){int last=getdtablesize();for(int i=first;i<last;i++)close(i);}
static void drop(uid_t uid,gid_t gid){
    if(!uid||setgroups(0,NULL)||setgid(gid)||setuid(uid)||geteuid()!=uid)_exit(126);
}
static void factory_loop(int channel,unsigned index,pid_t parent){
    if(dup2(channel,3)<0)_exit(126);
    close_after(4);drop(socket_uid,socket_uid);
    for(;;){
        struct pollfd p={3,POLLIN,0};
        int n=poll(&p,1,250);
        if(getppid()!=parent || n<0)_exit(1);
        if(!n)continue;
        char family;
        if(recv(3,&family,1,0)!=1 || (family!='4' && family!='6'))_exit(1);
        int v4=family=='4',fd=socket(v4?AF_INET:AF_INET6,SOCK_STREAM,0);
        if(fd<0||fcntl(fd,F_SETFL,O_NONBLOCK)||
           setsockopt(fd,v4?IPPROTO_IP:IPPROTO_IPV6,v4?IP_BOUND_IF:IPV6_BOUND_IF,&index,sizeof index)){
            if(fd>=0)close(fd);
            if(send(3,"N",1,0)!=1)_exit(1);
            continue;
        }
        char byte='Y',aux[CMSG_SPACE(sizeof fd)]={0};
        struct iovec v={&byte,1};
        struct msghdr m={.msg_iov=&v,.msg_iovlen=1,.msg_control=aux,.msg_controllen=sizeof aux};
        struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof fd);
        memcpy(CMSG_DATA(c),&fd,sizeof fd);
        int sent=sendmsg(3,&m,0);close(fd);if(sent!=1)_exit(1);
    }
}
unsigned split_uid(void){return socket_uid;}
int split_alive(void){
    int status;
    if(engine<=0||factory<=0)return 0;
    if(waitpid(engine,&status,WNOHANG)!=0){engine=-1;return 0;}
    if(waitpid(factory,&status,WNOHANG)!=0){factory=-1;return 0;}
    return 1;
}
int split_start(uid_t uid,const char *nic,const char *physical,const char *hash){
    if(!prepare() || engine>0 || factory>0)return 0;
    struct passwd *pw=getpwuid(uid);char home[PATH_MAX+6];
    if(!pw || snprintf(home,sizeof home,"HOME=%s",pw->pw_dir)>=(int)sizeof home)return 0;
    gid_t gid=pw->pw_gid;int pair[2],ack[2];
    unsigned index=if_nametoindex(physical);pid_t parent=getpid();
    if(!index || socketpair(AF_UNIX,SOCK_DGRAM,0,pair) || pipe(ack))return 0;
    factory=fork();if(!factory){factory_loop(pair[0],index,parent);_exit(126);}
    if(factory>0)engine=fork();
    if(engine==0){
        int a=fcntl(pair[1],F_DUPFD,10),b=fcntl(listener,F_DUPFD,10),c=fcntl(ack[1],F_DUPFD,10);
        if(a<0||b<0||c<0||dup2(a,3)<0||dup2(b,4)<0||dup2(c,5)<0)_exit(126);
        if(dup2(STDOUT_FILENO,STDERR_FILENO)<0)_exit(126);
        close_after(6);drop(uid,gid);
        char *env[]={home,"PATH=/usr/bin:/bin",NULL};
        execle(CORE,CORE,"split-worker",nic,hash,(char*)NULL,env);_exit(127);
    }
    close(pair[0]);close(pair[1]);close(ack[1]);
    struct pollfd p={ack[0],POLLIN,0};char ok=0;
    int ready=engine>0 && poll(&p,1,8000)>0 && read(ack[0],&ok,1)==1 && ok=='Y';
    close(ack[0]);return ready;
}
