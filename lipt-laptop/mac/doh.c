// SPDX-License-Identifier: MPL-2.0
// The privileged parent binds only loopback. DNS messages and TLS run as nobody.
#include <arpa/inet.h>
#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <mach-o/dyld.h>
#include <net/if.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define DNS_MAX 65535
#define THREADS 12
static unsigned tunnel;
static atomic_int running;
struct request {
    int tcp, fd;
    struct sockaddr_in peer;
    size_t size, received;
    unsigned char question[DNS_MAX], answer[DNS_MAX];
};

static int exact(int fd, void *data, size_t size, int writing){
    unsigned char *p=data;
    while(size){
        ssize_t n=writing?write(fd,p,size):read(fd,p,size);
        if(n<0 && errno==EINTR)continue;
        if(n<=0)return 0;
        p+=n;size-=(size_t)n;
    }
    return 1;
}
static size_t receive_body(char *ptr,size_t size,size_t count,void *context){
    struct request *r=context;
    if(size && count>(DNS_MAX-r->received)/size)return 0;
    size_t n=size*count;
    memcpy(r->answer+r->received,ptr,n);r->received+=n;
    return n;
}
static int scope_socket(void *unused,curl_socket_t fd,curlsocktype kind){
    // Refuse the connection if Darwin cannot constrain its IPv4 egress.
    return setsockopt(fd,IPPROTO_IP,IP_BOUND_IF,&tunnel,sizeof tunnel)==0?
        CURL_SOCKOPT_OK:CURL_SOCKOPT_ERROR;
}
static int exchange(struct request *r,const char *address){
    CURL *c=curl_easy_init();
    if(!c)return 0;
    struct curl_slist *resolve=curl_slist_append(NULL,address);
    struct curl_slist *headers=curl_slist_append(NULL,"Content-Type: application/dns-message");
    struct curl_slist *both=headers?curl_slist_append(headers,"Accept: application/dns-message"):NULL;
    long status=0;char *type=NULL;int valid=0;
    if(!resolve||!both)goto done;
#define OPT(k,v) do{if(curl_easy_setopt(c,k,v)!=CURLE_OK)goto done;}while(0)
    OPT(CURLOPT_URL,"https://dns.quad9.net/dns-query");
    OPT(CURLOPT_RESOLVE,resolve);OPT(CURLOPT_PROXY,"");OPT(CURLOPT_IPRESOLVE,CURL_IPRESOLVE_V4);
    OPT(CURLOPT_SOCKOPTFUNCTION,scope_socket);OPT(CURLOPT_NOSIGNAL,1L);
    OPT(CURLOPT_SSL_VERIFYPEER,1L);OPT(CURLOPT_SSL_VERIFYHOST,2L);
    OPT(CURLOPT_SSLVERSION,(long)CURL_SSLVERSION_TLSv1_2);
    OPT(CURLOPT_FOLLOWLOCATION,0L);OPT(CURLOPT_CONNECTTIMEOUT_MS,3500L);OPT(CURLOPT_TIMEOUT_MS,6000L);
    OPT(CURLOPT_HTTPHEADER,both);OPT(CURLOPT_POSTFIELDS,(char*)r->question);
    OPT(CURLOPT_POSTFIELDSIZE,(long)r->size);OPT(CURLOPT_WRITEFUNCTION,receive_body);
    OPT(CURLOPT_WRITEDATA,r);r->received=0;
    if(curl_easy_perform(c)==CURLE_OK &&
       curl_easy_getinfo(c,CURLINFO_RESPONSE_CODE,&status)==CURLE_OK && status==200 &&
       curl_easy_getinfo(c,CURLINFO_CONTENT_TYPE,&type)==CURLE_OK && type &&
       !strcasecmp(type,"application/dns-message") && r->received>=12 &&
       (r->answer[2]&0x80) && !memcmp(r->question,r->answer,2))valid=1;
done:
    curl_easy_cleanup(c);curl_slist_free_all(both?both:headers);curl_slist_free_all(resolve);
    return valid;
}
static void *handle(void *arg){
    struct request *r=arg;
    uint16_t length;
    if(r->tcp){
        if(!exact(r->fd,&length,2,0))goto done;
        r->size=ntohs(length);
        if(!exact(r->fd,r->question,r->size,0))goto done;
    }
    if(r->size<12 || (r->question[2]&0x80))goto done;
    int ok=exchange(r,"dns.quad9.net:443:9.9.9.9") || exchange(r,"dns.quad9.net:443:149.112.112.112");
    // Classic 512-byte UDP is safe even if the request omitted EDNS. Retry large answers over TCP.
    if(!ok || (!r->tcp && r->received>512)){
        memcpy(r->answer,r->question,12);
        r->answer[2]=0x80|(r->question[2]&0x79)|(ok?2:0);
        r->answer[3]=0x80|(ok?0:2);
        memset(r->answer+4,0,8);r->received=12;
        // Echo the single uncompressed question for SERVFAIL / truncated responses.
        size_t pos=12;
        while(pos<r->size && r->question[pos]>0 && r->question[pos]<=63)
            pos+=1+r->question[pos];
        if(r->question[4]==0 && r->question[5]==1 && pos+5<=r->size &&
           pos<267 && r->question[pos]==0){
            memcpy(r->answer+12,r->question+12,pos+5-12);
            r->answer[5]=1;r->received=pos+5;
        }
    }
    if(r->tcp){
        length=htons((uint16_t)r->received);
        if(exact(r->fd,&length,2,1))exact(r->fd,r->answer,r->received,1);
    }else{
        sendto(r->fd,r->answer,r->received,0,(struct sockaddr*)&r->peer,sizeof r->peer);
    }
done:
    if(r->tcp)close(r->fd);
    free(r);atomic_fetch_sub(&running,1);return NULL;
}

int doh_worker(const char *nic){
    struct passwd *pw=getpwnam("nobody");
    if(geteuid()!=0 || !pw || !pw->pw_uid || setgroups(0,NULL) ||
       setgid(pw->pw_gid) || setuid(pw->pw_uid) || geteuid()==0)return 2;
    if(strncmp(nic,"utun",4) || !(tunnel=if_nametoindex(nic)))return 2;
    if(curl_global_init(CURL_GLOBAL_DEFAULT)!=CURLE_OK)return 1;
    if(write(3,"R",1)!=1)return 1;
    struct pollfd fds[]={{0,POLLIN,0},{1,POLLIN,0},{3,POLLIN,0}};
    for(;;){
        // Keep queued TCP handshakes and UDP datagrams in the kernel until
        // a worker is available. The lifetime channel must always stay live.
        int full=atomic_load(&running)>=THREADS;
        fds[0].events=fds[1].events=full?0:POLLIN;
        int n=poll(fds,3,full?25:-1);
        if(n<0){if(errno==EINTR)continue;return 1;}
        if(fds[2].revents)return 0; // Parent died or closed its lifetime pipe.
        for(int i=0;i<2 && atomic_load(&running)<THREADS;i++)if(fds[i].revents&POLLIN){
            struct request *r=calloc(1,sizeof *r);
            if(!r)return 1;
            r->tcp=i;r->fd=i;
            if(i){
                r->fd=accept(i,NULL,NULL);
                if(r->fd<0){free(r);continue;}
                struct timeval tv={.tv_sec=4};
                int on=1;
                if(setsockopt(r->fd,SOL_SOCKET,SO_NOSIGPIPE,&on,sizeof on)||
                   setsockopt(r->fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv)||
                   setsockopt(r->fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof tv)){close(r->fd);free(r);return 1;}
            }else{
                socklen_t len=sizeof r->peer;
                ssize_t received=recvfrom(i,r->question,DNS_MAX,0,(struct sockaddr*)&r->peer,&len);
                if(received<0){free(r);continue;}r->size=(size_t)received;
            }
            pthread_t t;atomic_fetch_add(&running,1);
            if(pthread_create(&t,NULL,handle,r)){if(i)close(r->fd);free(r);return 1;}
            pthread_detach(t);
        }
    }
}

static pid_t worker=-1;
static int lifetime=-1;
int doh_start(const char *nic){
    char executable[4096];uint32_t len=sizeof executable;
    if(_NSGetExecutablePath(executable,&len))return 0;
    int fd_limit=getdtablesize();
    struct sockaddr_in sa={.sin_len=sizeof sa,.sin_family=AF_INET,.sin_port=htons(53),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    int sockets[]={socket(AF_INET,SOCK_DGRAM,0),socket(AF_INET,SOCK_STREAM,0)};
    int life[2]={-1,-1};
    int reuse=1;
    if(sockets[1]<0 || setsockopt(sockets[1],SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof reuse))goto done;
    if(sockets[0]<0 || sockets[1]<0 || bind(sockets[0],(void*)&sa,sizeof sa) ||
       bind(sockets[1],(void*)&sa,sizeof sa) || listen(sockets[1],32) || socketpair(AF_UNIX,SOCK_STREAM,0,life))goto done;
    worker=fork();
    if(worker==0){
        if(dup2(sockets[0],0)<0 || dup2(sockets[1],1)<0 || dup2(life[0],3)<0)_exit(126);
        for(int fd=4;fd<fd_limit;fd++)close(fd);
        char *const env[]={"PATH=/usr/bin:/bin",NULL};
        execle(executable,executable,"--doh-worker",nic,(char*)NULL,env);_exit(127);
    }
    if(worker>0){lifetime=life[1];life[1]=-1;}
done:
    for(int i=0;i<2;i++){if(sockets[i]>=0)close(sockets[i]);if(life[i]>=0)close(life[i]);}
    if(worker<=0)return 0;
    struct pollfd ready={lifetime,POLLIN,0};char mark;
    return poll(&ready,1,5000)>0 && read(lifetime,&mark,1)==1 && mark=='R';
}
int doh_alive(void){
    if(worker<=0)return 0;
    int status;pid_t done;
    do{done=waitpid(worker,&status,WNOHANG);}while(done<0 && errno==EINTR);
    if(!done)return 1;
    worker=-1;return 0;
}
void doh_stop(void){
    if(lifetime>=0){close(lifetime);lifetime=-1;}
    if(worker>0){int status;while(waitpid(worker,&status,0)<0 && errno==EINTR){}worker=-1;}
}
