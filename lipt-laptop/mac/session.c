// SPDX-License-Identifier: MPL-2.0
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/poll.h>
#include <sys/time.h>
#include <mach-o/dyld.h>
#include <libgen.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include "service.h"
static volatile sig_atomic_t quitting, rotate;
static pid_t core=-1;
static int control=-1;
static char resources[PATH_MAX];
static void close_fds(int first){int last=getdtablesize();for(int fd=first;fd<last;fd++)close(fd);}
static void handler(int sig){if(sig==SIGUSR1)rotate=1;else quitting=1;}
static void finish(void){
    if(core>0){kill(core,SIGTERM);waitpid(core,NULL,0);}
    if(control>=0){
        // Wait for root cleanup before the GUI considers the session stopped.
        shutdown(control,SHUT_WR);
        struct pollfd end={control,POLLIN,0};
        (void)poll(&end,1,12000);
        close(control);
    }
}
static void die(const char *s){fprintf(stderr,"session: %s (%d)\n",s,errno);exit(1);}
static void sibling(char *out,const char *name){if(snprintf(out,PATH_MAX,"%s/%s",resources,name)>=PATH_MAX)die("path too long");}
static int service(char op){
    struct sockaddr_un addr={.sun_family=AF_UNIX};
    strlcpy(addr.sun_path,LIPT_NETWORK_SOCKET,sizeof addr.sun_path);
    int fd=socket(AF_UNIX,SOCK_STREAM,0);uid_t uid;gid_t gid;
    if(fd<0 || connect(fd,(struct sockaddr*)&addr,sizeof addr))
        die("служба LIPT недоступна; установите пакет этой версии");
    if(getpeereid(fd,&uid,&gid)||uid!=0)die("untrusted network service");
    struct timeval tv={20,0};
    if(fcntl(fd,F_SETFD,FD_CLOEXEC)||setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv)||
       write(fd,&op,1)!=1)die("network service request");
    return fd;
}
static int netfd(void){
    control=service(LIPT_OPEN_SESSION);
    char name[32]={0},buffer[CMSG_SPACE(sizeof(int))]={0};
    struct iovec v={name,sizeof(name)-1};struct msghdr m={0};m.msg_iov=&v;m.msg_iovlen=1;m.msg_control=buffer;m.msg_controllen=sizeof buffer;
    if(recvmsg(control,&m,0)<=0||m.msg_flags&MSG_CTRUNC)die("utun unavailable");
    struct cmsghdr *c=CMSG_FIRSTHDR(&m);if(!c||c->cmsg_type!=SCM_RIGHTS||c->cmsg_level!=SOL_SOCKET)die("missing utun descriptor");
    int result;memcpy(&result,CMSG_DATA(c),sizeof result);
    fprintf(stdout,"{\"event\":\"interface\",\"name\":\"%s\"}\n",name);fflush(stdout);return result;
}
int main(int argc, char **argv){
    int chain=0,strict=0,release=0;
    for(int i=1;i<argc;i++){
        if(!strcmp(argv[i],"--multihop"))chain=1;
        else if(!strcmp(argv[i],"--guard"))strict=1;
        else if(!strcmp(argv[i],"--release-guard"))release=1;
        else die("unknown session mode");
    }
    uint32_t sz=PATH_MAX;char self[PATH_MAX],absolute[PATH_MAX];pid_t owner=getppid();
    if(_NSGetExecutablePath(self,&sz)||!realpath(self,absolute))die("initialization");
    strlcpy(resources,dirname(absolute),sizeof resources);atexit(finish);
    signal(SIGPIPE,SIG_IGN);signal(SIGTERM,handler);signal(SIGINT,handler);signal(SIGUSR1,handler);signal(SIGUSR2,handler);
    if(release){
        control=service(LIPT_RELEASE_GUARD);
        char ok;
        if(read(control,&ok,1)!=1 || ok!='Y')die("guard release refused");
        return 0;
    }
    int gate[2];if(pipe(gate))die("guard pipe");
    char base[8];snprintf(base,sizeof base,"%u",49152+8*arc4random_uniform(2047));
    int tun=netfd(),events[2];if(pipe(events))die("process pipes");
    char binary[PATH_MAX];sibling(binary,"lipt");
    core=fork();if(core<0)die("engine process");if(!core){
        int ack=fcntl(gate[0],F_DUPFD_CLOEXEC,10);
        if(ack<0)_exit(126);
        if(dup2(events[1],1)<0||dup2(tun,3)<0)_exit(126);
        fcntl(3,F_SETFD,0);
        if(strict){if(dup2(ack,4)<0 || setenv("LIPT_GUARD_PORT_BASE",base,1))_exit(126);close_fds(5);}
        else{unsetenv("LIPT_GUARD_PORT_BASE");close_fds(4);}
        execl(binary,"lipt","managed",chain?"--personal-multihop":"--personal",(char*)NULL);_exit(127);}
    close(gate[0]);close(tun);close(events[1]);
    int active=0,paused=0;char hash[68]={0};char buf[4096], uplinks[258]={0};size_t used=0;
    while(!quitting && getppid()==owner){
        if(rotate){rotate=0;if(active)kill(core,SIGUSR1);}
        struct pollfd p[2]={{events[0],POLLIN,0},{control,POLLIN,0}};
        if(poll(p,2,250)<=0)continue;
        if(p[1].revents)die("network helper disconnected");
        if(!p[0].revents)continue;
        ssize_t n=read(events[0],buf+used,sizeof(buf)-used-1);if(n<=0)break;used+=n;buf[used]=0;
        char *line=buf,*end;
        while((end=strchr(line,'\n'))){*end=0;
            if(!active && !strncmp(line,"split ",6)){
                if(strlen(line+6)!=64||strspn(line+6,"0123456789abcdef")!=64)die("invalid split digest");
                snprintf(hash,sizeof hash,"S%s\n",line+6);line=end+1;continue;
            }
            if(strict && !active && !strncmp(line,"guard ",6)){
                size_t len=strlen(line+6);char req[640],ok;
                if(!len||len>480||strspn(line+6,"0123456789.: ")!=len)die("invalid guard endpoints");
                int sz=snprintf(req,sizeof req,"G%s %s\n",base,line+6);
                if(write(control,req,sz)!=sz||read(control,&ok,1)!=1||ok!='Y'||write(gate[1],"Y",1)!=1)die("guard not armed");
                puts("{\"event\":\"guarded\"}");fflush(stdout);
                line=end+1;continue;
            }
            if(!active && !strncmp(line,"uplinks ",8)){
                size_t len=strlen(line+8);
                if(!len || len>255 || strspn(line+8,"0123456789. ")!=len)die("invalid uplink list");
                snprintf(uplinks,sizeof uplinks,"A%s\n",line+8);
                line=end+1;continue;
            }
            if(!active&&strstr(line,"\"event\":\"ready\"")){
                if(hash[0] && write(control,hash,strlen(hash))!=(ssize_t)strlen(hash))die("split setup");
                char ok;if(!uplinks[0] || write(control,uplinks,strlen(uplinks))!=(ssize_t)strlen(uplinks)||read(control,&ok,1)!=1||ok!='Y')die("route or DNS setup failed");
                active=1;
            }else if(active && hash[0]){
                int recovery=!strcmp(line,"{\"event\":\"reconnecting\"}");
                int ready=strstr(line,"\"event\":\"ready\"")!=NULL;
                if((recovery&&!paused) || (ready&&paused)){
                    char ok;if(write(control,recovery?"P":"R",1)!=1||read(control,&ok,1)!=1||ok!='Y')die("split transition");
                    paused=recovery;
                }
            }
            puts(line);fflush(stdout);line=end+1;
        }
        used-=line-buf;memmove(buf,line,used);if(used==sizeof(buf)-1)die("oversized engine event");
    }
    if(!quitting&&getppid()==owner)die("engine stopped");
    return 0;
}
