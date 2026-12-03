// SPDX-License-Identifier: MPL-2.0
// Strict mode owns one PF anchor and one enable reference; it never flushes other states or rules.
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define ANCHOR "com.apple/000.LIPT"
#define RECORD "/var/run/lipt-pf.guard"
static int ctl(char *const args[],const char *rules,char *out,size_t cap,int diagnostics){
    FILE *in=tmpfile(), *result=tmpfile();
    if(!in||!result){if(in)fclose(in);if(result)fclose(result);return 0;}
    int ok=0,status;
    if(rules && fputs(rules,in)==EOF)goto done;
    if(fseek(in,0,SEEK_SET))goto done;
    pid_t pid=fork();
    if(pid<0)goto done;
    if(!pid){
        if(dup2(fileno(in),0)<0||dup2(fileno(result),1)<0)_exit(126);
        int err=diagnostics?fileno(result):open("/dev/null",O_WRONLY);
        if(err<0||dup2(err,2)<0)_exit(126);
        execv("/sbin/pfctl",args);_exit(127);
    }
    while(waitpid(pid,&status,0)<0){if(errno!=EINTR)goto done;}
    if(!WIFEXITED(status)||WEXITSTATUS(status))goto done;
    if(out){
        if(fseek(result,0,SEEK_SET))goto done;
        size_t n=fread(out,1,cap-1,result);out[n]=0;
        if(ferror(result))goto done;
        if(!feof(result) && fgetc(result)!=EOF)goto done;
        if(ferror(result))goto done;
    }
    ok=1;
done:
    fclose(in);fclose(result);return ok;
}
#define PF(...) (char*[]){ "pfctl", __VA_ARGS__, NULL }
static int load(const char *rules){return ctl(PF("-a",ANCHOR,"-f","-"),rules,NULL,0,0);}
static int preflight(int resuming){
    char output[16384],*save=NULL;
    if(!ctl(PF("-sr"),NULL,output,sizeof output,0)||
       !strstr(output,"anchor \"com.apple/*\" all\n"))return 0;
    if(!ctl(PF("-a","*","-sr"),NULL,output,sizeof output,0))return 0;
    int own=0;
    for(char *line=strtok_r(output,"\n",&save);line;line=strtok_r(NULL,"\n",&save)){
        while(*line==' ')line++;
        if(resuming && (!strncmp(line,"anchor \"000.LIPT\" ",18) || !strncmp(line,"anchor \"com.apple/000.LIPT\" ",28))){
            own=strchr(line,'{')!=NULL;continue;
        }
        if(own){if(!strcmp(line,"}"))own=0;continue;}
        if(!strncmp(line,"anchor ",7)||!strncmp(line,"scrub-anchor ",13)||!strcmp(line,"}"))continue;
        return 0; // Cannot guarantee ordering when another packet filter is active.
    }
    if(!ctl(PF("-v","-s","Interfaces"),NULL,output,sizeof output,0)||strstr(output,"skip"))return 0;
    return ctl(PF("-ss"),NULL,output,sizeof output,0)&&!output[0];
}
static int token_from(const char *s,char *token){
    size_t n=strspn(s,"0123456789");
    if(!n||n>20 || (s[n] && s[n]!='\n' && s[n]!='\r'))return 0;
    memcpy(token,s,n);token[n]=0;return 1;
}
int guard_release(void){
    int fd=open(RECORD,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return errno==ENOENT;
    char data[64]={0},token[24];ssize_t n=read(fd,data,sizeof data-1);close(fd);
    if(n<1||!token_from(data,token))return 0;
    if(!load("")||!ctl(PF("-X",token),NULL,NULL,0,0))return 0;
    return unlink(RECORD)==0;
}
int guard_hold(void){
    // No exception for the previous utun or transport socket survives disconnect/crash.
    return load("pass out quick on lo0 all no state\n"
                "pass out quick inet proto udp from any port 68 to any port 67 no state\n"
                "block drop out quick all\n");
}
static char base_rules[8192];
int guard_split(const char *physical, unsigned uid){
    if(!base_rules[0])return 0;
    char rules[9216];int n;
    if(!uid)n=snprintf(rules,sizeof rules,"%sblock drop out quick all\n",base_rules);
    else{
        if(!physical[0]||strlen(physical)>=IFNAMSIZ||strspn(physical,"abcdefghijklmnopqrstuvwxyz0123456789")!=strlen(physical)||
           !if_nametoindex(physical)||uid<1000000000U||uid>=1800000000U)return 0;
        n=snprintf(rules,sizeof rules,"%sblock drop out quick on %s proto tcp to any port { 53, 853 } user %u\n"
                   "pass out quick on %s proto tcp from any to any user %u flags any no state\nblock drop out quick all\n",
                   base_rules,physical,uid,physical,uid);
    }
    return n>0 && (size_t)n<sizeof rules && load(rules);
}
int guard_arm(const char *nic,unsigned uid,unsigned base,char *peers){
    if(strncmp(nic,"utun",4)||!nic[4]||strspn(nic+4,"0123456789")!=strlen(nic+4)||
       base<49152||base>65528)return 0;
    int resuming=access(RECORD,F_OK)==0;
    if(!preflight(resuming)){fprintf(stderr,"network helper: incompatible PF rules, skip flags or existing states\n");return 0;}
    char rules[8192],*save=NULL;
    int at=snprintf(rules,sizeof rules,
        "pass out quick on lo0 all no state\n"
        "pass out quick on %s inet from 192.0.2.1 to any no state\n"
        "pass out quick on %s inet6 from fd3a::1 to any no state\n"
        "pass out quick inet proto udp from any port 68 to any port 67 no state\n",nic,nic);
    int count=0;
    for(char *p=strtok_r(peers," ",&save);p;p=strtok_r(NULL," ",&save)){
        char *sep=strchr(p,':');struct in_addr ip;
        if(!sep||++count>16)return 0;
        *sep++=0;if(!*sep||strspn(sep,"0123456789")!=strlen(sep)||strlen(sep)>5)return 0;
        unsigned port=(unsigned)strtoul(sep,NULL,10);
        if(inet_pton(AF_INET,p,&ip)!=1||!port||port>65535)return 0;
        int n=snprintf(rules+at,sizeof rules-at,
            "pass out quick inet proto tcp from any port %u:%u to %s port %u user %u flags any no state\n",
            base,base+7,p,port,uid);
        if(n<0||(size_t)n>=sizeof rules-at)return 0;
        at+=n;
    }
    strlcpy(base_rules,rules,sizeof base_rules);
    if(!count||strlcat(rules,"block drop out quick all\n",sizeof rules)>=sizeof rules)return 0;
    if(!ctl(PF("-n","-a",ANCHOR,"-f","-"),rules,NULL,0,0))return 0;
    if(resuming){
        char info[8192];
        if(!ctl(PF("-s","info"),NULL,info,sizeof info,0)||!strstr(info,"Status: Enabled"))return 0;
        return load(rules);
    }
    int fd=open(RECORD,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0)return 0;
    char output[2048],token[24];int enabled=0,ok=0;
    if(!load(rules)||!ctl(PF("-E"),NULL,output,sizeof output,1))goto done;
    char *s=strstr(output,"Token :");if(!s)goto done;
    s+=7;while(*s==' '||*s=='\t')s++;
    if(!token_from(s,token))goto done;
    enabled=1;
    size_t n=strlen(token);
    if(write(fd,token,n)!=(ssize_t)n||fsync(fd))goto done;
    // Recheck for raced preexisting states after the rules have taken effect.
    if(!ctl(PF("-ss"),NULL,output,sizeof output,0)||output[0])goto done;
    ok=1;
done:
    close(fd);
    if(!ok){load("");if(enabled)ctl(PF("-X",token),NULL,NULL,0,0);unlink(RECORD);}
    return ok;
}
