// SPDX-License-Identifier: MPL-2.0
#include <SystemConfiguration/SystemConfiguration.h>
#include <stdio.h>
#include <unistd.h>

#define BACKUP CFSTR("LIPTPersonalDNSRestore")
#define ADDRESSES kSCPropNetDNSServerAddresses
/* The backup and DNS change share one preferences commit. A subsequent startup
 * recovers them after an unclean shutdown, before configuring a new service. */
static int update(CFStringRef serviceID, CFArrayRef servers) {
    int ok=0, locked=0;
    SCPreferencesRef prefs=SCPreferencesCreate(NULL,CFSTR("LIPT DNS"),NULL);
    SCNetworkServiceRef service=NULL;
    SCNetworkProtocolRef protocol=NULL;
    CFMutableDictionaryRef config=NULL, backup=NULL;
    if(!prefs || !(locked=SCPreferencesLock(prefs,true)))goto done;
    CFDictionaryRef saved=SCPreferencesGetValue(prefs,BACKUP);
    if(!serviceID){
        if(!saved){ok=1;goto done;}
        if(CFGetTypeID(saved)!=CFDictionaryGetTypeID())goto done;
        serviceID=CFDictionaryGetValue(saved,CFSTR("Service"));
    }else if(saved)goto done;
    if(!serviceID || CFGetTypeID(serviceID)!=CFStringGetTypeID())goto done;
    service=SCNetworkServiceCopy(prefs,serviceID);
    if(!service)goto done;
    protocol=SCNetworkServiceCopyProtocol(service,kSCNetworkProtocolTypeDNS);
    if(!protocol)goto done;
    CFDictionaryRef current=SCNetworkProtocolGetConfiguration(protocol);
    config=current?CFDictionaryCreateMutableCopy(NULL,0,current):
        CFDictionaryCreateMutable(NULL,0,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    CFTypeRef before=CFDictionaryGetValue(config,ADDRESSES);
    if(servers){
        backup=CFDictionaryCreateMutable(NULL,0,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
        CFDictionarySetValue(backup,CFSTR("Service"),serviceID);
        CFDictionarySetValue(backup,CFSTR("Installed"),servers);
        if(before)CFDictionarySetValue(backup,CFSTR("Original"),before);
        if(!SCPreferencesSetValue(prefs,BACKUP,backup))goto done;
        CFDictionarySetValue(config,ADDRESSES,servers);
        if(!SCNetworkProtocolSetConfiguration(protocol,config))goto done;
    }else{
        CFTypeRef ours=CFDictionaryGetValue(saved,CFSTR("Installed"));
        if(!ours)goto done;
        if(before && CFEqual(before,ours)){
            CFTypeRef old=CFDictionaryGetValue(saved,CFSTR("Original"));
            if(old)CFDictionarySetValue(config,ADDRESSES,old);
            else CFDictionaryRemoveValue(config,ADDRESSES);
            if(!SCNetworkProtocolSetConfiguration(protocol,config))goto done;
        }
        if(!SCPreferencesRemoveValue(prefs,BACKUP))goto done;
    }
    ok=SCPreferencesCommitChanges(prefs) && SCPreferencesApplyChanges(prefs);
done:
    if(!ok)fprintf(stderr,"DNS preferences: %s\n",SCErrorString(SCError()));
    if(backup)CFRelease(backup);
    if(config)CFRelease(config);
    if(protocol)CFRelease(protocol);
    if(service)CFRelease(service);
    if(locked)SCPreferencesUnlock(prefs);
    if(prefs)CFRelease(prefs);
    return ok;
}
int dns_restore(void){return update(NULL,NULL);}
int dns_install(SCDynamicStoreRef store,CFStringRef serviceID){
    const void *values[]={CFSTR("127.0.0.1")};
    CFArrayRef servers=CFArrayCreate(NULL,values,1,&kCFTypeArrayCallBacks);
    int applied=update(serviceID,servers),effective=0;
    for(int i=0;applied && !effective && i<80;i++){
        CFDictionaryRef dns=SCDynamicStoreCopyValue(store,CFSTR("State:/Network/Global/DNS"));
        if(dns){
            CFTypeRef addresses=CFDictionaryGetValue(dns,ADDRESSES);
            effective=addresses && CFEqual(addresses,servers);
            CFRelease(dns);
        }
        if(!effective)usleep(100000);
    }
    CFRelease(servers);
    return effective;
}
