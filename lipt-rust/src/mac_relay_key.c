// SPDX-License-Identifier: MPL-2.0
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <string.h>

// Each enrolled operator Mac holds a relay root separate from its exit credential.
int lipt_relay_root(unsigned char out[32], int create) {
    const void *keys[]={kSecClass,kSecAttrService,kSecAttrAccount,kSecReturnData};
    const void *values[]={kSecClassGenericPassword,CFSTR("LIPT.personal.relay.v1"),CFSTR("root"),kCFBooleanTrue};
    CFDictionaryRef q=CFDictionaryCreate(NULL,keys,values,4,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    if(!q)return errSecAllocate;
    CFTypeRef data=NULL;
    OSStatus s=SecItemCopyMatching(q,&data);
    if(s==errSecItemNotFound && create){
        unsigned char bytes[32];s=SecRandomCopyBytes(kSecRandomDefault,sizeof bytes,bytes);
        if(!s){
            CFMutableDictionaryRef item=CFDictionaryCreateMutableCopy(NULL,0,q);
            CFDataRef secret=CFDataCreate(NULL,bytes,sizeof bytes);
            volatile unsigned char *wipe=bytes;
            for(size_t i=0;i<sizeof bytes;i++)wipe[i]=0;
            if(item && secret){
                CFDictionaryRemoveValue(item,kSecReturnData);
                CFDictionarySetValue(item,kSecValueData,secret);
                CFDictionarySetValue(item,kSecAttrAccessible,kSecAttrAccessibleWhenUnlockedThisDeviceOnly);
                s=SecItemAdd(item,NULL);
                if(s==errSecSuccess || s==errSecDuplicateItem)s=SecItemCopyMatching(q,&data);
            }else s=errSecAllocate;
            if(secret)CFRelease(secret);
            if(item)CFRelease(item);
        }
    }
    if(!s){
        if(data && CFGetTypeID(data)==CFDataGetTypeID() && CFDataGetLength((CFDataRef)data)==32)
            memcpy(out,CFDataGetBytePtr((CFDataRef)data),32);
        else s=errSecDecode;
    }
    if(data)CFRelease(data);
    CFRelease(q);return s;
}
