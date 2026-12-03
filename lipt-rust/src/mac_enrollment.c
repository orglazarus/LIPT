// SPDX-License-Identifier: MPL-2.0
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdint.h>
#include <string.h>

// The client account holds no operator key. Route records are append-only under
// a service namespaced by the pinned issuer. Each generation is unique.
static CFMutableDictionaryRef query(CFStringRef service){
    CFMutableDictionaryRef d=CFDictionaryCreateMutable(NULL,0,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    if(d){
        CFDictionarySetValue(d,kSecClass,kSecClassGenericPassword);
        CFDictionarySetValue(d,kSecAttrService,service);
    }
    return d;
}
static OSStatus copy_data(CFTypeRef value,uint8_t *out,size_t *size){
    if(!value||CFGetTypeID(value)!=CFDataGetTypeID())return errSecDecode;
    CFIndex n=CFDataGetLength(value);
    if(n<=0 || (size_t)n>*size)return errSecDecode;
    memcpy(out,CFDataGetBytePtr(value),n);*size=(size_t)n;
    return errSecSuccess;
}
int lipt_enrollment(uint8_t *out,size_t *size){
    CFMutableDictionaryRef d=query(CFSTR("LIPT.personal.v1"));
    if(!d)return errSecAllocate;
    CFDictionarySetValue(d,kSecAttrAccount,CFSTR("client"));
    CFDictionarySetValue(d,kSecReturnData,kCFBooleanTrue);
    CFTypeRef value=NULL;OSStatus rc=SecItemCopyMatching(d,&value);
    if(!rc)rc=copy_data(value,out,size);
    if(value)CFRelease(value);CFRelease(d);return rc;
}
int lipt_route_record(const char *service,const char *generation,uint8_t *data,size_t *size){
    CFStringRef s=CFStringCreateWithCString(NULL,service,kCFStringEncodingASCII);
    if(!s)return errSecAllocate;
    CFMutableDictionaryRef d=query(s);CFRelease(s);
    if(!d)return errSecAllocate;
    OSStatus rc=errSecAllocate;
    if(generation){
        CFStringRef g=CFStringCreateWithCString(NULL,generation,kCFStringEncodingASCII);
        CFDataRef v=CFDataCreate(NULL,data,*size);
        if(g && v){
            CFDictionarySetValue(d,kSecAttrAccount,g);CFDictionarySetValue(d,kSecValueData,v);
            rc=SecItemAdd(d,NULL);
        }
        if(g)CFRelease(g);if(v)CFRelease(v);
    }else{
        CFDictionarySetValue(d,kSecMatchLimit,kSecMatchLimitAll);
        CFDictionarySetValue(d,kSecReturnAttributes,kCFBooleanTrue);
        CFTypeRef rows=NULL;rc=SecItemCopyMatching(d,&rows);
        CFStringRef best=NULL;
        if(!rc && (!rows || CFGetTypeID(rows)!=CFArrayGetTypeID()))rc=errSecDecode;
        if(!rc)for(CFIndex i=0;i<CFArrayGetCount(rows);i++){
            CFDictionaryRef row=CFArrayGetValueAtIndex(rows,i);
            CFStringRef gen=CFDictionaryGetValue(row,kSecAttrAccount);
            if(!gen || CFGetTypeID(gen)!=CFStringGetTypeID() || CFStringGetLength(gen)!=20){rc=errSecDecode;break;}
            if(!best || CFStringCompare(gen,best,0)==kCFCompareGreaterThan)best=gen;
        }
        if(!rc && !best)rc=errSecDecode;
        if(!rc){
            CFDictionaryRemoveValue(d,kSecReturnAttributes);CFDictionaryRemoveValue(d,kSecMatchLimit);
            CFDictionarySetValue(d,kSecAttrAccount,best);CFDictionarySetValue(d,kSecReturnData,kCFBooleanTrue);
            CFTypeRef v=NULL;rc=SecItemCopyMatching(d,&v);if(!rc)rc=copy_data(v,data,size);if(v)CFRelease(v);
        }
        if(rows)CFRelease(rows);
    }
    CFRelease(d);return rc;
}
