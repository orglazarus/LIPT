// SPDX-License-Identifier: MPL-2.0
#include <jni.h>
#include <stddef.h>
#include <stdint.h>
extern int lipt_mobile_check(const uint8_t *, size_t, const uint8_t *, size_t);
extern int lipt_mobile_run(const uint8_t *, size_t, int, int);

// The Rust runtime is single-threaded. All callbacks occur on the service worker.
static _Thread_local JNIEnv *env;
static _Thread_local jobject vpn;
static _Thread_local jmethodID protect_method, state_method, sample_method, attempt_method;

int lipt_android_protect(int fd) {
    if (!env || !vpn) return 0;
    jboolean ok=(*env)->CallBooleanMethod(env,vpn,protect_method,fd);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return 0; }
    return ok==JNI_TRUE;
}
void lipt_android_sample(int64_t up,int64_t down) {
    if (env && vpn) (*env)->CallVoidMethod(env,vpn,sample_method,(jlong)up,(jlong)down);
}
void lipt_android_attempt(int route,int reason) {
    if (env && vpn) (*env)->CallVoidMethod(env,vpn,attempt_method,(jint)route,(jint)reason);
}
void lipt_android_state(int ready) {
    if (env && vpn) (*env)->CallVoidMethod(env,vpn,state_method,(jboolean)ready);
}
JNIEXPORT jboolean JNICALL Java_local_lipt_mobile_TunnelService_validate(JNIEnv *e,jclass c,jbyteArray data,jbyteArray old) {
    if (!data) return JNI_FALSE;
    jbyte *p=(*e)->GetByteArrayElements(e,data,NULL);
    if (!p) return JNI_FALSE;
    jbyte *q=old?(*e)->GetByteArrayElements(e,old,NULL):NULL;
    int ok=(!old || q) && lipt_mobile_check((void*)p,(*e)->GetArrayLength(e,data),(void*)q,old?(*e)->GetArrayLength(e,old):0);
    if(q) (*e)->ReleaseByteArrayElements(e,old,q,JNI_ABORT);
    (*e)->ReleaseByteArrayElements(e,data,p,JNI_ABORT);
    return ok;
}
JNIEXPORT jboolean JNICALL Java_local_lipt_mobile_TunnelService_pump(JNIEnv *e,jobject self,jbyteArray data,jint tun,jint cancel) {
    jclass cl=(*e)->GetObjectClass(e,self);
    protect_method=(*e)->GetMethodID(e,cl,"protectUplink","(I)Z");
    state_method=(*e)->GetMethodID(e,cl,"tunnelState","(Z)V");
    sample_method=(*e)->GetMethodID(e,cl,"sample","(JJ)V");
    attempt_method=(*e)->GetMethodID(e,cl,"attempt","(II)V");
    if (!protect_method || !state_method || !sample_method || !attempt_method) return JNI_FALSE;
    jbyte *p=(*e)->GetByteArrayElements(e,data,NULL);
    if (!p) return JNI_FALSE;
    env=e; vpn=self;
    int ok=lipt_mobile_run((void*)p,(*e)->GetArrayLength(e,data),tun,cancel);
    vpn=NULL; env=NULL;
    (*e)->ReleaseByteArrayElements(e,data,p,JNI_ABORT);
    return ok;
}
