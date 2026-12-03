// SPDX-License-Identifier: MPL-2.0
package local.lipt.mobile;

import android.app.*;
import android.content.*;
import android.net.VpnService;
import android.os.*;
import java.io.IOException;
import java.util.Arrays;

public final class TunnelService extends VpnService {
    static {System.loadLibrary("lipt_mobile");}
    static native boolean validate(byte[] config,byte[] old);
    private native boolean pump(byte[] config,int tun,int cancel);
    static final String STOP="local.lipt.mobile.STOP", CHANGE="local.lipt.mobile.CHANGE";
    static volatile int status=R.string.disconnected;
    static volatile boolean active;
    private static final String CHANNEL="tunnel";
    private final Handler ui=new Handler(Looper.getMainLooper());
    private ParcelFileDescriptor tun, cancel;
    private static volatile TunnelSession<Uplink> current;
    private final ThreadLocal<TunnelSession<Uplink>> worker = new ThreadLocal<>();
    public boolean protectUplink(int fd){
        TunnelSession<Uplink> own=worker.get();
        return own!=null && own.owns(current) && own.uplink.protect(fd);
    }
    static TunnelSession.Route readyRoute(){
        TunnelSession<Uplink> session=current;
        return session==null?null:session.route();
    }

    private void update(int message) {
        status=message;
        if(active) getSystemService(NotificationManager.class).notify(1,notification());
        sendBroadcast(new Intent(CHANGE).setPackage(getPackageName()));
    }
    private Notification notification(){
        PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,MainActivity.class),PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop=PendingIntent.getService(this,1,new Intent(this,TunnelService.class).setAction(STOP),PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this,CHANNEL).setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("LIPT").setContentText(getString(status)).setContentIntent(open).setOngoing(true)
            .addAction(new Notification.Action.Builder(null,getString(R.string.disconnect),stop).build()).build();
    }
    private void registerNotificationChannel(){
        getSystemService(NotificationManager.class).createNotificationChannel(
            new NotificationChannel(CHANNEL,getString(R.string.notification_channel),NotificationManager.IMPORTANCE_LOW));
    }
    @Override public void onConfigurationChanged(android.content.res.Configuration config){
        super.onConfigurationChanged(config);
        if(active){registerNotificationChannel();getSystemService(NotificationManager.class).notify(1,notification());}
    }
    @Override public int onStartCommand(Intent intent,int flags,int id){
        if(intent!=null && STOP.equals(intent.getAction())){shutdown();return START_NOT_STICKY;}
        if(active)return START_NOT_STICKY;
        registerNotificationChannel();
        Journal.begin(this);status=R.string.connecting;active=true;startForeground(1,notification());
        byte[] config=null;
        ParcelFileDescriptor[] ends=null;
        try{
            final TunnelSession<Uplink> own=new TunnelSession<>(new Uplink(this));
            current=own;own.uplink.start();
            config=new Identity(this).open();
            if(!validate(config,null))throw new IOException("Недействующий профиль");
            tun=new Builder().setSession("LIPT").setMtu(1280)
                .addAddress("192.0.2.1",32).addAddress("fd3a::1",128)
                .addRoute("0.0.0.0",0).addRoute("::",0)
                .addDnsServer("9.9.9.9").addDnsServer("149.112.112.112").establish();
            if(tun==null)throw new IOException("Разрешение VPN отозвано");
            ends=ParcelFileDescriptor.createPipe();cancel=ends[1];
            // The worker owns duplicates so revocation cannot reuse its descriptor numbers.
            final ParcelFileDescriptor dataFd=ParcelFileDescriptor.dup(tun.getFileDescriptor());
            final ParcelFileDescriptor readFd=ends[0];
            final byte[] enrollment=config;
            new Thread(()->{
                worker.set(own);
                try(dataFd;readFd){pump(enrollment,dataFd.getFd(),readFd.getFd());}
                catch(IOException e){android.util.Log.w("LIPT","Не удалось закрыть дескриптор VPN");}
                finally {worker.remove();Arrays.fill(enrollment,(byte)0);ui.post(()->{
                    if(active && own.owns(current)){own.state(false);Journal.event(this,"core_stopped");update(R.string.tunnel_stopped);}
                });}
            },"lipt-tunnel").start();
            update(status);
        }catch(Exception e){
            if(config!=null) Arrays.fill(config,(byte)0);
            if(ends!=null)closeFd(ends[0]);
            Journal.event(this,"setup_failed","type",e.getClass().getSimpleName());shutdown();update(R.string.connection_failed);
        }
        return START_NOT_STICKY;
    }
    // Called synchronously by the native runtime after the authenticated readiness probe.
    public void tunnelState(boolean ready){
        TunnelSession<Uplink> own=worker.get();
        ui.post(()->{
            if(!active || !own.owns(current))return;
            own.state(ready);
            if(ready)Journal.ready(this);else Journal.event(this,"disconnected");
            update(ready?R.string.connected:R.string.recovering);
        });
    }
    public void sample(long up,long down){
        TunnelSession<Uplink> own=worker.get();ui.post(()->{if(active && own.owns(current))Journal.sample(this,up,down);});
    }
    public void attempt(int route,int reason){
        TunnelSession<Uplink> own=worker.get();ui.post(()->{
            if(!active || !own.owns(current))return;
            if(reason==0)own.dial(route);
            Journal.attempt(this,route,reason);
        });
    }
    private static void closeFd(ParcelFileDescriptor fd){
        if(fd!=null)try{fd.close();}catch(IOException e){android.util.Log.w("LIPT","Ошибка закрытия VPN");}
    }
    private void shutdown(){
        if(active)Journal.event(this,"stop");active=false;TunnelSession<Uplink> own=current;current=null;if(own!=null)own.uplink.close();closeFd(cancel);cancel=null;closeFd(tun);tun=null;
        stopForeground(STOP_FOREGROUND_REMOVE);update(R.string.disconnected);stopSelf();
    }
    @Override public void onRevoke(){ui.post(()->{Journal.event(this,"revoked");shutdown();});}
    @Override public void onDestroy(){if(active)shutdown();super.onDestroy();}
}
