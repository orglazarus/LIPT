// SPDX-License-Identifier: MPL-2.0
package local.lipt.mobile;

import android.content.Context;
import android.net.*;
import android.os.ParcelFileDescriptor;
import java.io.IOException;

// Tracks the network chosen for the outer socket. A cellular-only session never
// falls back to the default network if the requested carrier is unavailable.
final class Uplink {
    private final TunnelService service;
    private final ConnectivityManager cm;
    private final boolean pinned;
    private Network available;
    private ConnectivityManager.NetworkCallback callback;
    private boolean closed;
    static volatile Network bound;
    static volatile String mode="auto";
    Uplink(TunnelService s){
        service=s;cm=s.getSystemService(ConnectivityManager.class);
        pinned=enabled(s);mode=pinned?"cellular":"auto";bound=null;
    }
    static boolean enabled(Context c){return c.getSharedPreferences("transport",0).getBoolean("cellular",false);}
    static void select(Context c,boolean cell){c.getSharedPreferences("transport",0).edit().putBoolean("cellular",cell).apply();}
    void start(){
        if(!pinned)return;
        NetworkRequest request=new NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build();
        ConnectivityManager.NetworkCallback cb=new ConnectivityManager.NetworkCallback(){
            @Override public void onAvailable(Network n){synchronized(Uplink.this){if(!closed)available=n;}}
            @Override public void onLost(Network n){synchronized(Uplink.this){
                if(closed)return;if(n.equals(available))available=null;
                if(n.equals(bound)){bound=null;Journal.event(service,"uplink_lost");}
            }}
        };
        cm.requestNetwork(request,cb);callback=cb;
    }
    synchronized boolean protect(int fd){
        if(closed||!service.protect(fd))return false;
        if(!pinned)return true;
        Network n=available;if(n==null){Journal.event(service,"cellular_unavailable");return false;}
        NetworkCapabilities cap=cm.getNetworkCapabilities(n);
        if(cap==null||!cap.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)||cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
            return false;
        try(ParcelFileDescriptor copy=ParcelFileDescriptor.fromFd(fd)){
            n.bindSocket(copy.getFileDescriptor());
            if(!service.setUnderlyingNetworks(new Network[]{n}))return false;
            bound=n;Journal.event(service,"socket_bound");return true;
        }catch(IOException e){Journal.event(service,"bind_failed","type",e.getClass().getSimpleName());return false;}
    }
    synchronized void close(){
        closed=true;if(callback!=null){cm.unregisterNetworkCallback(callback);callback=null;}
        available=null;bound=null;mode="auto";
    }
}
