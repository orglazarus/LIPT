// SPDX-License-Identifier: MPL-2.0
package local.lipt.mobile;

import android.content.Context;
import android.net.*;
import android.os.SystemClock;
import android.util.Base64;
import org.json.JSONObject;
import javax.net.ssl.HttpsURLConnection;
import java.io.IOException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

final class RouteCheck {
    static JSONObject route(Context c)throws Exception {
        byte[] raw=new Identity(c).open();
        try{
            if(!TunnelService.validate(raw,null))throw new IOException("Недействующий профиль");
            JSONObject envelope=new JSONObject(new String(Base64.decode(new JSONObject(new String(raw,StandardCharsets.UTF_8))
                .getString("profile"),Base64.DEFAULT),StandardCharsets.UTF_8));
            return new JSONObject(envelope.getString("body"));
        }finally{Arrays.fill(raw,(byte)0);}
    }
    static String run(Context c)throws Exception {
        ConnectivityManager cm=c.getSystemService(ConnectivityManager.class);
        Network vpn=cm.getActiveNetwork();
        NetworkCapabilities cap=cm.getNetworkCapabilities(vpn);
        TunnelSession.Route active=TunnelService.readyRoute();
        if(active==null || TunnelService.status!=R.string.connected||vpn==null||cap==null||!cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
            throw new IOException("Требуется активный VPN");
        Network carrier=Uplink.bound;
        if(Uplink.enabled(c) && carrier==null)throw new IOException("Сотовый сокет не подтверждён");
        String expected=route(c).getJSONArray("routes").getJSONObject(active.index).getString("ip");
        String stage="dns";long start=SystemClock.elapsedRealtime();
        try{
            if(vpn.getAllByName("api4.ipify.org").length==0)throw new IOException("Пустой ответ DNS");
            long dns=SystemClock.elapsedRealtime()-start;
            stage="https";
            HttpsURLConnection http=(HttpsURLConnection)vpn.openConnection(new URL("https://api4.ipify.org/"),java.net.Proxy.NO_PROXY);
            http.setConnectTimeout(8000);http.setReadTimeout(8000);http.setUseCaches(false);http.setInstanceFollowRedirects(false);
            boolean match;
            try{
                if(http.getResponseCode()!=200)throw new IOException("Ошибка HTTPS");
                match=expected.equals(new String(Identity.read(http.getInputStream(),80),StandardCharsets.US_ASCII).trim());
            }finally{http.disconnect();}
            if(active!=TunnelService.readyRoute() || !vpn.equals(cm.getActiveNetwork()) || !java.util.Objects.equals(carrier,Uplink.bound))throw new IOException("Сеть сменилась во время измерения");
            Journal.event(c,"exit_check","matches_profile",match,"dns_ms",dns,"total_ms",SystemClock.elapsedRealtime()-start);
            return c.getString(match?(carrier==null?R.string.exit_ok:R.string.mobile_exit_ok):R.string.exit_wrong);
        }catch(Exception e){Journal.event(c,"check_failed","stage",stage,"type",e.getClass().getSimpleName());throw e;}
    }
}
