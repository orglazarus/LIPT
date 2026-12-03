// SPDX-License-Identifier: MPL-2.0
package local.lipt.mobile;

import android.content.Context;
import android.net.*;
import android.os.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.*;
import org.json.*;

// Two bounded private segments. Only explicit, structured fields enter the journal.
final class Journal {
    private static final ExecutorService queue=Executors.newSingleThreadExecutor();
    private static final long LIMIT=256*1024;
    private static volatile String problem="";
    static volatile long up,down,since;
    static volatile int reconnects;
    private static String session="";
    private static long baseUp,baseDown,firstAttempt,lastSample;
    private static int attempts;
    private static File file(Context c,String name){return new File(c.getNoBackupFilesDir(),name);}
    static String network(Context c){
        ConnectivityManager cm=c.getSystemService(ConnectivityManager.class);
        NetworkCapabilities cap=cm.getNetworkCapabilities(cm.getActiveNetwork());
        if(cap==null)return "none";
        boolean cell=cap.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),wifi=cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
        return cell && wifi?"mixed":cell?"cellular":wifi?"wifi":cap.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)?"ethernet":"unknown";
    }
    static synchronized void begin(Context c){
        session=UUID.randomUUID().toString();since=SystemClock.elapsedRealtime();
        up=down=baseUp=baseDown=lastSample=0;reconnects=attempts=0;firstAttempt=since;
        event(c,"start","os",Build.VERSION.SDK_INT);
    }
    static synchronized void attempt(Context c,int route,int reason){
        if(reason==0){
            firstAttempt=SystemClock.elapsedRealtime(); if(attempts++>0)reconnects++;
            baseUp=up;baseDown=down;
        }
        String[] names={"dial","peer_identity","timeout","socket","session_error"};
        event(c,names[reason],"route",route,"attempt",attempts);
    }
    static synchronized void ready(Context c){
        event(c,"ready","setup_ms",SystemClock.elapsedRealtime()-firstAttempt);
    }
    static synchronized void sample(Context c,long sent,long received){
        up=baseUp+sent;down=baseDown+received;
        long now=SystemClock.elapsedRealtime();
        if(now-lastSample>=15000){lastSample=now;event(c,"sample");}
    }
    static String error(){return problem;}
    static synchronized void event(Context context,String name,Object... fields){
        Context c=context.getApplicationContext();
        JSONObject obj=new JSONObject();
        try {
            obj.put("schema",1).put("utc",Instant.now().toString()).put("build",BuildConfig.VERSION_NAME)
                .put("session",session).put("event",name).put("network",network(c))
                .put("uplink_policy",Uplink.mode).put("cellular_socket_bound",Uplink.bound!=null)
                .put("session_ms",since==0?0:SystemClock.elapsedRealtime()-since)
                .put("up_bytes",up).put("down_bytes",down).put("reconnects",reconnects);
            for(int i=0;i<fields.length;i+=2)obj.put((String)fields[i],fields[i+1]);
        }catch(JSONException e){throw new IllegalArgumentException(e);}
        byte[] line=(obj.toString()+"\n").getBytes(StandardCharsets.UTF_8);
        queue.execute(()->{
            File current=file(c,"session.jsonl"),older=file(c,"session.previous.jsonl");
            try{
                if(current.length()+line.length>LIMIT)Files.move(current.toPath(),older.toPath(),java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                try(FileOutputStream out=new FileOutputStream(current,true)){out.write(line);}
                problem="";
            }catch(IOException e){problem="Ошибка записи журнала";android.util.Log.e("LIPT",problem);}
        });
    }
    static byte[] snapshot(Context c) throws Exception {
        return queue.submit(()->{
            if(!problem.isEmpty())throw new IOException(problem);
            ByteArrayOutputStream out=new ByteArrayOutputStream();
            for(String name:new String[]{"session.previous.jsonl","session.jsonl"}){
                File part=file(c,name);if(part.isFile())Files.copy(part.toPath(),out);
            }
            return out.toByteArray();
        }).get(5,TimeUnit.SECONDS);
    }
}
