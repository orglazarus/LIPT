// SPDX-License-Identifier: MPL-2.0
package local.lipt.mobile;

import android.app.*;
import android.content.*;
import android.net.VpnService;
import android.os.*;
import android.view.*;
import android.widget.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.concurrent.*;
import org.json.*;

public final class MainActivity extends Activity {
    private static final int EXPORT=1,IMPORT=2,CONSENT=3,REPORT=4;
    private final ExecutorService io=Executors.newSingleThreadExecutor();
    private final Handler ui=new Handler(Looper.getMainLooper());
    private final Runnable tick=new Runnable(){public void run(){refresh();ui.postDelayed(this,2500);}};
    private Paper p;
    private TextView state,meter;
    private Button toggle,routeButton;
    private Paper.Grain grain;
    private Sheet sheet;
    private boolean busy;
    private int openSection;
    private String fingerprint="";
    private Boolean styledActive;
    private final BroadcastReceiver changes=new BroadcastReceiver(){public void onReceive(Context c,Intent i){refresh();}};
    @Override public void onCreate(Bundle b){super.onCreate(b);draw();loadFingerprint();
        if(b!=null && b.getInt("section")!=0)open(b.getInt("section"));}
    @Override protected void onSaveInstanceState(Bundle out){
        super.onSaveInstanceState(out);
        if(sheet!=null && sheet.isShowing())out.putInt("section",openSection);
    }
    private void loadFingerprint(){
        io.execute(()->{
            if(!new Identity(this).present())return;
            try{
                byte[] digest=java.security.MessageDigest.getInstance("SHA-256").digest(Identity.publicKey());
                String id=String.format(java.util.Locale.ROOT,"%02x%02x%02x%02x",digest[0],digest[1],digest[2],digest[3]);
                ui.post(()->fingerprint=id);
            }catch(Exception e){Journal.event(this,"key_read_failed","type",e.getClass().getSimpleName());}
        });
    }
    private void draw(){
        boolean systemDark=(getResources().getConfiguration().uiMode&48)==32;
        boolean dark=getPreferences(0).getBoolean("night",systemDark);p=new Paper(this,dark);
        getWindow().setStatusBarColor(android.graphics.Color.TRANSPARENT);getWindow().setNavigationBarColor(android.graphics.Color.TRANSPARENT);
        FrameLayout root=new FrameLayout(this);grain=p.new Grain();root.addView(grain,new FrameLayout.LayoutParams(-1,-1));
        ScrollView viewport=new ScrollView(this);viewport.setFillViewport(true);root.addView(viewport);
        LinearLayout main=p.stack();main.setPadding(p.dp(20),0,p.dp(20),p.dp(16));viewport.addView(main);
        root.setOnApplyWindowInsetsListener((v,in)->{android.graphics.Insets a=in.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout());
            viewport.setPadding(a.left,a.top,a.right,a.bottom);return in;});
        LinearLayout bar=new LinearLayout(this);bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.addView(p.button(getString(R.string.settings),false,false,()->open(R.string.settings)));bar.addView(new Space(this),new LinearLayout.LayoutParams(0,1,1));
        bar.addView(p.button(getString(R.string.journal),false,false,()->open(R.string.journal)));
        Button theme=p.button(dark?"☀":"◐",false,false,()->{getPreferences(0).edit().putBoolean("night",!dark).apply();draw();});
        theme.setContentDescription(dark?getString(R.string.theme_light):getString(R.string.theme_night));bar.addView(theme,p.lp(48,48));bar.setMinimumHeight(p.dp(56));main.addView(bar,p.lp(-1,-2));
        LinearLayout center=p.stack();center.setGravity(Gravity.CENTER_VERTICAL|Gravity.START);
        center.setPadding(p.dp(4),p.dp(36),p.dp(4),p.dp(36));center.setMinimumHeight(p.dp(230));
        main.addView(center,new LinearLayout.LayoutParams(-1,-2,1));
        state=p.text("",50,false);if(getResources().getConfiguration().getLayoutDirection()==View.LAYOUT_DIRECTION_LTR)state.setLetterSpacing(-.055f);state.setAccessibilityHeading(true);
        state.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);center.addView(state);
        p.gap(center,20);toggle=p.button("",false,true,this::toggleVpn);center.addView(toggle,p.lp(-2,-2));
        p.gap(center,14);meter=p.text("",12,true);meter.setTextColor(p.secondary);center.addView(meter);
        routeButton=row(getString(R.string.route),"",()->open(R.string.route));main.addView(routeButton);
        main.addView(row(getString(R.string.protocol),"LIPT/H2",()->open(R.string.protocol)));
        styledActive=null;setContentView(root);getWindow().getInsetsController().setSystemBarsAppearance(dark?0:24,24);refresh();
    }
    private Button row(String name,String value,Runnable click){
        Button b=p.button(getString(R.string.row_item,name,android.text.BidiFormatter.getInstance().unicodeWrap(value)),false,false,click);b.setGravity(Gravity.START|Gravity.CENTER_VERTICAL);
        b.setMinHeight(p.dp(56));return b;
    }
    private void refresh(){
        if(toggle==null)return;
        boolean on=TunnelService.active,has=new Identity(this).present();
        String phase=getString(TunnelService.status);
        if(!phase.contentEquals(state.getText()))state.setText(phase);
        String action=on?getString(R.string.disconnect):has?getString(R.string.connect):getString(R.string.import_profile);
        if(!action.contentEquals(toggle.getText()))toggle.setText(action);toggle.setEnabled(!busy);
        if(styledActive==null || styledActive!=on){toggle.setTextColor(on?p.bg:p.fg);toggle.setBackground(p.shape(on?p.fg:p.bg,32,true));styledActive=on;}
        String routeLabel=getString(R.string.row_item,getString(R.string.route),getString(has?R.string.one_hop:R.string.no_profile));
        if(!routeLabel.contentEquals(routeButton.getText()))routeButton.setText(routeLabel);
        meter.setVisibility(on?View.VISIBLE:View.GONE);
        if(on && (sheet==null || !sheet.isShowing())){long sec=(SystemClock.elapsedRealtime()-Journal.since)/1000;
            String duration=String.format(getResources().getConfiguration().getLocales().get(0),"%02d:%02d:%02d",sec/3600,sec/60%60,sec%60);
            meter.setText(getString(R.string.traffic_meter,duration,bytes(Journal.up),bytes(Journal.down))
                +(fingerprint.isEmpty()?"":"\n"+getString(R.string.key_id,android.text.BidiFormatter.getInstance().unicodeWrap(fingerprint))));}
        grain.invalidate();
    }
    private String bytes(long n){
        if(n<1024)return getString(R.string.unit_b,n);
        if(n<1048576)return getString(R.string.unit_kib,n/1024);
        return getString(R.string.unit_mib,n/1048576.0);
    }
    @Override protected void onStart(){
        super.onStart();IntentFilter f=new IntentFilter(TunnelService.CHANGE);
        if(Build.VERSION.SDK_INT>=33)registerReceiver(changes,f,Context.RECEIVER_NOT_EXPORTED);else registerReceiver(changes,f);
        ui.post(tick);
    }
    @Override protected void onStop(){ui.removeCallbacks(tick);unregisterReceiver(changes);super.onStop();}
    @Override protected void onDestroy(){io.shutdown();super.onDestroy();}
    private TextView info(String text,boolean mono){TextView v=p.text(text,mono?13:16,mono);v.setLineSpacing(p.dp(3),1f);sheet.content.addView(v);p.gap(sheet.content,14);return v;}
    private Button item(String t,Runnable click){Button b=p.button(t,false,true,click);sheet.content.addView(b);p.gap(sheet.content,8);return b;}
    private void open(int tab){
        if(sheet!=null)sheet.dismiss();openSection=tab;sheet=new Sheet(this,p,getString(tab));boolean has=new Identity(this).present(),off=!TunnelService.active;
        if(tab==R.string.route){
            if(has){
                TextView detail=info(getString(R.string.reading),true);
                job(()->{JSONObject prof=RouteCheck.route(this);JSONObject r=prof.getJSONArray("routes").getJSONObject(0);
                    String ip=r.getString("ip");
                    String endpoint=(ip.contains(":")?"["+ip+"]":ip)+":"+r.getInt("port");
                    String expiry=android.text.format.DateFormat.getDateFormat(this).format(new java.util.Date(prof.getLong("expires")*1000L));
                    android.text.BidiFormatter bidi=android.text.BidiFormatter.getInstance();
                    return bidi.unicodeWrap(endpoint)+"\n"+bidi.unicodeWrap(r.getString("name"))+"\n"+getString(R.string.expires,expiry);},detail);
            }else info(getString(R.string.profile_absent),false);
            item(getString(R.string.import_profile),this::importFile).setEnabled(off);
            item(getString(R.string.save_public),()->save(EXPORT,"LIPT-device.der","application/octet-stream"));
        }else if(tab==R.string.protocol){
            info("LIPT/H2",false);info(getString(R.string.protocol_detail),true);
        }else if(tab==R.string.settings){
            info(getString(R.string.network_select),false);
            Button selector=item(Uplink.enabled(this)?getString(R.string.mobile_only):getString(R.string.automatic),()->new AlertDialog.Builder(this)
                .setTitle(getString(R.string.network_select)).setSingleChoiceItems(new String[]{getString(R.string.automatic),getString(R.string.mobile_only)},
                Uplink.enabled(this)?1:0,(dialog,index)->{Uplink.select(this,index==1);dialog.dismiss();open(R.string.settings);}).show());
            selector.setEnabled(off);p.gap(sheet.content,12);
            info(getString(R.string.enrollment),false);
            item(getString(R.string.save_public),()->save(EXPORT,"LIPT-device.der","application/octet-stream"));
            if(has)item(getString(R.string.remove_registration),()->new AlertDialog.Builder(this).setTitle(getString(R.string.confirm_remove))
                .setMessage(getString(R.string.need_profile)).setNegativeButton(getString(R.string.cancel),null)
                .setPositiveButton(getString(R.string.remove),(dialog,which)->{
                    try{new Identity(this).remove();fingerprint="";sheet.dismiss();refresh();}catch(IOException e){notice(getString(R.string.remove_error));}
                }).show()).setEnabled(off);
        }else{
            TextView detail=info("",true);
            job(()->recent(),detail);
            TextView result=p.text("",14,false);
            Button check=item(getString(R.string.check_egress),()->{result.setText(getString(R.string.checking));job(()->RouteCheck.run(this),result);});
            check.setEnabled(TunnelService.status==R.string.connected);
            sheet.content.addView(result);p.gap(sheet.content,8);
            item(getString(R.string.save_report),()->save(REPORT,"LIPT-report-"+DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").format(LocalDateTime.now())+".jsonl","application/x-ndjson"));
            info(getString(R.string.journal_info),false);
        }
        sheet.show();
    }
    private String recent()throws Exception{
        String raw=new String(Journal.snapshot(this),StandardCharsets.UTF_8).trim();
        if(raw.isEmpty())return getString(R.string.no_events);
        String[] lines=raw.split("\n");StringBuilder b=new StringBuilder();
        for(int i=Math.max(0,lines.length-6);i<lines.length;i++){
            JSONObject row=new JSONObject(lines[i]);
            String time=DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault()).format(Instant.parse(row.getString("utc")));
            b.append(time).append("  ").append(LogLabels.event(this,row.getString("event"))).append(" · ").append(LogLabels.network(this,row.getString("network"))).append('\n');
        }
        return b.toString().trim();
    }
    private void job(Callable<String> op,TextView output){
        io.execute(()->{String value;try{value=op.call();}catch(Exception e){value=getString(R.string.check_failed,e.getClass().getSimpleName());}
            String finalValue=value;ui.post(()->{if(!isDestroyed())output.setText(finalValue);});});
    }
    private void importFile(){startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"),IMPORT);}
    private void save(int code,String name,String mime){startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).setType(mime).putExtra(Intent.EXTRA_TITLE,name),code);}
    private void toggleVpn(){
        if(TunnelService.active){startService(new Intent(this,TunnelService.class).setAction(TunnelService.STOP));return;}
        if(!new Identity(this).present()){importFile();return;}
        Intent consent=VpnService.prepare(this);if(consent!=null)startActivityForResult(consent,CONSENT);else startForegroundService(new Intent(this,TunnelService.class));
    }
    private void notice(String t){Toast.makeText(this,t,Toast.LENGTH_LONG).show();}
    @Override protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);if(result!=RESULT_OK)return;
        if(request==CONSENT){startForegroundService(new Intent(this,TunnelService.class));return;}
        if(data==null||data.getData()==null || (request!=IMPORT && request!=EXPORT && request!=REPORT))return;
        busy=true;refresh();io.execute(()->{
            String message;
            try{
                if(request==IMPORT){new Identity(this).install(Identity.read(getContentResolver().openInputStream(data.getData()),140000));message=getString(R.string.profile_verified);}
                else{byte[] bytes=request==EXPORT?Identity.publicKey():Journal.snapshot(this);
                    try(OutputStream out=getContentResolver().openOutputStream(data.getData(),"wt")){
                        if(out==null)throw new IOException("Документ недоступен");out.write(bytes);}
                    message=request==EXPORT?getString(R.string.key_saved):getString(R.string.report_saved);}
            }catch(Exception e){message=request==IMPORT?getString(R.string.registration_rejected):getString(R.string.save_error,e.getClass().getSimpleName());}
            final String text=message;ui.post(()->{if(isDestroyed())return;busy=false;notice(text);
                if(request==IMPORT){if(sheet!=null)sheet.dismiss();loadFingerprint();}refresh();});
        });
    }
}
