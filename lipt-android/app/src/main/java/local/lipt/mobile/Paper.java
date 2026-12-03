// SPDX-License-Identifier: MPL-2.0
package local.lipt.mobile;

import android.content.Context;
import android.graphics.*;
import android.graphics.drawable.GradientDrawable;
import android.os.PowerManager;
import android.view.*;
import android.widget.*;
import java.util.Random;

final class Paper {
    final Context ctx;
    final int bg,fg,secondary;
    final Typeface sans,mono;
    final boolean night;
    Paper(Context c,boolean dark){
        ctx=c;night=dark;bg=dark?0xff0b0b0c:0xfff4f3ef;fg=dark?0xfff4f4f2:0xff121213;secondary=dark?0xffaeaeaf:0xff575652;
        sans=Typeface.createFromAsset(c.getAssets(),"Inter.ttf");mono=Typeface.createFromAsset(c.getAssets(),"JetBrainsMono.ttf");
    }
    int dp(float v){return Math.round(v*ctx.getResources().getDisplayMetrics().density);}
    TextView text(String s,int size,boolean numeric){
        TextView t=new TextView(ctx);t.setText(s);t.setTextColor(fg);t.setTextSize(size);t.setTypeface(numeric?mono:sans);
        t.setFontFeatureSettings("tnum");t.setTextDirection(View.TEXT_DIRECTION_LOCALE);t.setFallbackLineSpacing(true);return t;
    }
    GradientDrawable shape(int color,int radius,boolean outline){
        GradientDrawable g=new GradientDrawable();g.setColor(color);g.setCornerRadius(dp(radius));
        if(outline)g.setStroke(dp(1),night?0xff666667:0xff93938f);
        return g;
    }
    Button button(String text,boolean solid,boolean outline,Runnable onClick){
        Button b=new Button(ctx);b.setText(text);b.setAllCaps(false);b.setTextSize(15);b.setTypeface(sans);
        b.setMinWidth(0);b.setMinimumWidth(0);b.setMinHeight(dp(48));b.setMinimumHeight(dp(48));
        b.setPadding(dp(14),dp(6),dp(14),dp(6));b.setStateListAnimator(null);
        b.setBackground(new android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(night?0x33ffffff:0x24000000),
            shape(solid?fg:android.graphics.Color.TRANSPARENT,32,outline),shape(0xffffffff,32,false)));
        b.setTextColor(solid?bg:fg);b.setOnClickListener(v->onClick.run());return b;
    }
    LinearLayout stack(){LinearLayout l=new LinearLayout(ctx);l.setOrientation(LinearLayout.VERTICAL);return l;}
    LinearLayout.LayoutParams lp(int width,int height){return new LinearLayout.LayoutParams(width<0?width:dp(width),height<0?height:dp(height));}
    void gap(LinearLayout l,int n){l.addView(new Space(ctx),lp(1,n));}
    // Small pre-rendered monochrome tiles keep the status surface independent of traffic.
    final class Grain extends View {
        private final Bitmap[] tiles=new Bitmap[4];
        private final Paint brush=new Paint();
        private int frame;
        Grain(){super(ctx);setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
            for(int i=0;i<tiles.length;i++){
                int edge=dp(144);Bitmap b=Bitmap.createBitmap(edge,edge,Bitmap.Config.ARGB_8888);
                Canvas c=new Canvas(b);Random rng=new Random(993+i);Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);
                p.setTypeface(mono);p.setTextSize(dp(10));
                for(int y=dp(8);y<edge;y+=dp(10))for(int x=0;x<edge;x+=dp(8)){
                    if(rng.nextFloat()>.33f)continue;
                    p.setColor((fg&0x00ffffff) | ((12+rng.nextInt(20))<<24));
                    c.drawText(rng.nextBoolean()?"·":":",x,y,p);
                }
                tiles[i]=b;
            }
        }
        @Override protected void onDraw(Canvas c){
            c.drawColor(bg);Bitmap b=tiles[frame%tiles.length];
            brush.setShader(new BitmapShader(b,Shader.TileMode.REPEAT,Shader.TileMode.REPEAT));c.drawPaint(brush);
            if(TunnelService.active && isShown() && hasWindowFocus() &&
                android.animation.ValueAnimator.areAnimatorsEnabled() && !ctx.getSystemService(PowerManager.class).isPowerSaveMode()){
                frame=(frame+1)%tiles.length;postInvalidateDelayed(100);
            }
        }
    }
}
