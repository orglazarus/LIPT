// SPDX-License-Identifier: MPL-2.0
package local.lipt.mobile;

import android.app.Dialog;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.view.*;
import android.widget.*;

final class Sheet extends Dialog {
    final LinearLayout content;
    Sheet(MainActivity a,Paper p,String title){
        super(a);requestWindowFeature(Window.FEATURE_NO_TITLE);
        LinearLayout outer=p.stack();outer.setBackground(p.shape(p.bg,22,false));outer.setPadding(p.dp(20),p.dp(4),p.dp(20),p.dp(20));
        FrameLayout grip=new FrameLayout(a);
        View handle=new View(a);handle.setBackground(p.shape(p.secondary,2,false));
        grip.addView(handle,new FrameLayout.LayoutParams(p.dp(36),p.dp(4),Gravity.CENTER));
        grip.setContentDescription(a.getString(R.string.close_sheet));grip.setOnClickListener(v->dismiss());
        grip.setOnTouchListener(new View.OnTouchListener(){
            float origin;
            public boolean onTouch(View v,android.view.MotionEvent e){
                if(e.getAction()==MotionEvent.ACTION_DOWN){origin=e.getRawY();return true;}
                if(e.getAction()==MotionEvent.ACTION_UP){if(e.getRawY()-origin>p.dp(35))dismiss();else v.performClick();return true;}
                return true;
            }
        });
        outer.addView(grip,p.lp(-1,44));
        TextView heading=p.text(title,28,false);heading.setAccessibilityHeading(true);outer.addView(heading);p.gap(outer,16);
        ScrollView scroll=new ScrollView(a);content=p.stack();scroll.addView(content);outer.addView(scroll);
        setContentView(outer);Window w=getWindow();w.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));w.setGravity(Gravity.BOTTOM);
        w.setLayout(-1,-2);w.setNavigationBarColor(p.bg);setCanceledOnTouchOutside(true);
        int limit=(int)(a.getWindowManager().getCurrentWindowMetrics().getBounds().height()*.88f);
        outer.addOnLayoutChangeListener((v,l,t,r,b,ol,ot,or_,ob)->{if(b-t>limit)w.setLayout(-1,limit);});
    }
}
