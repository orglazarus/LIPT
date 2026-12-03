# SPDX-License-Identifier: MPL-2.0
"""Render field.json with Matplotlib. Use 3.11+ for Arabic and a system CJK font for Chinese."""
import argparse
import json,math,statistics as st
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager
d=Path(__file__).resolve().parent
rows=json.loads((d/"field.json").read_text())["series"]
labels={'old':'LIPT RC1','new':'LIPT RC2','awg':'AmneziaWG 3.1'}
colors={'old':'#797983','new':'#00736b','awg':'#3e5baf'}
def get(group,label,phase):
 return [r for r in rows if (r['group'],r['label'],r['phase'])==(group,label,phase)]
def ok(r):return len(r['devices'])==(1 if r['group']=='solo' else 2) and all(not v.get('error') for v in r['devices'].values())
def rate(r):
 if r['group']=='solo':return r['devices']['laptop']['mbps']
 return sum(v['bytes'] for v in r['devices'].values())*8e-6/r['wall']
def med(xs):return st.median(xs) if xs else float('nan')
def perf(group,label,phase):return [rate(r) for r in get(group,label,phase) if ok(r)]
def lat(group,label,phase,dev):return [med(v['latency_ms']) for r in get(group,label,phase) if (v:=r['devices'].get(dev,{})).get('latency_ms') and not v.get('error')]
def fmt(x):return ('—' if not math.isfinite(x) else f'{x:.1f}'.replace('.',','))
def arr(xs):return fmt(med(xs))
def figure(name,title,facets,values,ylabel,log=False,rtl=False):
 fig,axes=plt.subplots(1,len(facets),figsize=(10,4.9),layout='constrained',sharey=True)
 for ax,(sub,key) in zip(axes,facets):
  for i,lbl in enumerate(labels):
   obs=values(lbl,key)
   if not obs:continue
   v=med(obs)
   if log:
    ax.plot([i-.22,i+.22],[v,v],color=colors[lbl],lw=3)
   else:ax.bar(i,v,width=.60,color=colors[lbl],alpha=.77)
   for j,pt in enumerate(obs):ax.scatter(i+(j-(len(obs)-1)/2)*.08,pt,s=28,color=colors[lbl] if log else '#242932',edgecolor='white',linewidth=.65,zorder=3)
  if log:ax.set_yscale('log')
  else:ax.set_ylim(0,1.10*max(pt for _,facet in facets for label in labels for pt in values(label,facet)))
  ax.set_title(sub,fontsize=12,loc='right' if rtl else 'left');ax.set_axisbelow(True);ax.grid(axis='y',alpha=.2,which='both');ax.spines[['top','right']].set_visible(False)
  ax.set_xticks(range(len(labels)),['RC1','RC2','AWG 3.1']);ax.set_xlim(-.55,2.55)
 axes[0].set_ylabel(ylabel);fig.suptitle(title,fontsize=15,fontweight='bold')
 fig.savefig(d/name,dpi=165);plt.close(fig)
TEXT = {
    "ru": ("Полезная скорость через один VPS", "Задержка при одновременной передаче",
           "Мбит/с", "RTT, мс · логарифмическая шкала", "laptop", "phone", "laptop + phone", "загрузка", "отдача"),
    "en": ("Throughput through one VPS", "Round-trip latency during concurrent transfers",
           "Mbit/s", "RTT (ms) · log scale", "laptop", "phone", "laptop + phone", "download", "upload"),
    "ar": ("معدل نقل البيانات عبر خادم واحد", "زمن الذهاب والإياب أثناء النقل المتزامن",
           "ميغابت/ثانية", "زمن الذهاب والإياب بالمللي ثانية · مقياس لوغاريتمي",
           "حاسوب محمول", "هاتف", "حاسوب وهاتف", "تنزيل", "رفع"),
    "zh-CN": ("单台 VPS 的有效吞吐量", "同时传输时的往返延迟",
              "兆比特/秒", "往返延迟（毫秒，对数刻度）", "笔记本电脑", "手机", "笔记本电脑与手机", "下载", "上传"),
}


def render(language):
    speed_title, rtt_title, rate_unit, time_unit, laptop, phone, both, download, upload = TEXT[language]
    throughput = [
        (f"{device} {arrow}", (group, phase))
        for device, group in [(laptop, "solo"), (both, "dual")]
        for arrow, phase in [("↓", "down"), ("↑", "up")]
    ]
    delimiter = {"zh-CN": " · ", "ar": " · "}.get(language, ", ")
    latency = [
        (f"{device}{delimiter}{direction}", (phase, key))
        for direction, phase in [(download, "down"), (upload, "up")]
        for device, key in [(laptop, "laptop"), (phone, "phone")]
    ]
    style = {}
    if language == "ar":
        if "text.language" not in matplotlib.rcParams:
            raise RuntimeError("Arabic shaping requires Matplotlib 3.11 or later.")
        style["text.language"] = "ar"
        throughput.reverse()
        latency.reverse()
    if language == "zh-CN":
        installed = {f.name for f in font_manager.fontManager.ttflist}
        candidates = ["Noto Sans CJK SC", "Noto Sans SC", "PingFang SC", "Microsoft YaHei", "Arial Unicode MS"]
        font = next((name for name in candidates if name in installed), None)
        if font is None:
            raise RuntimeError("Install Noto Sans CJK SC to render the Chinese figures.")
        style["font.family"] = [font, "DejaVu Sans"]

    suffix = "" if language == "ru" else "." + language
    with matplotlib.rc_context(style):
        figure("throughput" + suffix + ".png", speed_title, throughput,
               lambda label, key: perf(key[0], label, key[1]), rate_unit, rtl=language == "ar")
        figure("loaded-rtt" + suffix + ".png", rtt_title, latency,
               lambda label, key: lat("dual", label, *key), time_unit, log=True, rtl=language == "ar")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=TEXT, help="Render one language (default: all four).")
    args = parser.parse_args()
    for locale in ([args.language] if args.language else TEXT):
        render(locale)
