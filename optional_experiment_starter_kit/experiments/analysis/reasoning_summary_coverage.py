import sys,glob,statistics as st
from inspect_ai.log import read_eval_log
from inspect_ai.model import ContentReasoning
def enc(t):
    c=(t or "").split(); return bool(c) and all(x.startswith("gAAAA") and len(x)>40 for x in c)
w,wo=[],[]; nousage=0
for f in sys.argv[1:]:
    try: log=read_eval_log(f)
    except Exception as e: continue
    for s in log.samples or []:
        for ev in s.events:
            if ev.event!="model" or not str(ev.model).endswith(("terra","terra-controlRT-interview")): continue
            msg=ev.output.choices[0].message if ev.output and ev.output.choices else None
            if msg is None or isinstance(msg.content,str): continue
            rs=[c for c in msg.content if isinstance(c,ContentReasoning)]
            has=any(c.summary and not enc(c.summary) for c in rs)
            u=ev.output.usage
            rt=getattr(u,"reasoning_tokens",None) if u else None
            if rt is None: nousage+=1; continue
            (w if has else wo).append(rt)
def d(x):
    if not x: return "n=0"
    q=sorted(x); return f"n={len(x)} median={st.median(x):.0f} p25={q[len(q)//4]} p75={q[3*len(q)//4]} p90={q[int(.9*len(q))]} zero={sum(v==0 for v in x)}"
print("with summary   ",d(w)); print("without summary",d(wo)); print("no usage",nousage)
tot=w+wo
if tot:
    for thr in (0,100,300,1000):
        print(f"share of reasoning tokens in no-summary turns with rt>{thr}:", sum(v for v in wo if v>thr), "/", sum(tot))
for lo,hi in ((0,1),(1,50),(50,200),(200,500),(500,10**9)):
    a=sum(lo<=v<hi for v in w); b=sum(lo<=v<hi for v in wo)
    print(f"rt [{lo},{hi}): turns={a+b} summary rate={a/(a+b) if a+b else 0:.0%}")
