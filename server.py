# ZK Downloader server - YouTube + Instagram via yt-dlp
from flask import Flask, request, jsonify, Response
import urllib.request, urllib.parse
import yt_dlp, os, tempfile
app=Flask(__name__)

def extract(url, cookies=""):
    opts={"quiet":True,"no_warnings":True,"format":"bestvideo+bestaudio/best","ignore_no_formats_error":True,
          "extractor_args":{"youtube":{"player_client":["web","mweb","tv","ios","android_vr","visionos"]}}}
    if cookies:
        lines=["# Netscape HTTP Cookie File"]
        for ln in cookies.splitlines():
            parts=ln.split("\t")
            if len(parts)==7 and parts[0].startswith("."):
                lines.append(ln)
        if len(lines)>1:
            f=tempfile.NamedTemporaryFile("w",delete=False,suffix=".txt"); f.write("\n".join(lines)); f.close()
            opts["cookiefile"]=f.name
    with yt_dlp.YoutubeDL(opts) as y:
        return y.extract_info(url,download=False)

def pick(info,target=0):
    fmts=info.get("formats",[]) or []
    video=audio=None; best_h=-1; best_br=-1
    cands=[]
    for f in fmts:
        if not f.get("url"): continue
        if str(f.get("vcodec") or "").startswith("avc1") and f.get("ext")=="mp4":
            cands.append((f.get("height") or 0,f["url"]))
    if cands:
        if target:
            under=[c for c in cands if c[0]<=target]
            best_h,video=max(under) if under else min(cands)
        else:
            best_h,video=max(cands)
    for f in fmts:
        if not f.get("url"): continue
        if f.get("acodec") not in (None,"none") and f.get("vcodec") in (None,"none") and f.get("ext") in ("m4a","mp4"):
            br=f.get("abr") or 0
            if br>best_br: best_br=br; audio=f["url"]
    if not video and info.get("url"): video=info["url"]
    return video,audio,best_h

def check_url(url):
    if not url: return False
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36","Referer":"https://www.youtube.com/","Origin":"https://www.youtube.com","Range":"bytes=0-65535"})
        r=urllib.request.urlopen(req,timeout=30)
        return len(r.read(65536))>1000
    except Exception:
        return False

@app.route("/yt",methods=["GET","POST"])
def yt():
    vid=request.args.get("id","")
    if not vid: return jsonify(error="no id"),400
    ck=(request.get_json(silent=True) or {}).get("cookies","") or os.environ.get("YT_COOKIES","")
    try: target=int(request.args.get("h","0"))
    except Exception: target=0
    video=audio=None; h=-1; info={}; best_score=-1
    for _ in range(6):
        try:
            cur=extract(f"https://www.youtube.com/watch?v={vid}",ck)
        except Exception:
            continue
        v,a,hh=pick(cur,target)
        if not v: continue
        score=hh+(500 if a else 0)
        if score>best_score:
            best_score=score; info,video,audio,h=cur,v,a,hh
        if v and a and (hh>=720 if not target else hh<=target) and check_url(v) and check_url(a):
            info,video,audio,h=cur,v,a,hh; break
    base="https://"+request.host
    wrap=lambda u: (base+"/dl?url="+urllib.parse.quote(u,safe="")) if u else None
    heights=sorted({(f.get("height") or 0) for f in (info.get("formats",[]) or [])
                    if f.get("url") and f.get("vcodec") not in (None,"none") and f.get("ext")=="mp4" and (f.get("height") or 0)>0},reverse=True)
    return jsonify(title=info.get("title","YouTube video"),height=h,videoUrl=wrap(video),audioUrl=wrap(audio),
                   formats=len(info.get("formats",[]) or []),formatHeights=heights)

@app.route("/ig",methods=["GET","POST"])
def ig():
    url=request.args.get("url","") or (request.get_json(silent=True) or {}).get("url","")
    if not url: return jsonify(error="no url"),400
    ck=(request.get_json(silent=True) or {}).get("cookies","")
    try:
        info=extract(url,ck)
    except Exception as e:
        return jsonify(error=str(e)[:300]),500
    video,audio,h=pick(info)
    return jsonify(title=info.get("title","Instagram video"),height=h,videoUrl=video,audioUrl=audio,
                   thumbnail=info.get("thumbnail",""))

@app.route("/dl")
def dl():
    url=request.args.get("url","")
    if "googlevideo.com" not in url: return jsonify(error="bad url"),400
    for _ in range(3):
        try:
            req=urllib.request.Request(url,headers={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36","Referer":"https://www.youtube.com/","Origin":"https://www.youtube.com"})
            r=urllib.request.urlopen(req,timeout=120)
            first=r.read(65536)
            if len(first)>1000:
                def gen(first=first,r=r):
                    yield first
                    while True:
                        chunk=r.read(65536)
                        if not chunk: break
                        yield chunk
                return Response(gen(),content_type=r.headers.get("Content-Type","video/mp4"))
        except Exception:
            continue
    return jsonify(error="fetch failed"),502

@app.route("/")
def home(): return "ZK Downloader server OK"
if __name__=="__main__":
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT",8080)))
