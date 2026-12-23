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

def pick_ig(info):
    # Instagram formats: prefer one progressive MP4 (video+audio
    # together, widest up to 1080); else best video-only plus
    # best audio-only (the app muxes them). The YouTube pick()
    # only accepts avc1 and misses many Instagram formats.
    fmts=[f for f in (info.get("formats") or []) if f.get("url")]
    prog=[f for f in fmts if f.get("vcodec") not in (None,"none")
          and f.get("acodec") not in (None,"none")
          and ".m4s" not in f["url"]]
    if prog:
        def score(f):
            w=f.get("width") or 0
            return (w if w<=1080 else 1080-(w-1080)//4, f.get("tbr") or 0)
        best=max(prog,key=score)
        return best["url"],None,best.get("height") or -1
    vids=[f for f in fmts if f.get("vcodec") not in (None,"none")
          and ".m4s" not in f["url"]]
    auds=[f for f in fmts if f.get("vcodec") in (None,"none")
          and f.get("acodec") not in (None,"none")]
    video=audio=None; h=-1
    if vids:
        best=max(vids,key=lambda f:(f.get("width") or 0,f.get("tbr") or 0))
        video,h=best["url"],best.get("height") or -1
    if auds:
        audio=max(auds,key=lambda f:f.get("abr") or 0)["url"]
    if not video and info.get("url"):
        video=info["url"]
    return video,audio,h

@app.route("/ig",methods=["GET","POST"])
def ig():
    # v12.50: the app asks this server FIRST for Instagram
    # (listing and extraction), phone only as fallback, so
    # return everything the app needs in one answer: proxied
    # media URLs (signed CDN URLs can be bound to this server's
    # IP and 403 on the phone), caption, author, duration,
    # thumbnail and the canonical link/shortcode (share links
    # are resolved here, not on the phone).
    url=request.args.get("url","") or (request.get_json(silent=True) or {}).get("url","")
    if not url: return jsonify(error="no url"),400
    ck=(request.get_json(silent=True) or {}).get("cookies","")
    info=None; last_err=""
    for _ in range(2):
        try:
            info=extract(url,ck); break
        except Exception as e:
            last_err=str(e)[:300]
    if info is None:
        return jsonify(error=last_err or "extract failed"),500
    # Carousel/playlist shape: first entry that has a video.
    if info.get("entries"):
        chosen=None
        for e in info["entries"]:
            if not e: continue
            v,_,_=pick_ig(e)
            if v: chosen=e; break
        if chosen is not None:
            merged=dict(info); merged.update(chosen); info=merged
    video,audio,h=pick_ig(info)
    if not video:
        return jsonify(error="no video in this post"),404
    base="https://"+request.host
    wrap=lambda u: (base+"/igdl?url="+urllib.parse.quote(u,safe="")) if u else None
    return jsonify(title=info.get("title","Instagram video"),
                   caption=info.get("description") or "",
                   author=info.get("uploader") or info.get("channel") or "",
                   duration=info.get("duration") or 0,
                   height=h,videoUrl=wrap(video),audioUrl=wrap(audio),
                   thumbnail=info.get("thumbnail",""),
                   canonical=info.get("webpage_url") or "",
                   code=info.get("display_id") or "")


@app.route("/iglist",methods=["GET","POST"])
def iglist():
    # Instagram profile listing, logged out (no cookies).
    # v12.50: the app asks here FIRST for Daily listing, phone
    # only as fallback. Instagram often walls profile listing
    # from datacenter IPs; try web_profile_info (web app-id
    # header) and yt-dlp profile/reels, return whatever links
    # Instagram serves this server today (possibly none - the
    # app then falls back to the phone routes).
    import re as _re, json as _json
    user=(request.args.get("user","") or "").strip().lstrip("@")
    if not _re.fullmatch(r"[A-Za-z0-9._]{1,30}",user or ""):
        return jsonify(error="no user",links=[]),400
    links=[]; errors=[]
    def add(u):
        if u and "/reel/" in u or u and "/p/" in u:
            u=u.split("?")[0]
            if not u.endswith("/"): u+="/"
            if u not in links: links.append(u)
    # 1) web_profile_info from the server IP.
    try:
        req=urllib.request.Request(
            "https://www.instagram.com/api/v1/users/web_profile_info/?username="+user,
            headers={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                     "X-IG-App-ID":"936619743392459","X-ASBD-ID":"129477",
                     "X-IG-WWW-Claim":"0","X-Requested-With":"XMLHttpRequest",
                     "Referer":"https://www.instagram.com/"+user+"/",
                     "Accept":"*/*"})
        with urllib.request.urlopen(req,timeout=30) as r:
            data=_json.loads(r.read().decode("utf-8","ignore"))
        usr=((data.get("data") or {}).get("user") or {})
        if usr.get("is_private"):
            return jsonify(user=user,links=[],error="private")
        def walk(o,depth=0):
            if depth>8 or len(links)>=30: return
            if isinstance(o,dict):
                sc=o.get("shortcode")
                if sc and ("is_video" in o or "product_type" in o):
                    kind="reel" if (o.get("is_video") or o.get("product_type")=="clips") else "p"
                    add("https://www.instagram.com/%s/%s/"%(kind,sc))
                for k,v in o.items():
                    if any(x in k.lower() for x in ("suggest","related","chaining")):
                        continue
                    walk(v,depth+1)
            elif isinstance(o,list):
                for v in o: walk(v,depth+1)
        walk(usr)
    except Exception as e:
        errors.append("web_profile_info: "+str(e)[:120])
    # 2) yt-dlp profile / reels listing.
    if not links:
        for url in (f"https://www.instagram.com/{user}/reels/",
                    f"https://www.instagram.com/{user}/"):
            try:
                opts={"quiet":True,"no_warnings":True,"extract_flat":True,
                      "playlistend":30,"ignoreerrors":True}
                with yt_dlp.YoutubeDL(opts) as y:
                    info=y.extract_info(url,download=False)
                for e in (info or {}).get("entries") or []:
                    u=(e or {}).get("url") or (e or {}).get("webpage_url") or ""
                    if u and not u.startswith("http"):
                        u=f"https://www.instagram.com/p/{u}/"
                    add(u)
                if links: break
            except Exception as e:
                errors.append("yt-dlp: "+str(e)[:120])
                continue
    return jsonify(user=user,links=links[:30],
                   error="; ".join(errors)[:300] if not links else "")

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

@app.route("/igdl")
def igdl():
    # v12.48: proxy an Instagram/Facebook CDN media URL through
    # this server. A signed URL extracted here can be bound to
    # this server's IP and answer HTTP 403 when the phone tries
    # to download it directly; fetching it from here (the IP it
    # was signed for) works. Only IG/FB CDN hosts are allowed.
    url=request.args.get("url","")
    host=urllib.parse.urlparse(url).hostname or ""
    if not (host.endswith("cdninstagram.com") or host.endswith("fbcdn.net")
            or host.endswith("instagram.com")):
        return jsonify(error="bad url"),400
    headers={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
             "Referer":"https://www.instagram.com/","Origin":"https://www.instagram.com",
             "Accept":"video/mp4,video/*;q=0.9,*/*;q=0.5"}
    rng=request.headers.get("Range")
    if rng: headers["Range"]=rng
    for _ in range(3):
        try:
            req=urllib.request.Request(url,headers=headers)
            r=urllib.request.urlopen(req,timeout=120)
            first=r.read(65536)
            if len(first)>1000:
                def gen(first=first,r=r):
                    yield first
                    while True:
                        chunk=r.read(65536)
                        if not chunk: break
                        yield chunk
                resp=Response(gen(),status=r.status,
                              content_type=r.headers.get("Content-Type","video/mp4"))
                for h in ("Content-Length","Content-Range","Accept-Ranges"):
                    if r.headers.get(h): resp.headers[h]=r.headers[h]
                return resp
        except Exception:
            continue
    return jsonify(error="fetch failed"),502

@app.route("/")
def home(): return "ZK Downloader server OK"
if __name__=="__main__":
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT",8080)))
