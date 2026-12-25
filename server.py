# ZK Downloader server v13.5 - YouTube + Instagram via yt-dlp
# v12.99: /yt format pick no longer requires avc1 mp4 (Zahid
# 05:05 screenshot: ios_producer/android_vr gave 4 formats but
# none avc1, so server failed). Tier 1 avc1+m4a, tier 2 any
# codec (vp9/av01/hevc, mp4/webm) + best audio (opus/m4a),
# tier 3 progressive; vcodec/acodec/ext returned so the app
# muxes MP4 or WebM correctly. Wider client ladder.
# Version matches ZK Downloader APK v13.5 (Zahid: update server
# version alongside the APK). IG listing
# session/pacing/cache/GraphQL fixes restored, strict CDN host
# checks, directVideoUrl/directAudioUrl on /yt and /ig, cookie
# temp files deleted, bounded caches, /catsearch locked (fan-out unchanged).
# No residential-proxy support. Endpoints stay keyless like
# before (the app sends no key) - keep the server address
# private, anyone who knows it can use these endpoints.
from flask import Flask, request, jsonify, Response
import urllib.request, urllib.parse
import yt_dlp, os, tempfile
import hashlib as _hashlib, re as _re_top, threading as _th_top, time as _t_top
app=Flask(__name__)

def _cache_put(cache,key,value,limit=200):
    # Bounded cache: evict oldest entries (by stored timestamp
    # when present, else insertion order) so long-running
    # servers do not grow memory without limit.
    cache[key]=value
    while len(cache)>limit:
        try:
            oldest=min(cache,key=lambda k: cache[k][0]
                       if isinstance(cache[k],tuple) and cache[k]
                       and isinstance(cache[k][0],(int,float)) else 0)
        except Exception:
            oldest=next(iter(cache))
        if oldest==key: break
        del cache[oldest]

def _auth_tag(cookies):
    return _hashlib.sha256((cookies or "").encode()).hexdigest()[:16] if cookies else "anon"

def _host_ok(url,domains):
    host=(urllib.parse.urlparse(url or "").hostname or "").lower()
    return any(host==d or host.endswith("."+d) for d in domains)

def extract(url, cookies="", clients=None):
    # v12.62: YouTube Daily LOGIN_REQUIRED fix. One mixed client
    # list hid which client failed and returned no formats at all
    # for public videos (e.g. @kristenmcgowan) while others worked.
    # Callers now try client sets separately: visionos and
    # ios_producer serve full avc1 format lists logged-out,
    # android_vr serves a 360p progressive fallback.
    if clients is None:
        clients=["visionos","ios_producer","android_vr","web","mweb","tv","ios"]
    opts={"quiet":True,"no_warnings":True,"format":"bestvideo+bestaudio/best","ignore_no_formats_error":True,
          "extractor_args":{"youtube":{"player_client":clients}}}
    cookie_path=None
    if cookies:
        lines=["# Netscape HTTP Cookie File"]
        for ln in cookies.splitlines():
            parts=ln.split("\t")
            if len(parts)==7 and parts[0].startswith("."):
                lines.append(ln)
        if len(lines)>1:
            f=tempfile.NamedTemporaryFile("w",delete=False,suffix=".txt"); f.write("\n".join(lines)); f.close()
            cookie_path=f.name
            opts["cookiefile"]=cookie_path
    try:
        with yt_dlp.YoutubeDL(opts) as y:
            return y.extract_info(url,download=False)
    finally:
        if cookie_path:
            try: os.unlink(cookie_path)
            except OSError: pass

def pick(info,target=0):
    # v12.99 tiers: 1) avc1 mp4 + m4a (most compatible),
    # 2) any video codec/container + best audio any codec,
    # 3) progressive (video+audio together). Returns meta so
    # the app knows codecs/container for muxing.
    fmts=[f for f in (info.get("formats",[]) or []) if f.get("url")
          and ".m3u8" not in f["url"] and f.get("protocol") in
          (None,"https","http")]
    def is_v(f): return f.get("vcodec") not in (None,"none")
    def is_a(f): return f.get("acodec") not in (None,"none")
    def choose(cands):
        # cands: list of formats; honour target height.
        if not cands: return None
        if target:
            under=[f for f in cands if (f.get("height") or 0)<=target]
            pool=under or cands
            return (max(pool,key=lambda f:(f.get("height") or 0,
                    f.get("tbr") or 0)) if under else
                    min(pool,key=lambda f:(f.get("height") or 99999,
                    -(f.get("tbr") or 0))))
        return max(cands,key=lambda f:(f.get("height") or 0,
                   f.get("tbr") or 0))
    def best_audio(exts):
        pool=[f for f in fmts if is_a(f) and not is_v(f)
              and (not exts or f.get("ext") in exts)]
        return max(pool,key=lambda f:f.get("abr") or f.get("tbr") or 0) \
            if pool else None
    meta={"vcodec":"","acodec":"","vext":"","aext":""}
    vf=choose([f for f in fmts if is_v(f) and not is_a(f)
               and str(f.get("vcodec") or "").startswith("avc1")
               and f.get("ext")=="mp4"])
    af=best_audio(("m4a","mp4")) if vf else None
    if not vf:
        vf=choose([f for f in fmts if is_v(f) and not is_a(f)])
        af=best_audio(None) if vf else None
    if not vf:
        vf=choose([f for f in fmts if is_v(f) and is_a(f)])
        af=None
    if vf:
        meta["vcodec"]=str(vf.get("vcodec") or "")
        meta["vext"]=str(vf.get("ext") or "")
        if is_a(vf): meta["acodec"]=str(vf.get("acodec") or "")
    if af:
        meta["acodec"]=str(af.get("acodec") or "")
        meta["aext"]=str(af.get("ext") or "")
    video=vf["url"] if vf else (info.get("url") or None)
    audio=af["url"] if af else None
    h=(vf.get("height") or -1) if vf else -1
    return video,audio,h,meta

def check_url(url):
    if not url: return False
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36","Referer":"https://www.youtube.com/","Origin":"https://www.youtube.com","Range":"bytes=0-65535"})
        r=urllib.request.urlopen(req,timeout=30)
        return len(r.read(65536))>1000
    except Exception:
        return False

# v12.65: live 2026-12-23 the deployed server intermittently
# returned 0 formats for every client (YouTube walling the
# Railway IP after repeated extraction: each /yt call tried 5
# client sets, the app called it twice per video, Daily tried
# 3 videos = ~30 extractions back to back). Fixes:
# - success cache 2h per id+height (googlevideo URLs live ~6h):
#   retries/repeats answer instantly, no new extraction.
# - negative cache 90s: a walled answer is not re-asked at once.
# - extractions are serialized with a pacing gap (3s, or 15s
#   after a walled extraction) so bursts cannot deepen the wall.
# - ladder is 4 DISTINCT clients (visionos, ios_producer,
#   tv_embedded, android_vr); the old combined sets only
#   repeated the same clients. tv_embedded serves full avc1
#   lists logged-out (local proof 2026-12-23).
# - app may send {"fresh":1} to bypass the success cache when
#   a cached URL has expired mid-download.
import threading as _th, time as _t
_yt_cache={}; _yt_lock=_th.Lock(); _yt_last=[0.0,False]

def _yt_rewrap(cached):
    # Cached answers store raw CDN URLs; wrapped /dl URLs are
    # rebuilt for THIS request's host so a cached answer never
    # carries another host name.
    out=dict(cached)
    base="https://"+request.host
    wrap=lambda u: (base+"/dl?url="+urllib.parse.quote(u,safe="")) if u else None
    out["videoUrl"]=wrap(out.get("directVideoUrl") or out.get("videoUrlDirect"))
    out["audioUrl"]=wrap(out.get("directAudioUrl") or out.get("audioUrlDirect"))
    return out

@app.route("/yt",methods=["GET","POST"])
def yt():
    vid=(request.args.get("id","") or "").strip()
    if not vid: return jsonify(error="no id"),400
    if not _re_top.fullmatch(r"[A-Za-z0-9_-]{6,20}",vid):
        return jsonify(error="bad id"),400
    body=request.get_json(silent=True) or {}
    ck=body.get("cookies","") or os.environ.get("YT_COOKIES","")
    try: target=int(request.args.get("h","0"))
    except Exception: target=0
    ckey=vid+"|"+str(target)+"|"+_auth_tag(ck)
    now=_t.time()
    hit=_yt_cache.get(ckey)
    if hit and not body.get("fresh"):
        age=now-hit[0]
        if hit[1].get("videoUrl") and age<7200:
            out=_yt_rewrap(hit[1]); out["cached"]=True; return jsonify(out)
        if not hit[1].get("videoUrl") and age<90:
            out=dict(hit[1]); out["cached"]=True; return jsonify(out)
    with _yt_lock:
        # Another request may have filled the cache while waiting.
        hit=_yt_cache.get(ckey)
        if hit and not body.get("fresh") and hit[1].get("videoUrl") \
                and _t.time()-hit[0]<7200:
            out=_yt_rewrap(hit[1]); out["cached"]=True; return jsonify(out)
        gap=15 if _yt_last[1] else 3
        wait=_yt_last[0]+gap-_t.time()
        if wait>0: _t.sleep(min(wait,20))
        return _yt_extract(vid,ck,target,ckey)

def _yt_extract(vid,ck,target,ckey):
    video=audio=None; h=-1; info={}; best_score=-1; errors=[]
    meta={"vcodec":"","acodec":"","vext":"","aext":""}
    for clients in (["visionos"],["ios_producer"],["tv_embedded"],
                    ["android_vr"],["web_safari"],["mweb"],
                    ["android"],["ios"]):
        try:
            cur=extract(f"https://www.youtube.com/watch?v={vid}",ck,clients)
        except Exception as e:
            errors.append(clients[0]+": "+str(e)[:120]); continue
        v,a,hh,mm=pick(cur,target)
        if not v:
            errors.append(clients[0]+": no video url in %d formats"
                          % len(cur.get("formats") or [])); continue
        # Prefer avc1 (plays everywhere); any codec still wins
        # over failing.
        score=hh+(500 if a else 0)+(200 if mm["vcodec"].startswith("avc1") else 0)
        if score>best_score:
            best_score=score; info,video,audio,h,meta=cur,v,a,hh,mm
        # v12.63: check only the video URL (audio check added a
        # full extra round trip before every download started).
        if v and (a or hh<=360) and (hh>=720 if not target else hh<=target) and check_url(v):
            info,video,audio,h,meta=cur,v,a,hh,mm; break
    base="https://"+request.host
    wrap=lambda u: (base+"/dl?url="+urllib.parse.quote(u,safe="")) if u else None
    heights=sorted({(f.get("height") or 0) for f in (info.get("formats",[]) or [])
                    if f.get("url") and f.get("vcodec") not in (None,"none") and (f.get("height") or 0)>0},reverse=True)
    # v12.64: also give the raw googlevideo URLs so the app can
    # try the direct CDN from the phone first and only fall back
    # to this server's /dl proxy if direct fails.
    walled=not video and errors and all("0 formats" in e for e in errors)
    _yt_last[0]=_t.time(); _yt_last[1]=bool(walled)
    err="" if video else (("YouTube is limiting the server right now - "
        if walled else "")+"; ".join(errors))[:400]
    out=dict(title=info.get("title","YouTube video"),height=h,
             videoUrl=wrap(video),audioUrl=wrap(audio),
             videoUrlDirect=video,audioUrlDirect=audio,
             directVideoUrl=video,directAudioUrl=audio,
             formats=len(info.get("formats",[]) or []),
             vcodec=meta["vcodec"],acodec=meta["acodec"],
             vext=meta["vext"],aext=meta["aext"],
             formatHeights=heights,error=err or ("" if video else "no video"))
    _cache_put(_yt_cache,ckey,(_t.time(),out),300)
    return jsonify(out)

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
    # Server-first Instagram extraction: proxied media URLs
    # (signed CDN URLs can be bound to this server's IP and
    # 403 on the phone) PLUS raw direct CDN URLs so the app
    # can try direct first and fall back to /igdl. Caption,
    # author, duration, thumbnail, canonical link included.
    # URL host is validated (Instagram/Facebook only) so this
    # is not an open yt-dlp proxy for arbitrary sites.
    body=request.get_json(silent=True) or {}
    url=request.args.get("url","") or body.get("url","")
    if not url: return jsonify(error="no url"),400
    if not _host_ok(url,("instagram.com","facebook.com","fb.watch","fb.com")):
        return jsonify(error="bad url"),400
    ck=body.get("cookies","") or ""
    ckey=url.split("?")[0]+"|"+_auth_tag(ck)
    now=_t_top.time()
    hit=_ig_cache.get(ckey)
    if hit and now-hit[0]<600 and hit[1].get("videoUrl"):
        out=dict(hit[1])
        base="https://"+request.host
        wrap=lambda u: (base+"/igdl?url="+urllib.parse.quote(u,safe="")) if u else None
        out["videoUrl"]=wrap(out.get("directVideoUrl"))
        out["audioUrl"]=wrap(out.get("directAudioUrl"))
        out["cached"]=True
        return jsonify(out)
    with _ig_extract_lock:
        hit=_ig_cache.get(ckey)
        if hit and _t_top.time()-hit[0]<600 and hit[1].get("videoUrl"):
            out=dict(hit[1]); out["cached"]=True; return jsonify(out)
        wait=2.0-(_t_top.time()-_ig_extract_last[0])
        if 0<wait<=2.0: _t_top.sleep(wait)
        try:
            return _ig_extract(url,ck,ckey)
        finally:
            _ig_extract_last[0]=_t_top.time()

_ig_cache={}; _ig_extract_lock=_th_top.Lock(); _ig_extract_last=[0.0]
def _ig_extract(url,ck,ckey):
    info=None; last_err=""
    for attempt in range(2):
        try:
            info=extract(url,ck); break
        except Exception as e:
            last_err=str(e)[:300]
            # No immediate retry on rate limit - it deepens it.
            if "429" in last_err or "rate" in last_err.lower():
                break
            if attempt==0: _t_top.sleep(2)
    if info is None:
        return jsonify(error=last_err or "extract failed"),500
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
    out=dict(title=info.get("title","Instagram video"),
             caption=info.get("description") or "",
             author=info.get("uploader") or info.get("channel") or "",
             duration=info.get("duration") or 0,
             height=h,videoUrl=wrap(video),audioUrl=wrap(audio),
             videoUrlDirect=video,audioUrlDirect=audio,
             directVideoUrl=video,directAudioUrl=audio,
             thumbnail=info.get("thumbnail",""),
             canonical=info.get("webpage_url") or "",
             code=info.get("display_id") or "")
    _cache_put(_ig_cache,ckey,(_t_top.time(),out),300)
    return jsonify(out)

_iglist_cache={}
# v12.55: one shared logged-out session (cookies + LSD) reused for
# 25 min, and iglist fetches serialised with pacing. Before, every
# /iglist call did homepage + profile + reels page fetches with a
# fresh session, and parallel Daily profiles stampeded Instagram
# together - exactly how a datacenter IP earns the 429 / GraphQL
# "Rate limit exceeded" (1675004) / 1357054 wall. Fewer, slower,
# session-consistent requests are the fix that travels to Railway;
# the parsing fixes below make the one GraphQL shot count.
import threading as _threading
_ig_lock=_threading.Lock()
_ig_session={"jar":None,"opener":None,"lsd":"","ts":0}
_ig_last_fetch=[0.0]

def _ig_ssr_nodes(html,conn_key):
    # Nodes of one scoped connection (timeline or clips) in the
    # logged-out SSR profile page: (kind, pk, code). Scoping to
    # the connection keeps suggested/other creators out; the
    # clips connection is the profile's own reels tab (collab
    # reels included, as Instagram shows them there).
    # v12.55: scan EVERY occurrence of the connection key (the
    # first can be a preload stub) and accept pk/code in either
    # order inside the media object.
    import re as _re
    out=[]; seen=set()
    pats=(_re.compile(r'"__typename":"XIGPolaris(Video|Image|Carousel)Media"'
                      r'[\s\S]{0,300}?"pk":"(\d+)"[\s\S]{0,1200}?"code":"([A-Za-z0-9_-]{8,})"'),
          _re.compile(r'"__typename":"XIGPolaris(Video|Image|Carousel)Media"'
                      r'[\s\S]{0,300}?"code":"([A-Za-z0-9_-]{8,})"[\s\S]{0,1200}?"pk":"(\d+)"'))
    start=0
    while True:
        i=html.find(conn_key,start)
        if i<0: break
        seg=html[i:i+400000]
        for pi,pat in enumerate(pats):
            for m in pat.finditer(seg):
                kind=m.group(1)
                pk,code=(int(m.group(2)),m.group(3)) if pi==0 else (int(m.group(3)),m.group(2))
                if code not in seen:
                    seen.add(code); out.append((kind,pk,code))
        start=i+len(conn_key)
        if len(out)>=36: break
    return out[:36]

def _ig_json_nodes(resp):
    # v12.55: parse a GraphQL response as JSON and walk it for
    # media nodes (edges/node/code) instead of only the SSR
    # regex - field order/typename spelling in GraphQL JSON is
    # not the SSR shape, so the regex alone missed real answers.
    import json as _json, re as _re
    txt=resp.strip()
    if txt.startswith("for (;;);"): txt=txt[9:]
    try: data=_json.loads(txt)
    except Exception: return {},{},{}
    vids={}; cars={}; pics={}
    def walk(o):
        if isinstance(o,dict):
            code=o.get("code"); pk=o.get("pk") or o.get("id")
            tn=str(o.get("__typename") or "")
            mt=o.get("media_type")
            if (isinstance(code,str) and _re.fullmatch(r"[A-Za-z0-9_-]{8,}",code)
                    and pk is not None
                    and ("Media" in tn or mt in (1,2,8) or "is_video" in o)):
                m=re_search_pk(str(pk))
                if m:
                    kind=("Video" if ("Video" in tn or mt==2 or o.get("is_video"))
                          else "Carousel" if ("Carousel" in tn or mt==8) else "Image")
                    bucket=vids if kind=="Video" else cars if kind=="Carousel" else pics
                    if code not in vids and code not in cars and code not in pics:
                        bucket[code]=m
            for v in o.values(): walk(v)
        elif isinstance(o,list):
            for v in o: walk(v)
    def re_search_pk(s):
        import re as _re2
        m=_re2.search(r"\d{6,}",s)
        return int(m.group(0)) if m else None
    walk(data)
    return vids,cars,pics

def _ig_links(vids,cars,pics):
    links=[]
    for bucket,kind in ((vids,"reel"),(cars,"p"),(pics,"p")):
        for code,pk in sorted(bucket.items(),key=lambda kv:-kv[1]):
            links.append(f"https://www.instagram.com/{kind}/{code}/")
    return links[:30]

def _ig_rate_limited(text):
    return any(s in text for s in ("Rate limit exceeded","1675004",
                                   "1357054","HTTP Error 429","http=429"))

def _ig_cookie_jar(text):
    # v12.56/v12.62: build a CookieJar from the app's Netscape
    # cookie text (7 tab fields), instagram.com domains only -
    # lookalikes (evilinstagram.com, instagram.com.evil.com)
    # are rejected by the exact/dot-suffix check below. A
    # sessionid cookie is required, else (None, 0) and the
    # caller falls back to the logged-out path. Cookie values
    # are never logged or returned.
    import http.cookiejar as _cj
    jar=_cj.CookieJar(); n=0
    for ln in (text or "").splitlines():
        parts=ln.split("\t")
        if len(parts)!=7:
            continue
        domain=parts[0].strip().lower()
        if domain not in (".instagram.com","instagram.com") \
                and not domain.endswith(".instagram.com"):
            continue
        if not domain.startswith("."): domain="."+domain
        name=parts[5].strip(); value=parts[6].rstrip("\r")
        if not name:
            continue
        try: expires=int(parts[4])
        except Exception: expires=None
        if expires is not None and expires<=0: expires=None
        jar.set_cookie(_cj.Cookie(
            version=0,name=name,value=value,port=None,
            port_specified=False,domain=domain,
            domain_specified=True,domain_initial_dot=True,
            path=parts[2].strip() or "/",path_specified=True,
            secure=parts[3].strip().upper()=="TRUE",
            expires=expires,discard=False,comment=None,
            comment_url=None,rest={},rfc2109=False))
        n+=1
    if not any(c.name=="sessionid" and c.value for c in jar):
        return None,0
    return (jar,n) if n else (None,0)

def _ig_harvest_auth_queries(html):
    # v12.56: authenticated Polaris query names drop "LoggedOut"
    # and their variables nest ({"data":{...},"username":...}),
    # so scan the variables object with brace balancing instead
    # of the logged-out flat regex. Returns [(doc_id, name,
    # variables_json)] for profile queries, deduped by doc_id.
    import re as _re
    out=[]; seen=set()
    for m in _re.finditer(r'"queryID":"(\d+)","variables":',html):
        i=m.end()
        if i>=len(html) or html[i]!="{": continue
        depth=0; in_str=False; esc=False; j=i
        while j<len(html):
            ch=html[j]
            if in_str:
                if esc: esc=False
                elif ch=="\\": esc=True
                elif ch=='"': in_str=False
            elif ch=='"': in_str=True
            elif ch=="{": depth+=1
            elif ch=="}":
                depth-=1
                if depth==0: break
            j+=1
        if depth!=0: continue
        nm=_re.match(r',"queryName":"(Polaris[^"]*)"',html[j+1:])
        if not nm or "Profile" not in nm.group(1): continue
        if m.group(1) in seen: continue
        seen.add(m.group(1))
        out.append((m.group(1),nm.group(1),html[i:j+1]))
    return out

@app.route("/iglist",methods=["GET","POST"])
def iglist():
    # Instagram profile listing. Stages, cheapest first: SSR
    # profile/reels pages, GraphQL, yt-dlp last.
    # v12.55: shared logged-out session + serialised/paced
    # fetches (request diet, see _ig_session note), shell pages
    # skip the reels fetch, GraphQL tries harvested queries in
    # reels>posts>root order, GraphQL JSON parsed recursively,
    # positive cache 60 min, rate-limit negative cache 60 min
    # with the wait stated in the error, and no yt-dlp attempt
    # after a rate limit (it only deepens it).
    # v12.56: POST may carry the app's logged-in Instagram
    # cookies like /ig does - JSON {user, cookies:"<netscape
    # text>"} (user also still accepted as ?user=). Valid
    # cookies get their own authenticated session and a cache
    # keyed by a hash of the cookie text, never the plain
    # username key, so authenticated results (e.g. a private
    # profile the account follows) never leak into logged-out
    # answers; source gains an "-auth" marker. Cookies with no
    # valid line are ignored and the request falls back to the
    # exact v12.55 logged-out path (source "-cookies-ignored").
    # GET without cookies is unchanged v12.55 behaviour.
    import re as _re, time as _time, hashlib as _hashlib
    body=request.get_json(silent=True)
    if not isinstance(body,dict): body={}
    user=(request.args.get("user","") or str(body.get("user","") or "")
          ).strip().lstrip("@").lower()
    if not _re.fullmatch(r"[a-z0-9._]{1,30}",user or ""):
        return jsonify(error="no user",links=[]),400
    cookies=body.get("cookies","")
    if not isinstance(cookies,str): cookies=""
    auth_jar=None
    if cookies:
        auth_jar,_n=_ig_cookie_jar(cookies)
    if auth_jar is not None:
        cache_key="auth:%s:%s" % (
            _hashlib.sha256(cookies.encode()).hexdigest()[:16],user)
        suffix="-auth"
    else:
        cache_key=user
        suffix="-cookies-ignored" if cookies else ""
    now=_time.time()
    hit=_iglist_cache.get(cache_key)
    if hit and now-hit[0]<3600 and hit[1]:
        return jsonify(user=user,links=hit[1],error="",
                       source="cache"+suffix)
    neg=_iglist_cache.get("!"+cache_key)
    if neg:
        neg_ttl=neg[2] if len(neg)>2 else 3600
        if now-neg[0]<neg_ttl:
            return jsonify(user=user,links=[],error=neg[1],
                           source="none"+suffix)
    with _ig_lock:
        # Re-check inside the lock: a parallel Daily run for the
        # same profile may have just filled the cache.
        now=_time.time()
        hit=_iglist_cache.get(cache_key)
        if hit and now-hit[0]<3600 and hit[1]:
            return jsonify(user=user,links=hit[1],error="",
                           source="cache"+suffix)
        neg=_iglist_cache.get("!"+cache_key)
        if neg:
            neg_ttl=neg[2] if len(neg)>2 else 3600
            if now-neg[0]<neg_ttl:
                return jsonify(user=user,links=[],error=neg[1],
                               source="none"+suffix)
        # Pace uncached fetches at least 2s apart.
        wait=2.0-(now-_ig_last_fetch[0])
        if 0<wait<=2.0: _time.sleep(wait)
        try:
            return _iglist_fetch(user,auth_jar,cache_key,suffix)
        finally:
            _ig_last_fetch[0]=_time.time()

def _iglist_fetch(user,auth_jar=None,cache_key=None,suffix=""):
    import re as _re, time as _time, json as _json
    import http.cookiejar as _cj
    now=_time.time()
    nav={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
         "Accept":"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
         "Accept-Language":"en-US,en;q=0.9",
         "Sec-CH-UA":'"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
         "Sec-CH-UA-Mobile":"?0","Sec-CH-UA-Platform":'"Windows"',
         "Sec-Fetch-Dest":"document","Sec-Fetch-Mode":"navigate",
         "Sec-Fetch-Site":"none","Sec-Fetch-User":"?1",
         "Upgrade-Insecure-Requests":"1"}
    vids={}; cars={}; pics={}; errors=[]; saw_profile=False
    fetch_timeout=25
    cache_key=cache_key or user; neg_key="!"+cache_key
    auth=auth_jar is not None
    if suffix=="-cookies-ignored":
        errors.append("cookies=ignored-invalid")
    page_html={}
    if auth:
        # v12.56: cookie-authenticated session, built fresh from
        # the app's cookies and never stored in the shared
        # logged-out _ig_session. Homepage warm-up (inside the
        # pacing lock held by iglist) for LSD/csrf; diagnostics
        # carry counts only, never cookie values.
        jar=auth_jar
        opener=urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(jar))
        home_lsd=""
        errors.append("cookies=auth n=%d" % len(list(jar)))
        try:
            req=urllib.request.Request("https://www.instagram.com/",headers=nav)
            with opener.open(req,timeout=fetch_timeout) as r:
                home=r.read().decode("utf-8","ignore")
                page_html["home"]=home
                m=_re.search(r'"LSD",\[\],\{"token":"([^"]+)"',home)
                home_lsd=m.group(1) if m else ""
                errors.append("home http=%s len=%d lsd=%s cookies=%d" % (r.status,len(home),bool(home_lsd),len(list(jar))))
        except Exception as e:
            errors.append("home: "+str(e)[:80])
    # Shared session: homepage warm-up only when stale (>25 min).
    elif _ig_session["opener"] is None or now-_ig_session["ts"]>1500:
        jar=_cj.CookieJar()
        opener=urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(jar))
        home_lsd=""
        try:
            req=urllib.request.Request("https://www.instagram.com/",headers=nav)
            with opener.open(req,timeout=fetch_timeout) as r:
                home=r.read().decode("utf-8","ignore")
                page_html["home"]=home
                m=_re.search(r'"LSD",\[\],\{"token":"([^"]+)"',home)
                home_lsd=m.group(1) if m else ""
                errors.append("home http=%s len=%d lsd=%s cookies=%d" % (r.status,len(home),bool(home_lsd),len(list(jar))))
        except Exception as e:
            errors.append("home: "+str(e)[:80])
        _ig_session.update(jar=jar,opener=opener,lsd=home_lsd,ts=now)
    else:
        jar=_ig_session["jar"]; opener=_ig_session["opener"]
        home_lsd=_ig_session["lsd"]
        errors.append("session=cached lsd=%s" % bool(home_lsd))
    shell=False
    for path,conn in ((f"https://www.instagram.com/{user}/",
                       "polaris_ordered_timeline_connection"),
                      (f"https://www.instagram.com/{user}/reels/",
                       "polaris_clips_connection")):
        if "reels" in path and (len(vids)>=8 or shell): break
        try:
            req=urllib.request.Request(path,headers=nav)
            with opener.open(req,timeout=fetch_timeout) as r:
                html=r.read().decode("utf-8","ignore")
                page_html[path]=html
                errors.append("%s http=%s len=%d conn=%s user=%s" % (
                    path.rsplit("/",2)[-2] or "profile",r.status,
                    len(html),conn in html,
                    ('"username":"%s"'%user) in html))
                if r.status==429: errors.append("http=429")
        except Exception as e:
            errors.append(path.rsplit("/",2)[-2]+": "+str(e)[:100])
            if "429" in str(e): errors.append("http=429")
            continue
        if "profilePage_" in html or f'"username":"{user}"' in html:
            saw_profile=True
        elif "reels" not in path:
            # Shell page (datacenter wall): the reels page will be
            # a shell too - save the request for GraphQL.
            shell=True
        if '"is_private":true' in html and not _ig_ssr_nodes(html,conn):
            return jsonify(user=user,links=[],error="private",source="ssr"+suffix)
        for kind,pk,code in _ig_ssr_nodes(html,conn):
            bucket=vids if kind=="Video" else cars if kind=="Carousel" else pics
            if code not in vids and code not in cars and code not in pics:
                bucket[code]=pk
    links=_ig_links(vids,cars,pics)
    if links:
        _cache_put(_iglist_cache,cache_key,(_time.time(),links),300)
        return jsonify(user=user,links=links,error="",source="ssr"+suffix)
    # GraphQL fallback: logged-out Polaris queries with the
    # session LSD + cookies. Harvested doc_ids/variables from
    # the pages just fetched win; last-known ids are fallback.
    rate_limited=_ig_rate_limited("; ".join(errors))
    if not rate_limited:
        html_all="".join(page_html.values())
        m=_re.search(r'"LSD",\[\],\{"token":"([^"]+)"',html_all)
        lsd=home_lsd or (m.group(1) if m else "")
        csrf=""
        for c in jar:
            if c.name=="csrftoken": csrf=c.value
        if auth:
            queries=_ig_harvest_auth_queries(html_all)
        else:
            queries=[]; seen_docs=set()
            for mm in _re.finditer(
                    r'"queryID":"(\d+)","variables":(\{[^}]*\}),'
                    r'"queryName":"(PolarisLoggedOut[^"]*)"',html_all):
                if "Profile" in mm.group(3) and mm.group(1) not in seen_docs:
                    seen_docs.add(mm.group(1))
                    queries.append((mm.group(1),mm.group(3),mm.group(2)))
        harvested=bool(queries)
        if not queries:
            # Last-known logged-out ids (reels proven live
            # 2026-12-23; the old posts id answered
            # missing_required_variable_value, so it is dropped -
            # a harvested posts query is used when present).
            queries=[("30218390884417269",
                      "PolarisLoggedOutDesktopWWWProfileReelsTabContentQuery",
                      _json.dumps({"first":12,"username":user})),
                     ("27981003384861049",
                      "PolarisLoggedOutDesktopWWWProfileRootContentQuery",
                      _json.dumps({"username":user}))]
        def qrank(q):
            n=q[1]
            return (0 if "ReelsTab" in n else 1 if "PostsTab" in n
                    else 2 if "Root" in n else 3)
        queries.sort(key=qrank)
        for doc,qname,vars_ in queries[:3]:
            if links or rate_limited: break
            # Authenticated harvested variables are used verbatim
            # (they nest and may key on user id, not username);
            # logged-out/fallback variables are normalised.
            if not (auth and harvested) and (
                    '"username"' not in vars_ or user not in vars_):
                vars_=_json.dumps({"username":user} if "Root" in qname
                                  else {"first":12,"username":user})
            uid="0"
            if auth:
                for c in jar:
                    if c.name=="ds_user_id" and str(c.value).isdigit():
                        uid=str(c.value)
            body=urllib.parse.urlencode({
                "av":uid,"__d":"www","__user":uid,"__a":"1",
                "__comet_req":"7","lsd":lsd or "zk",
                "jazoest":"2"+str(sum(ord(ch) for ch in (lsd or "zk"))),
                "fb_api_caller_class":"RelayModern",
                "fb_api_req_friendly_name":qname,
                "variables":vars_,"server_timestamps":"true",
                "doc_id":doc}).encode()
            gh={"User-Agent":nav["User-Agent"],"Accept":"*/*",
                "Accept-Language":"en-US,en;q=0.9",
                "Content-Type":"application/x-www-form-urlencoded",
                "Origin":"https://www.instagram.com",
                "Referer":f"https://www.instagram.com/{user}/reels/",
                "Sec-Fetch-Mode":"cors","Sec-Fetch-Site":"same-origin",
                "X-IG-App-ID":"936619743392459","X-ASBD-ID":"129477",
                "X-IG-WWW-Claim":"0","X-Requested-With":"XMLHttpRequest",
                "X-FB-Friendly-Name":qname}
            if lsd: gh["X-FB-LSD"]=lsd
            if csrf: gh["X-CSRFToken"]=csrf
            try:
                req=urllib.request.Request(
                    "https://www.instagram.com/api/graphql",
                    data=body,headers=gh)
                with opener.open(req,timeout=fetch_timeout) as r:
                    resp=r.read().decode("utf-8","ignore")
                    status=r.status
            except Exception as e:
                errors.append("graphql: "+str(e)[:100])
                if "429" in str(e): rate_limited=True
                continue
            if _ig_rate_limited(resp): rate_limited=True
            snip=_re.sub(r'[^A-Za-z0-9 _.:/-]','',resp[:110])
            errors.append("graphql %s http=%s len=%d clips=%s %s" % (
                qname[-28:],status,len(resp),
                "polaris_clips_connection" in resp,snip))
            gv,gc,gp=_ig_json_nodes(resp)
            if not (gv or gc or gp):
                for conn in ("polaris_clips_connection",
                             "polaris_ordered_timeline_connection"):
                    for kind,pk,code in _ig_ssr_nodes(resp,conn):
                        bucket=gv if kind=="Video" else gc if kind=="Carousel" else gp
                        if code not in gv and code not in gc and code not in gp:
                            bucket[code]=pk
            links=_ig_links(gv,gc,gp)
        if links:
            _cache_put(_iglist_cache,cache_key,(_time.time(),links),300)
            return jsonify(user=user,links=links,error="",
                           source="graphql"+suffix)
    if rate_limited or _ig_rate_limited("; ".join(errors)):
        # Stop here: yt-dlp would only deepen the limit. Cache
        # the empty answer an hour and say when to retry.
        err=("; ".join(errors)[:420]
             + "; rate-limited by Instagram - retry after ~60 min")
        _cache_put(_iglist_cache,neg_key,(_time.time(),err,3600),300)
        # Session may be burned; force a fresh warm-up next
        # time (logged-out shared session only - an auth
        # request never touches it).
        if not auth: _ig_session["ts"]=0
        return jsonify(user=user,links=[],error=err,source="none"+suffix)
    # Last resort: yt-dlp listing. web_profile_info stays
    # dropped: it 429s even from residential IPs (live test
    # 2026-12-23) and only earns a deeper limit.
    for url in (f"https://www.instagram.com/{user}/reels/",
                f"https://www.instagram.com/{user}/"):
        cookie_path=None
        try:
            opts={"quiet":True,"no_warnings":True,"extract_flat":True,
                  "playlistend":30,"ignoreerrors":True}
            if auth:
                # v12.62: signed-in yt-dlp fallback too (v12.62
                # behaviour); temp file deleted in finally.
                _cf=tempfile.NamedTemporaryFile("w",delete=False,suffix=".txt")
                _cf.write("# Netscape HTTP Cookie File\n"+"\n".join(
                    ".instagram.com\tTRUE\t/\tTRUE\t0\t%s\t%s"%(c.name,c.value)
                    for c in jar)); _cf.close()
                cookie_path=_cf.name
                opts["cookiefile"]=cookie_path
            with yt_dlp.YoutubeDL(opts) as y:
                info=y.extract_info(url,download=False)
            for e in (info or {}).get("entries") or []:
                u=(e or {}).get("url") or (e or {}).get("webpage_url") or ""
                if u and not u.startswith("http"):
                    u=f"https://www.instagram.com/p/{u}/"
                u=u.split("?")[0]
                if ("/reel/" in u or "/p/" in u) and u not in links:
                    links.append(u if u.endswith("/") else u+"/")
            if links: break
        except Exception as e:
            errors.append("yt-dlp: "+str(e)[:100])
        finally:
            if cookie_path:
                try: os.unlink(cookie_path)
                except OSError: pass
    if links:
        _cache_put(_iglist_cache,cache_key,(_time.time(),links[:30]),300)
        return jsonify(user=user,links=links[:30],error="",source="yt-dlp"+suffix)
    if not saw_profile:
        errors.append("profile page not served (not found or walled)")
    err="; ".join(errors)[:500] or "no posts served"
    _cache_put(_iglist_cache,neg_key,(_time.time(),err,3600),300)
    return jsonify(user=user,links=[],error=err,source="none"+suffix)


# v12.63 speed: one shared media proxy for /dl (googlevideo)
# and /igdl (Instagram/Facebook CDN).
# - The app's Range header is forwarded upstream and the 206 /
#   Content-Range / Content-Length answers are passed back, so
#   the app can resume and can download in parallel chunks
#   (4 connections). Before, /dl ignored Range: every resume
#   restarted from 0 and parallel chunks were impossible.
# - When the app sends no Range, googlevideo is fetched in
#   sequential 8 MB range chunks: a single long googlevideo
#   stream gets throttled hard, ranged chunks do not (the
#   same trick yt-dlp's --http-chunk-size uses).
# - 256 KB streaming chunks instead of 64 KB.
_UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
_CHUNK=262144
_RANGE_STEP=8*1024*1024

def _open(url,headers):
    req=urllib.request.Request(url,headers=headers)
    return urllib.request.urlopen(req,timeout=120)

def _stream(r):
    while True:
        chunk=r.read(_CHUNK)
        if not chunk: break
        yield chunk

def _proxy(url,headers,ranged_chunks):
    rng=request.headers.get("Range")
    if rng:
        headers=dict(headers); headers["Range"]=rng
    for _ in range(3):
        try:
            if rng or not ranged_chunks:
                r=_open(url,headers)
                first=r.read(_CHUNK)
                if len(first)<=1000 and not rng: continue
                def gen(first=first,r=r):
                    yield first
                    yield from _stream(r)
                resp=Response(gen(),status=r.status,
                              content_type=r.headers.get("Content-Type","video/mp4"))
                for h in ("Content-Length","Content-Range","Accept-Ranges"):
                    if r.headers.get(h): resp.headers[h]=r.headers[h]
                resp.headers["X-Accel-Buffering"]="no"
                return resp
            # No Range from the app: probe the total size, then
            # pull sequential 8 MB ranges from googlevideo.
            probe=_open(url,dict(headers,Range="bytes=0-0"))
            cr=probe.headers.get("Content-Range","")
            probe.close()
            total=int(cr.rsplit("/",1)[1]) if "/" in cr else 0
            if total<=0:
                # Upstream ignored Range: plain single stream.
                r=_open(url,headers)
                resp=Response(_stream(r),status=r.status,
                              content_type=r.headers.get("Content-Type","video/mp4"))
                for h in ("Content-Length","Accept-Ranges"):
                    if r.headers.get(h): resp.headers[h]=r.headers[h]
                resp.headers["X-Accel-Buffering"]="no"
                return resp
            def gen(url=url,headers=headers,total=total):
                pos=0
                while pos<total:
                    end=min(total-1,pos+_RANGE_STEP-1)
                    r=_open(url,dict(headers,Range="bytes=%d-%d"%(pos,end)))
                    got=0
                    while True:
                        chunk=r.read(_CHUNK)
                        if not chunk: break
                        got+=len(chunk); yield chunk
                    r.close()
                    if got==0: break
                    pos+=got
            resp=Response(gen(),content_type="video/mp4")
            resp.headers["Content-Length"]=str(total)
            resp.headers["Accept-Ranges"]="bytes"
            resp.headers["X-Accel-Buffering"]="no"
            return resp
        except Exception:
            continue
    return jsonify(error="fetch failed"),502

@app.route("/dl")
def dl():
    url=request.args.get("url","")
    if not _host_ok(url,("googlevideo.com",)):
        return jsonify(error="bad url"),400
    return _proxy(url,{"User-Agent":_UA,
                       "Referer":"https://www.youtube.com/",
                       "Origin":"https://www.youtube.com"},True)

@app.route("/igdl")
def igdl():
    # v12.48: proxy an Instagram/Facebook CDN media URL through
    # this server. A signed URL extracted here can be bound to
    # this server's IP and answer HTTP 403 when the phone tries
    # to download it directly; fetching it from here (the IP it
    # was signed for) works. Only IG/FB CDN hosts are allowed.
    url=request.args.get("url","")
    if not _host_ok(url,("cdninstagram.com","fbcdn.net","instagram.com")):
        return jsonify(error="bad url"),400
    return _proxy(url,{"User-Agent":_UA,
                       "Referer":"https://www.instagram.com/",
                       "Origin":"https://www.instagram.com",
                       "Accept":"video/mp4,video/*;q=0.9,*/*;q=0.5"},False)

# v12.68: Facebook activity check for category creator search.
# The phone asks here when its own routes found no public
# Facebook page for a username. Same logged-out routes from
# the server IP: Page plugin per username variant (underscore
# -> dot -> removed, trailing dot trimmed), then one crawler
# og check. No login, no cookies. Answers:
#   {"status":"page","name":...,"followers":N}
#   {"status":"profile"}  personal profile, no public count
#   {"status":"none"}     Facebook answered, no public page
#   {"status":"unknown"}  Facebook could not be reached
# Cached 1h per username so repeated searches stay light.
import re as _re
_fb_cache={}
_FB_CRAWLER="facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)"
_FB_DESK="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
def _fb_get(url,ua):
    try:
        req=urllib.request.Request(url,headers={
            "User-Agent":ua,"Accept-Language":"en-US,en;q=0.9"})
        with urllib.request.urlopen(req,timeout=15) as r:
            return r.status,r.read().decode("utf-8","ignore")
    except Exception:
        return 0,""
def _fb_count(s):
    try:
        s=str(s).replace(",","").strip().upper()
        mult=1
        if s.endswith("K"): mult,s=1000,s[:-1]
        elif s.endswith("M"): mult,s=1000000,s[:-1]
        elif s.endswith("B"): mult,s=1000000000,s[:-1]
        return int(round(float(s)*mult))
    except Exception:
        return -1
@app.route("/fbcheck")
def fbcheck():
    user=(request.args.get("user","") or "").strip()
    if not _re.fullmatch(r"[A-Za-z0-9._]{3,50}",user):
        return jsonify(status="unknown",error="bad user"),400
    now=_t.time()
    hit=_fb_cache.get(user.lower())
    if hit and now-hit[0]<3600:
        return jsonify(hit[1])
    variants=[]
    for v in (user,user.replace("_","."),user.replace("_",""),
              user.replace(".","")):
        v=v.strip(".")
        if len(v)>=3 and _re.fullmatch(r"[A-Za-z0-9.]+",v) \
                and ".." not in v and v not in variants:
            variants.append(v)
        if len(variants)>=4: break
    saw_fb=False; result=None
    for v in variants:
        url=("https://www.facebook.com/plugins/page.php?href="
             +urllib.parse.quote("https://www.facebook.com/"+v)
             +"&tabs=timeline&width=340&height=500")
        code,html=_fb_get(url,_FB_DESK)
        if html and "PagePlugin" in html: saw_fb=True
        m=_re.search(r'"pageName":"([^"]+)"',html)
        f=_re.search(r'"followerCountFormatted":"([^"]+)"',html)
        if m and f:
            n=_fb_count(f.group(1))
            if n>=0:
                result={"status":"page","name":m.group(1),
                        "followers":n}
                break
        _t.sleep(0.35)
    if result is None:
        best=next((v for v in variants if "." in v),
                  variants[0] if variants else user)
        code,html=_fb_get("https://www.facebook.com/"+best,
                          _FB_CRAWLER)
        if code==200 and html: saw_fb=True
        desc=_re.search(r'property="og:description"\s+content="([^"]*)"',html) \
            or _re.search(r'content="([^"]*)"\s+property="og:description"',html)
        desc=desc.group(1) if desc else ""
        title=_re.search(r'property="og:title"\s+content="([^"]*)"',html) \
            or _re.search(r'content="([^"]*)"\s+property="og:title"',html)
        title=title.group(1) if title else ""
        fm=_re.search(r"([\d,]+(?:\.\d+)?[KMB]?)\s+followers",desc,_re.I)
        if fm and _fb_count(fm.group(1))>=0:
            result={"status":"page","name":title,
                    "followers":_fb_count(fm.group(1))}
        elif title and "is on facebook" in desc.lower():
            result={"status":"profile","name":title}
    if result is None:
        result={"status":"none" if saw_fb else "unknown"}
    _cache_put(_fb_cache,user.lower(),(now,result),300)
    return jsonify(result)


# v12.73: category creator discovery for TikTok / Instagram /
# X. Their own search is walled logged-out, so the app also
# asks here: the same public web-search routes (Bing RSS/HTML,
# DuckDuckGo) from the server IP, which search engines often
# answer differently than a phone IP. Returns only usernames
# of the requested platform; the app verifies each candidate
# on its own platform and applies all filters. No login, no
# cookies, no third-party downloader backend. Cached 1h.
import base64 as _b64
_cat_cache={}; _cat_lock=_th_top.Lock()
_CAT_PATTERNS={
 "tiktok":(r"tiktok\.com/@([A-Za-z0-9._]{2,30})",
   {"video","tag","search","discover","login","signup","foryou",
    "following","live","music","effect","upload","inbox","profile"}),
 "instagram":(r"instagram\.com/([A-Za-z0-9._]{2,30})",
   {"explore","p","reel","reels","stories","accounts","direct",
    "tv","about","legal","developer","instagram","popular","web","api"}),
 "x":(r"(?:x|twitter)\.com/@?([A-Za-z0-9_]{2,15})(?![A-Za-z0-9_])",
   {"home","search","explore","notifications","messages","i",
    "settings","login","signup","intent","share","hashtag",
    "compose","following","followers","status","tos","privacy","en","guide",
    "content","apitools","getstarted","advanced","robots","developers",
    "developer","about","download","jobs","business","advertising",
    "analytics","moments","topics","lists","communities","verified","premium"}),
}
def _cat_parse(plat,body,out):
    pat,junk=_CAT_PATTERNS[plat]
    dec=(body or "").replace("%40","@").replace("%2F","/")\
        .replace("%2f","/").replace("\\/","/").replace("&amp;","&")
    for m in _re.finditer(r"uddg=([^&\"' ]+)",body or ""):
        try: dec+=" "+urllib.parse.unquote(m.group(1))
        except Exception: pass
    for m in _re.finditer(r"[?&]u=a1([A-Za-z0-9_\-]+)",body or ""):
        try:
            g=m.group(1); g+="="*(-len(g)%4)
            dec+=" "+_b64.urlsafe_b64decode(g).decode("utf-8","ignore")
        except Exception:
            pass
    for m in _re.finditer(pat,dec):
        u=m.group(1).strip(".")
        if len(u)>=2 and u.lower() not in junk \
                and u.lower() not in [x.lower() for x in out]:
            out.append(u)

# v12.78 (Zahid): related hashtags - searching #podcast must
# also search the hashtags podcast videos commonly use
# (#podcastclips, #podcaster, #talkshow...), so the pool
# fills to about 15 after the app filters.
_RELATED_TAGS={
 "podcast":"podcastclips podcaster podcasting podcastshow podcastlife talkshow interview podcastcommunity podcasters",
 "diy":"diyprojects doityourself handmade woodworking homedecor craft diyhomedecor",
 "rust":"rustremoval restoration metalrestoration satisfying asmr rusty",
 "tinyhouse":"tinyhome tinyhousemovement cabin offgrid smallhouse",
 "cooking":"foodie recipeoftheday homecooking chef foodlover cookingathome",
 "food":"foodie foodlover recipeoftheday homecooking yummy chef",
 "recipe":"recipeoftheday homecooking foodie easyrecipes cookingathome",
 "fitness":"gymlife workout fitnessmotivation bodybuilding healthylifestyle training",
 "gym":"gymlife workout bodybuilding fitnessmotivation training",
 "beauty":"makeupartist beautytips skincare glowup makeuptutorial",
 "makeup":"makeupartist beautytips glowup makeuptutorial skincare",
 "dog":"doglover puppy cutedogs petlover dogsoftiktok",
 "pets":"petlover doglover catlover cutepets puppy",
 "cat":"catlover cutecats petlover kitten",
 "car":"carlover supercar carcommunity detailing carsofinstagram",
 "cleaning":"cleantok cleaningmotivation deepclean homehacks satisfyingclean",
 "travel":"travelgram wanderlust travelblogger adventure travelphotography",
 "money":"entrepreneur smallbusiness businesstips finance makemoneyonline",
 "business":"entrepreneur smallbusiness businesstips marketing startup",
 "funny":"comedyvideos funnymemes humor laugh dailymemes",
 "comedy":"funnyvideos comedyvideos humor funnymemes standupcomedy",
 "music":"musician singer newmusic musiclover covermusic",
 "tech":"gadgets techtok innovation smartphone aitools",
 "sports":"sportsnews highlights footballfans cricketlover",
 "football":"footballfans soccer sportsnews highlights",
 "cricket":"cricketlover cricketfans sportsnews highlights",
 "motivation":"motivationalquotes successmindset inspiration dailymotivation",
 "love":"lovestory couplegoals relationshipgoals romantic",
 "home":"homedecor homeimprovement interiordecor dreamhome",
 "garden":"gardenlife plantlover gardeningtips homegarden",
 "gardening":"gardenlife plantlover gardeningtips homegarden",
 "fishing":"fishinglife angler fishingtrip catchandrelease",
 "camping":"campinglife outdoors naturelover vanlife",
 "art":"artist drawingtutorial painting artlover sketch",
 "drawing":"artist sketch drawingtutorial artlover painting",
 "dance":"dancer dancechallenge choreography dancetok",
 "gaming":"gamer gamingcommunity gameplay streamer",
 "history":"historyfacts historical didyouknow facts",
 "science":"sciencefacts space physics education facts",
 "health":"healthtips wellness healthyfood mentalhealth",
 "fashion":"fashionstyle ootd fashionblogger styleinspo",
 "photography":"photographer photooftheday portraitphotography streetphotography",
 "asmr":"asmrsounds satisfying relaxing asmrtok",
 "satisfying":"oddlysatisfying satisfyingvideos asmr relaxation",
 "story":"storytelling truestory storytime emotional",
 "horror":"horrorstories scary creepypasta ghoststories",
 "news":"breakingnews newsupdate dailynews worldnews",
 "woodworking":"woodwork carpentry diyprojects handmade woodcraft",
 "restoration":"restore satisfying oldtonew vintage restorationproject",
 "interview":"talkshow podcastclips conversation streetinterview",
 "talkshow":"podcastclips interview conversation podcast",
}
def _related_tags(q):
    tag=_re.sub(r"[^A-Za-z0-9]","",q or "").lower()
    if not tag: return []
    out=[]
    for k,v in _RELATED_TAGS.items():
        if tag==k or k in tag or tag in k or k in (q or "").lower():
            for t in v.split():
                if t not in out: out.append(t)
    for cp in ("clips","show","life","community","world","tips",
               "viral","lovers","hub","daily","creator"):
        if tag+cp not in out: out.append(tag+cp)
    if "best"+tag not in out: out.append("best"+tag)
    return [t for t in out if t!=tag][:16]
@app.route("/catsearch")
def catsearch():
    plat=(request.args.get("plat","") or "").strip().lower()
    q=(request.args.get("q","") or "").strip().lstrip("#")[:80]
    if plat not in _CAT_PATTERNS or not q:
        return jsonify(users=[],error="bad plat/q"),400
    # v12.80 (Zahid: TikTok #podcast 7, Skip only 1): deep =
    # creators already shown. A Skip search must paginate
    # past the cached first pool - before, the 1h cache
    # returned the identical list and everyone left had
    # already failed the app filters in the first search.
    try: deep=max(0,min(300,int(request.args.get("deep","0"))))
    except Exception: deep=0
    key="v5|"+plat+"|"+q.lower()+"|"+str(deep//10); now=_t.time()
    hit=_cat_cache.get(key)
    if hit and now-hit[0]<3600:
        return jsonify(users=hit[1],cached=True)
    # One search at a time: parallel searches multiply the
    # search-engine volume and risk an IP block for everyone.
    with _cat_lock:
        hit=_cat_cache.get(key)
        if hit and _t.time()-hit[0]<3600:
            return jsonify(users=hit[1],cached=True)
        return _catsearch_run(plat,q,key,deep)

def _catsearch_run(plat,q,key,deep=0):
    now=_t.time()
    site={"tiktok":"tiktok.com","instagram":"instagram.com",
          "x":"x.com"}[plat]
    # v12.74: many query variants - each returns a partly
    # different set of profiles, and the app filters
    # (followers/videos/original) cut some, so a shallow
    # pool left only 7 creators instead of about 15.
    queries=["site:%s %s %s"%(site,q,v) for v in
             ("followers","clips followers","creator followers",
              "daily followers","viral followers",
              "videos followers","show followers","creator")]
    engines=("https://www.bing.com/search?format=rss&q=",
             "https://www.bing.com/search?count=30&q=",
             "https://html.duckduckgo.com/html/?q=",
             "https://lite.duckduckgo.com/lite/?q=")
    if plat=="tiktok":
        # v12.76: deeper TikTok pool to fill 15 after the
        # follower/video/original filters - more Bing variants
        # plus DuckDuckGo (partly different set than Bing).
        queries=["site:tiktok.com "+q+" "+v for v in
                 ("followers","clips followers","creator followers",
                  "daily followers","viral followers",
                  "videos followers","show followers","creator",
                  "host followers","account followers",
                  "official followers","best followers",
                  "top followers","live followers","tips followers",
                  "tutorial followers","review followers",
                  "daily videos followers","viral videos followers")]
        engines=("https://www.bing.com/search?format=rss&q=",
                 "https://html.duckduckgo.com/html/?q=",
                 "https://lite.duckduckgo.com/lite/?q=",
                 "https://www.bing.com/search?count=30&q=")
    if plat=="x":
        # v12.76 (Zahid: X #podcast found nobody): Bing returns
        # no x.com profiles for these queries (live-checked
        # 2026-12-23) while DuckDuckGo returns real ones for
        # every variant - DDG first for X, Bing only after.
        queries=["site:x.com "+q+" "+v for v in
                 ("","creator","host","daily","videos","clips",
                  "show","followers","media")]
        queries=[x.strip() for x in queries]
        engines=("https://html.duckduckgo.com/html/?q=",
                 "https://lite.duckduckgo.com/lite/?q=",
                 "https://www.bing.com/search?format=rss&q=")
    # v12.78: related-hashtag queries after the word variants
    queries=queries+["site:%s #%s followers"%(site,t)
                     for t in _related_tags(q)]
    # Fan-out kept EXACTLY as uploaded (Zahid's setting: pool
    # must fill ~15 creators after the app filters; a shallower
    # pool left only 7). Only safety added around it: one
    # search at a time (lock in catsearch) + 1h cache, so the
    # same hashtag/username within the hour answers from cache
    # with no new search-engine requests.
    users=[]
    # v12.80: deeper pool (140) and, on Skip (deep>0),
    # paginated result pages first (Bing first=11/21/31,
    # DDG s=30/60) so genuinely new creators come back.
    pages=[("",0)]
    if deep>0:
        pages=[("&first=11",30),("&first=21",60),
               ("&first=31",90),("",0)]
    for suffix,ddg_off in pages:
        if len(users)>=140: break
        for url in engines:
            if len(users)>=110 and not suffix: break
            for query in queries:
                if len(users)>=140: break
                u=url+urllib.parse.quote(query)
                if suffix and "bing.com" in url:
                    u+=suffix
                elif ddg_off and "duckduckgo" in url:
                    u+="&s=%d&dc=%d"%(ddg_off,ddg_off+1)
                code,html=_fb_get(u,_FB_DESK)
                if html: _cat_parse(plat,html,users)
                _t.sleep(0.4)
                if url.endswith("format=rss&q=") \
                        and len(users)>=110 and not suffix:
                    break
    # v12.76: never cache an empty pool - one walled search
    # poisoned the next hour of retries with "no creators".
    if users: _cache_put(_cat_cache,key,(now,users),200)
    return jsonify(users=users)

# v12.76: X profile check for category search. fxtwitter
# intermittently 404s real accounts, so the app also asks here:
# X's own crawler profile meta (name, bio, avatar, Posts count)
# from the server IP. No login, no cookies. Cached 1h.
_xprof_cache={}
@app.route("/xprofile")
def xprofile():
    user=(request.args.get("user","") or "").strip().lstrip("@")
    if not _re.fullmatch(r"[A-Za-z0-9_]{2,15}",user):
        return jsonify(found=False,error="bad user"),400
    now=_t.time()
    hit=_xprof_cache.get(user.lower())
    if hit and now-hit[0]<3600:
        return jsonify(hit[1])
    code,html=_fb_get("https://x.com/"+user,"Twitterbot/1.0")
    out={"found":False}
    if html:
        def meta(prop):
            m=_re.search(r'<meta[^>]+(?:property|name)="%s"[^>]+content="([^"]*)"'%_re.escape(prop),html)
            if m: return m.group(1)
            m=_re.search(r'<meta[^>]+content="([^"]*)"[^>]+(?:property|name)="%s"'%_re.escape(prop),html)
            return m.group(1) if m else ""
        m=_re.match(r"^(.+?)\s*\(@([A-Za-z0-9_]{2,15})\)",meta("og:title"))
        if m and m.group(2).lower()==user.lower():
            posts=_fb_count(meta("twitter:data1")) \
                if meta("twitter:label1")=="Posts" else -1
            out={"found":True,"screen_name":m.group(2),
                 "name":m.group(1).strip(),
                 "avatar":meta("og:image"),
                 "bio":meta("og:description").replace("&amp;","&")
                       .replace("&#x27;","'").replace("&quot;",'"'),
                 "posts":posts}
    if out.get("found"): _cache_put(_xprof_cache,user.lower(),(now,out),300)
    return jsonify(out)


# v13.1: public profile-photo lookup for the app's Add
# profiles / Daily rows when the phone is walled (IG login
# wall, FB static og:image, YT consent page). Public avatar
# URLs only, no login, no cookies. Cached 6h per plat+user.
import json as _json_av
_avatar_cache={}
def _av_get(url,ua,headers=None):
    try:
        h={"User-Agent":ua,"Accept-Language":"en-US,en;q=0.9"}
        if headers: h.update(headers)
        req=urllib.request.Request(url,headers=h)
        with urllib.request.urlopen(req,timeout=15) as r:
            return r.status,r.read().decode("utf-8","ignore")
    except Exception:
        return 0,""
def _av_og(html):
    m=_re.search(r'property="og:image"\s+content="([^"]+)"',html) \
        or _re.search(r'content="([^"]+)"\s+property="og:image"',html)
    return m.group(1).replace("&amp;","&") if m else ""
@app.route("/avatar")
def avatar():
    plat=(request.args.get("plat","") or "").strip().lower()
    user=(request.args.get("user","") or "").strip().lstrip("@")
    if plat not in ("instagram","facebook","youtube") \
            or not _re.fullmatch(r"[A-Za-z0-9._-]{2,60}",user):
        return jsonify(avatar="",error="bad request"),400
    key=plat+":"+user.lower(); now=_t.time()
    hit=_avatar_cache.get(key)
    if hit and now-hit[0]<21600:
        return jsonify(avatar=hit[1])
    pic=""
    if plat=="facebook":
        code,body=_av_get("https://graph.facebook.com/"
            +urllib.parse.quote(user)
            +"/picture?type=large&redirect=false",_FB_DESK)
        try:
            d=_json_av.loads(body).get("data",{})
            if not d.get("is_silhouette"):
                pic=d.get("url","") or ""
        except Exception:
            pass
        if "static.xx.fbcdn.net/rsrc" in pic: pic=""
    elif plat=="youtube":
        base=("https://www.youtube.com/channel/"+user
              if user.startswith("UC") and len(user)>20
              else "https://www.youtube.com/@"+user)
        code,html=_av_get(base+"?hl=en&gl=US",_FB_DESK)
        img=_av_og(html)
        if "yt3" in img: pic=img
        if not pic:
            m=_re.search(r'"(https://yt3\.[^"]+)"',html)
            if m: pic=m.group(1).replace("\\u0026","&")
    else:  # instagram
        code,body=_av_get("https://www.instagram.com/api/v1/"
            "users/web_profile_info/?username="
            +urllib.parse.quote(user),_FB_DESK,
            {"X-IG-App-ID":"936619743392459",
             "Referer":"https://www.instagram.com/"+user+"/"})
        m=_re.search(r'"profile_pic_url_hd":"([^"]+)"',body) \
            or _re.search(r'"profile_pic_url":"([^"]+)"',body)
        if m: pic=m.group(1).replace("\\/","/")
        if not pic:
            for path in ("/"+user+"/","/"+user+"/reels/"):
                code,html=_av_get("https://www.instagram.com"+path,
                                  _FB_CRAWLER)
                img=_av_og(html)
                if img and "static.cdninstagram.com/rsrc" not in img:
                    pic=img; break
                m=_re.search(r'"profile_pic_url[^"]*":"([^"]+)"',html)
                if m:
                    pic=m.group(1).replace("\\/","/"); break
    if pic.startswith("http"):
        _cache_put(_avatar_cache,key,(now,pic),300)
        return jsonify(avatar=pic)
    return jsonify(avatar=""),404

# v13.5 (Zahid): deep TikTok profile listing. Creators often
# upload series videos WITHOUT putting them in a playlist, so
# the app series list (embed page + playlists) missed videos
# (gap May-Jul for @builtinpink). yt-dlp flat-extracts the
# whole profile here; app merges + dedupes, oldest-first.
_ttlist_cache={}
_ttlist_lock=_th_top.Lock()
@app.route("/ttlist")
def ttlist():
    user=(request.args.get("user") or "").strip().lstrip("@")
    if not _re_top.fullmatch(r"[A-Za-z0-9._]{1,40}",user):
        return jsonify(error="bad user"),400
    try: mx=max(10,min(500,int(request.args.get("max") or 300)))
    except Exception: mx=300
    key=(user.lower(),mx); now=_t_top.time()
    hit=_ttlist_cache.get(key)
    if hit and now-hit[0]<1800:
        return jsonify(user=user,videos=hit[1],count=len(hit[1]),
                       route="server yt-dlp (cached)")
    with _ttlist_lock:
        hit=_ttlist_cache.get(key)
        if hit and _t_top.time()-hit[0]<1800:
            return jsonify(user=user,videos=hit[1],count=len(hit[1]),
                           route="server yt-dlp (cached)")
        opts={"quiet":True,"no_warnings":True,"extract_flat":"in_playlist",
              "playlistend":mx,"ignoreerrors":True,
              "socket_timeout":30,"retries":2}
        try:
            with yt_dlp.YoutubeDL(opts) as y:
                info=y.extract_info("https://www.tiktok.com/@"+user,
                                    download=False)
        except Exception as e:
            return jsonify(error=str(e)[:300]),502
        vids=[]; seen=set()
        for e in (info or {}).get("entries") or []:
            if not e: continue
            vid=str(e.get("id") or "")
            if not vid.isdigit() or len(vid)<10 or vid in seen: continue
            seen.add(vid)
            thumb=e.get("thumbnail") or ""
            if not thumb:
                th=e.get("thumbnails") or []
                if th: thumb=th[-1].get("url") or ""
            vids.append({"id":vid,
                         "caption":(e.get("title") or e.get("description") or "")[:300],
                         "cover":thumb,
                         "createTime":int(e.get("timestamp") or 0)})
        if not vids:
            return jsonify(error="no videos listed (private account or TikTok blocked the list)"),502
        _cache_put(_ttlist_cache,key,(_t_top.time(),vids),100)
        return jsonify(user=user,videos=vids,count=len(vids),
                       route="server yt-dlp")

@app.route("/")
def home(): return "ZK Downloader server OK"
if __name__=="__main__":
    # threaded=True so one long /catsearch or extraction does not
    # block every other request. (gunicorn would be better
    # still, but the Railway start command is not changed here
    # so the existing deploy keeps working.)
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT",8080)),threaded=True)
