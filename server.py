# ZK Transfer Anywhere Transfer (anywhere 1.0): POST
# /anywhere/create, /anywhere/chunk, /anywhere/complete,
# /anywhere/info, /anywhere/done and GET /anywhere/chunk.
# Encrypted chunk relay through this server for internet
# transfer by code/QR (not direct P2P, not the nearby
# Direct link). Clients encrypt AES-GCM on-device and send
# only room_hash=sha256(room part of the code); the key,
# filename and plaintext never reach this server - chunk 0
# is encrypted metadata, chunks 1.. encrypted file data,
# all opaque here. Rooms live under /tmp/zkanywhere/
# (override ZK_ANYWHERE_DIR), expire after 2 hours, and
# /tmp is ephemeral: a redeploy/restart loses in-flight
# transfers. No secrets in this file (public GitHub).
# ZK device registry (v16.4): POST /devices/register,
# /devices/list, /devices/delete. ZK Downloader (PC+mobile,
# app="downloader", register-token auth) and ZK Hub PC
# (app="hub", verified with the Hub account auth_hash via
# /hub/login's check) auto-register username+device name so
# ZK Admin can list them. One JSON file devices_data/
# devices.json beside server.py (override ZK_DEVICES_DIR);
# only sha256 verifier hashes of the tokens live here, never
# the tokens/secrets themselves. NOTE: Render/Railway file
# storage is ephemeral - the registry can be lost on
# redeploy/restart; clients re-register on login/start and
# register to BOTH servers, and Admin merges both lists.
# ZK Hub signup+sync (Hub v2.3): POST /hub/signup,
# /hub/signup/check-username, /hub/signup/verify,
# /hub/signup/resend, /hub/password/forgot,
# /hub/password/reset, /hub/login, /hub/sync/push,
# /hub/sync/pull, and admin-only /hub/admin/requests,
# /hub/admin/approve, /hub/admin/reject. Signup needs email
# OTP first, then admin approval in ZK Admin; login works
# only after approval. The old first-login auto-create
# (/hub/register) is REMOVED. OTP mail is sent only when the
# admin sets mail env vars on the server (never in this
# public file): ZK_BREVO_API_KEY or ZK_RESEND_API_KEY plus
# ZK_MAIL_FROM, or ZK_SMTP_HOST/ZK_SMTP_PORT/ZK_SMTP_USER/
# ZK_SMTP_PASS (+ZK_MAIL_FROM). Without them signup answers
# honestly that OTP email is not set up yet. Stores PROFILE
# SETTINGS ONLY as client-encrypted ciphertext (AES-GCM key derived
# from the account password on the PC; the password itself is never
# sent - the client sends a PBKDF2 auth hash and this server stores
# only sha256 of that hash). No Facebook passwords, cookies or
# sessions ever reach this server. One JSON file per account under
# hub_sync_data/ beside server.py (override ZK_HUB_SYNC_DIR).
# PERSISTENT ACCOUNTS (2026-12-25): Render/Railway file storage
# is ephemeral - local account files ARE lost on redeploy/
# restart/spin-down. So Hub accounts (+ device list) live in a
# free external Redis store (Upstash REST, stdlib HTTPS only,
# no new dependency) when env vars UPSTASH_REDIS_REST_URL +
# UPSTASH_REDIS_REST_TOKEN are set on the server (aliases
# ZK_STORE_URL/ZK_STORE_TOKEN also work). Set them ONLY on the
# permanent Render server - Hub accounts/passwords must never
# live on the temporary Railway server (ZK Hub v3.0+ talks to
# Render only). Token goes in server env vars ONLY, never in
# this public file/GitHub/chat. With the store set, accounts
# survive every server.py upload/redeploy/restart. Without it,
# NEW signups are refused (503) instead of creating an account
# that would silently vanish; existing local accounts still
# load and auto-migrate into the store on first use.
# ZK Downloader server v16.4 - YouTube + Instagram via yt-dlp
# v16.4: in-app update endpoints. GET /update.json serves
# update.json beside server.py when present, else a built-in
# v16.4 default (absolute URLs built from the request host;
# sha256/size filled in automatically once the file is in
# updates/). GET /update/<filename> serves only files inside
# the updates/ folder beside server.py (no path traversal),
# with an honest 404 JSON until the file is uploaded there.
# GET /version reports the app/server version. To publish an
# update: put ZK-Downloader-v16.4.apk (and/or the Windows .exe)
# in updates/ in the GitHub zk-Server repo; optionally add an
# update.json beside server.py to override version/notes/URLs.
# v12.99: /yt format pick no longer requires avc1 mp4 (Zahid
# 05:05 screenshot: ios_producer/android_vr gave 4 formats but
# none avc1, so server failed). Tier 1 avc1+m4a, tier 2 any
# codec (vp9/av01/hevc, mp4/webm) + best audio (opus/m4a),
# tier 3 progressive; vcodec/acodec/ext returned so the app
# muxes MP4 or WebM correctly. Wider client ladder.
# Version matches ZK Downloader APK v16.4 (Zahid: update server
# version alongside the APK). IG listing
# session/pacing/cache/GraphQL fixes restored, strict CDN host
# checks, directVideoUrl/directAudioUrl on /yt and /ig, cookie
# temp files deleted, bounded caches, /catsearch locked (fan-out unchanged).
# No residential-proxy support. Endpoints stay keyless like
# before (the app sends no key) - keep the server address
# private, anyone who knows it can use these endpoints.
from flask import Flask, request, jsonify, Response, send_from_directory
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

# v16.4: in-app update check + download (see header note).
# update.json beside this file overrides the built-in default;
# relative URLs in it are made absolute from the request host,
# and a blank sha256 / 0 size is filled from the real file in
# updates/ when that file has been uploaded.
import json as _json_upd, mimetypes as _mimetypes
APP_VERSION="16.4"
_BASE_DIR=os.path.dirname(os.path.abspath(__file__))
_UPDATE_DIR=os.path.join(_BASE_DIR,"updates")
_UPDATE_JSON=os.path.join(_BASE_DIR,"update.json")
_sha_cache={}

def _abs_url(url):
    if not isinstance(url,str) or not url: return url
    if url.startswith(("http://","https://")): return url
    # Railway/Render terminate HTTPS and pass X-Forwarded-Proto;
    # fall back to the scheme Flask itself saw.
    scheme=(request.headers.get("X-Forwarded-Proto")
            or request.scheme or "https").split(",")[0].strip().lower()
    if scheme not in ("http","https"): scheme="https"
    path=url if url.startswith("/") else "/"+url
    return scheme+"://"+request.host+path

def _update_file_meta(filename):
    # sha256+size of updates/<filename>, cached by mtime+size so
    # a big APK is not re-hashed on every update check. Basename
    # only: anything with a path part is refused.
    if not filename or filename!=os.path.basename(filename):
        return None
    path=os.path.join(_UPDATE_DIR,filename)
    try: st=os.stat(path)
    except OSError: return None
    if not os.path.isfile(path): return None
    key=(path,st.st_mtime_ns,st.st_size)
    hit=_sha_cache.get(key)
    if hit: return hit
    h=_hashlib.sha256()
    try:
        with open(path,"rb") as f:
            while True:
                chunk=f.read(1024*1024)
                if not chunk: break
                h.update(chunk)
    except OSError:
        return None
    meta={"sha256":h.hexdigest(),"size":st.st_size}
    _sha_cache.clear(); _sha_cache[key]=meta
    return meta

def _enrich_update_section(section):
    if not isinstance(section,dict): return section
    out=dict(section)
    if "url" in out: out["url"]=_abs_url(out.get("url"))
    url=section.get("url") or ""
    filename=""
    if isinstance(url,str) and url:
        filename=urllib.parse.unquote(
            urllib.parse.urlparse(url).path).rsplit("/",1)[-1]
    if filename and (not out.get("sha256") or not out.get("size")):
        meta=_update_file_meta(filename)
        if meta:
            if not out.get("sha256"): out["sha256"]=meta["sha256"]
            if not out.get("size"): out["size"]=meta["size"]
    return out

def _default_update():
    return {"version":APP_VERSION,"notes":"",
            "android":_enrich_update_section(
                {"url":"/update/ZK-Downloader-v16.4.apk",
                 "sha256":"","size":0}),
            "windows":_enrich_update_section(
                {"url":"/update/ZK-Downloader-Windows-v16.4.exe",
                 "sha256":"","size":0})}

@app.route("/update.json")
def update_json():
    if os.path.isfile(_UPDATE_JSON):
        try:
            with open(_UPDATE_JSON,encoding="utf-8") as f:
                data=_json_upd.load(f)
        except Exception as e:
            return jsonify(error="update.json is invalid: "
                           +str(e)[:200]),500
        if not isinstance(data,dict):
            return jsonify(error="update.json must contain "
                           "a JSON object"),500
        out=dict(data)
        for k in ("android","windows"):
            if k in out: out[k]=_enrich_update_section(out[k])
        if "url" in out: out["url"]=_abs_url(out["url"])
        resp=jsonify(out)
    else:
        resp=jsonify(_default_update())
    resp.headers["Cache-Control"]="no-cache"
    return resp

# ZK Hub in-app update (v3.1): GET /hub-update.json serves
# hub-update.json beside server.py when present, else a built-in
# default naming the current Hub release. To publish a newer
# Hub: upload updates/ZK-Hub-Windows-v<version>.exe to the
# GitHub zk-Server repo and add hub-update.json with the new
# version (sha256/size are filled from the uploaded file).
HUB_APP_VERSION="3.1"
_HUB_UPDATE_JSON=os.path.join(_BASE_DIR,"hub-update.json")

def _default_hub_update():
    return {"version":HUB_APP_VERSION,"notes":"",
            "windows":_enrich_update_section(
                {"url":"/update/ZK-Hub-Windows-v"+HUB_APP_VERSION+".exe",
                 "sha256":"","size":0})}

@app.route("/hub-update.json")
def hub_update_json():
    if os.path.isfile(_HUB_UPDATE_JSON):
        try:
            with open(_HUB_UPDATE_JSON,encoding="utf-8") as f:
                data=_json_upd.load(f)
        except Exception:
            return jsonify(error="Could not reach the server"),500
        if not isinstance(data,dict):
            return jsonify(error="Could not reach the server"),500
        out=dict(data)
        if "windows" in out:
            out["windows"]=_enrich_update_section(out["windows"])
        resp=jsonify(out)
    else:
        resp=jsonify(_default_hub_update())
    resp.headers["Cache-Control"]="no-cache"
    return resp

_UPDATE_MIMETYPES={
    ".apk":"application/vnd.android.package-archive",
    ".exe":"application/vnd.microsoft.portable-executable",
    ".json":"application/json",
    ".txt":"text/plain",
}

@app.route("/update/<path:filename>")
def update_file(filename):
    # Serve ONLY a plain file directly inside updates/ beside
    # server.py. Any path part, "..", backslash or symlink
    # escaping that folder is refused (404 JSON, same as a file
    # that has not been uploaded yet - nothing is leaked).
    updates_real=os.path.realpath(_UPDATE_DIR)
    path=os.path.realpath(os.path.join(updates_real,filename))
    if (not filename or "/" in filename or "\\" in filename
            or "\x00" in filename or filename in (".","..")
            or os.path.dirname(path)!=updates_real
            or not os.path.isfile(path)):
        return jsonify(error="update file not uploaded yet",
                       filename=os.path.basename(filename or ""),
                       uploaded=False),404
    ext=os.path.splitext(filename)[1].lower()
    mimetype=(_UPDATE_MIMETYPES.get(ext)
              or _mimetypes.guess_type(filename)[0]
              or "application/octet-stream")
    return send_from_directory(updates_real,filename,
                               mimetype=mimetype,
                               as_attachment=True,
                               download_name=filename,
                               conditional=True)


# ---- ZK Hub account sync (v1.7): settings ciphertext only ----
import json as _json_hub, hmac as _hmac_hub
_HUB_DIR=os.environ.get("ZK_HUB_SYNC_DIR") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)),"hub_sync_data")
_hub_lock=_th_top.Lock()
_hub_fails={}  # (ip,username) -> [timestamps of failed logins]

def _hub_user_ok(u):
    return (isinstance(u,str) and 3<=len(u)<=40
            and all(c.isalnum() or c in "._-@" for c in u))

def _hub_key(username):
    return _hashlib.sha256(username.strip().lower().encode()).hexdigest()

def _hub_path(username):
    return os.path.join(_HUB_DIR,_hub_key(username)+".json")

# ---- Persistent store (free Upstash Redis REST) ----
# Accounts must never delete when server.py changes: the
# store lives OUTSIDE Render, so redeploys cannot wipe it.
def _store_conf():
    # Tolerant parsing: the Upstash console copy button copies BOTH
    # lines (NAME="value" pairs), and its code example copies a JS
    # snippet - if either whole block was pasted into a VALUE field,
    # pull the real URL/token out of it instead of failing silently.
    import re as _re_store
    raw_url=(os.environ.get("UPSTASH_REDIS_REST_URL")
             or os.environ.get("ZK_STORE_URL") or "")
    raw_token=(os.environ.get("UPSTASH_REDIS_REST_TOKEN")
               or os.environ.get("ZK_STORE_TOKEN") or "")
    def _clean(v):
        return v.strip().strip("\"'").strip().rstrip("/")
    url=_clean(raw_url)
    if not url.startswith("https://"):
        m=_re_store.search(r"https://[A-Za-z0-9.\-]+\.upstash\.io",raw_url)
        url=m.group(0) if m else ""
    token=_clean(raw_token)
    if ("=" in token or " " in token or "\n" in token
            or token.startswith(("import","const","UPSTASH"))):
        m=(_re_store.search(
                r"UPSTASH_REDIS_REST_TOKEN\s*=\s*[\"']([^\"']+)[\"']",
                raw_token)
           or _re_store.search(r"token\s*:\s*[\"']([^\"']+)[\"']",
                               raw_token))
        token=m.group(1).strip() if m else ""
    # A masked copy (****) is not a real token.
    if token and set(token)<={"*"}:
        token=""
    return (url,token) if url.startswith("https://") and token else (None,None)

def _store_on():
    return _store_conf()[0] is not None

def _store_cmd(*args):
    url,token=_store_conf()
    if not url:
        raise OSError("persistent store not set up")
    body=_json_hub.dumps([str(a) for a in args]).encode("utf-8")
    last=None
    for _try in range(2):
        try:
            req=urllib.request.Request(url,data=body,headers={
                "Authorization":"Bearer "+token,
                "Content-Type":"application/json"})
            with urllib.request.urlopen(req,timeout=15) as r:
                out=_json_hub.loads(r.read().decode("utf-8"))
            if isinstance(out,dict) and out.get("error"):
                raise OSError("persistent store error")
            return out.get("result") if isinstance(out,dict) else None
        except OSError:
            raise
        except Exception as e:
            last=e
    raise OSError("persistent store unreachable") from last

def _hub_load_local(username):
    try:
        with open(_hub_path(username),encoding="utf-8") as f:
            data=_json_hub.load(f)
        return data if isinstance(data,dict) else None
    except Exception:
        return None

def _hub_save_local(username,data):
    os.makedirs(_HUB_DIR,exist_ok=True)
    path=_hub_path(username)
    tmp=path+".tmp.%d.%d"% (os.getpid(),_th_top.get_ident())
    with open(tmp,"w",encoding="utf-8") as f:
        _json_hub.dump(data,f)
    os.replace(tmp,path)

def _hub_load(username):
    if _store_on():
        raw=_store_cmd("HGET","zk:hub:accounts",_hub_key(username))
        if raw:
            try:
                data=_json_hub.loads(raw)
                return data if isinstance(data,dict) else None
            except Exception:
                return None
        # Not in store yet: migrate a surviving local file in.
        local=_hub_load_local(username)
        if local:
            _hub_save(username,local)
            return local
        return None
    return _hub_load_local(username)

def _hub_save(username,data):
    if _store_on():
        # Store first: if it fails, raise (callers answer
        # "Could not reach the server") - never pretend an
        # account was saved when it only reached ephemeral disk.
        _store_cmd("HSET","zk:hub:accounts",_hub_key(username),
                   _json_hub.dumps(data))
        try: _hub_save_local(username,data)
        except Exception: pass
        return
    _hub_save_local(username,data)

def _hub_verifier(auth_hash):
    return _hashlib.sha256((auth_hash or "").encode()).hexdigest()

def _hub_body():
    data=request.get_json(silent=True)
    return data if isinstance(data,dict) else {}

def _hub_rate_limited(username):
    # 20 failed attempts per 10 minutes per IP+username.
    key=((request.headers.get("X-Forwarded-For") or request.remote_addr or "?")
         .split(",")[0].strip(),username.strip().lower())
    now=_t_top.time()
    hits=[t for t in _hub_fails.get(key,[]) if now-t<600]
    _hub_fails[key]=hits
    return key,len(hits)>=20

def _hub_auth(username,auth_hash):
    """Returns (account_dict, error_response)."""
    if not _hub_user_ok(username):
        return None,(jsonify(ok=False,error="username is not valid"),400)
    if not (isinstance(auth_hash,str) and len(auth_hash)==64
            and all(c in "0123456789abcdef" for c in auth_hash.lower())):
        return None,(jsonify(ok=False,error="bad login data"),400)
    key,limited=_hub_rate_limited(username)
    if limited:
        return None,(jsonify(ok=False,
            error="too many failed logins - wait 10 minutes and try again"),429)
    acct=_hub_load(username)
    if not acct:
        _hub_fails.setdefault(key,[]).append(_t_top.time())
        return None,(jsonify(ok=False,
            error="account not found - sign up first"),404)
    if not _hmac_hub.compare_digest(str(acct.get("verifier") or ""),
                                    _hub_verifier(auth_hash.lower())):
        _hub_fails.setdefault(key,[]).append(_t_top.time())
        return None,(jsonify(ok=False,error="wrong username or password"),401)
    _hub_fails.pop(key,None)
    # v2.3: login/sync/device-register only after email OTP
    # AND admin approval. Legacy accounts (created by the old
    # auto-create, no status field) wait for admin approval
    # too, so the admin can approve them in ZK Admin.
    status=str(acct.get("status") or "pending_approval")
    if status!="approved":
        if status=="pending_otp":
            msg="verify your email OTP first, then wait for admin approval"
        elif status=="rejected":
            msg="account not approved - contact admin"
        else:
            msg="waiting for admin approval"
        return None,(jsonify(ok=False,error=msg,status=status),403)
    return acct,None

# ---- ZK Hub signup (v2.3): email OTP + admin approval ----
# No captcha (Zahid). Flow: check username -> signup (email,
# username, auth_hash; password itself never sent) -> 6-digit
# OTP emailed -> verify -> status pending_approval -> admin
# approves in ZK Admin -> login allowed. Mail credentials
# live ONLY in server env vars (see header note), never here.
import secrets as _secrets_hub
_hub_signup_hits={}  # ip -> [signup attempt timestamps, last hour]

def _hub_email_ok(e):
    return (isinstance(e,str) and len(e)<=120
            and _re_top.fullmatch(
                r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
                e.strip()) is not None)

def _hub_all_accounts():
    by_user={}
    try:
        names=os.listdir(_HUB_DIR)
    except Exception:
        names=[]
    for name in names:
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(_HUB_DIR,name),encoding="utf-8") as f:
                data=_json_hub.load(f)
            if isinstance(data,dict) and data.get("username"):
                by_user[str(data["username"]).lower()]=data
        except Exception:
            continue
    if _store_on():
        flat=_store_cmd("HGETALL","zk:hub:accounts") or []
        seen=set()
        for i in range(0,len(flat)-1,2):
            try:
                data=_json_hub.loads(flat[i+1])
            except Exception:
                continue
            if isinstance(data,dict) and data.get("username"):
                by_user[str(data["username"]).lower()]=data
                seen.add(str(data["username"]).lower())
        # Migrate local-only survivors into the store.
        for uname,data in list(by_user.items()):
            if uname not in seen:
                try: _hub_save(str(data["username"]),data)
                except OSError: pass
    return list(by_user.values())

def _hub_status(acct):
    return str((acct or {}).get("status") or "pending_approval")

def _hub_username_taken(username):
    acct=_hub_load(username)
    if not acct:
        return False
    # A rejected signup frees the username for a fresh signup.
    return _hub_status(acct)!="rejected"

def _hub_mail_from():
    return (os.environ.get("ZK_MAIL_FROM") or "").strip()

def _hub_mail_configured():
    if os.environ.get("ZK_BREVO_API_KEY") and _hub_mail_from():
        return True
    if os.environ.get("ZK_RESEND_API_KEY") and _hub_mail_from():
        return True
    if os.environ.get("ZK_SMTP_HOST") and os.environ.get("ZK_SMTP_USER"):
        return True
    return False

def _hub_send_otp(email,username,code,purpose="signup"):
    """True if the mail service accepted the OTP email.
    Provider detail/errors stay server-side, never returned."""
    if purpose=="reset":
        subject="ZK Hub password reset code"
        text=("Your ZK Hub password reset code for username "
              +username+" is: "+code+"\n\nThe code works for "
              "10 minutes.\nIf you did not ask to reset your "
              "password, ignore this email.")
    else:
        subject="ZK Hub signup code"
        text=("Your ZK Hub signup code for username "+username
              +" is: "+code+"\n\nThe code works for 10 minutes. "
              "After entering it, wait for admin approval before "
              "login.\nIf you did not sign up, ignore this email.")
    mail_from=_hub_mail_from()
    try:
        brevo=os.environ.get("ZK_BREVO_API_KEY")
        if brevo and mail_from:
            m=_re_top.match(r"^(.*?)\s*<([^>]+)>$",mail_from)
            sender=({"name":m.group(1).strip() or "ZK Hub",
                     "email":m.group(2).strip()} if m
                    else {"name":"ZK Hub","email":mail_from})
            body=_json_hub.dumps({
                "sender":sender,"to":[{"email":email}],
                "subject":subject,"textContent":text}).encode()
            req=urllib.request.Request(
                "https://api.brevo.com/v3/smtp/email",data=body,
                headers={"api-key":brevo,
                         "Content-Type":"application/json",
                         "Accept":"application/json"})
            with urllib.request.urlopen(req,timeout=20) as r:
                return 200<=r.status<300
        resend=os.environ.get("ZK_RESEND_API_KEY")
        if resend and mail_from:
            body=_json_hub.dumps({
                "from":mail_from,"to":[email],
                "subject":subject,"text":text}).encode()
            req=urllib.request.Request(
                "https://api.resend.com/emails",data=body,
                headers={"Authorization":"Bearer "+resend,
                         "Content-Type":"application/json"})
            with urllib.request.urlopen(req,timeout=20) as r:
                return 200<=r.status<300
        host=os.environ.get("ZK_SMTP_HOST")
        user=os.environ.get("ZK_SMTP_USER")
        if host and user:
            import smtplib, ssl as _ssl_hub
            from email.message import EmailMessage
            port=int(os.environ.get("ZK_SMTP_PORT") or "587")
            msg=EmailMessage()
            msg["Subject"]=subject
            msg["From"]=mail_from or user
            msg["To"]=email
            msg.set_content(text)
            if port==465:
                with smtplib.SMTP_SSL(host,port,timeout=20,
                        context=_ssl_hub.create_default_context()) as srv:
                    srv.login(user,os.environ.get("ZK_SMTP_PASS") or "")
                    srv.send_message(msg)
            else:
                with smtplib.SMTP(host,port,timeout=20) as srv:
                    srv.starttls(context=_ssl_hub.create_default_context())
                    srv.login(user,os.environ.get("ZK_SMTP_PASS") or "")
                    srv.send_message(msg)
            return True
    except Exception:
        return False
    return False

def _hub_new_otp(acct):
    code="%06d"%_secrets_hub.randbelow(1000000)
    acct["otp_hash"]=_hashlib.sha256(
        (str(acct.get("username") or "").strip().lower()
         +":"+code).encode()).hexdigest()
    acct["otp_expires"]=int(_t_top.time())+600
    acct["otp_attempts"]=0
    acct["otp_last_sent"]=int(_t_top.time())
    acct["otp_sends"]=int(acct.get("otp_sends") or 0)+1
    return code

def _hub_signup_rate_limited():
    ip=((request.headers.get("X-Forwarded-For")
         or request.remote_addr or "?").split(",")[0].strip())
    now=_t_top.time()
    hits=[t for t in _hub_signup_hits.get(ip,[]) if now-t<3600]
    _hub_signup_hits[ip]=hits
    if len(hits)>=10:
        return True
    hits.append(now)
    return False

@app.route("/hub/signup/check-username",methods=["POST"])
def hub_check_username():
    username=str(_hub_body().get("username") or "").strip()
    if not _hub_user_ok(username):
        return jsonify(ok=True,available=False,
                       error="username must be 3-40 characters: letters, numbers and . _ - @")
    with _hub_lock:
        taken=_hub_username_taken(username)
    return jsonify(ok=True,available=not taken,
                   error="username not available" if taken else "")

@app.route("/hub/signup",methods=["POST"])
def hub_signup():
    data=_hub_body()
    email=str(data.get("email") or "").strip().lower()
    username=str(data.get("username") or "").strip()
    auth_hash=str(data.get("auth_hash") or "").lower()
    if not _hub_email_ok(email):
        return jsonify(ok=False,error="email is not valid"),400
    if not _hub_user_ok(username):
        return jsonify(ok=False,error="username must be 3-40 characters: letters, numbers and . _ - @"),400
    if not (len(auth_hash)==64 and all(c in "0123456789abcdef" for c in auth_hash)):
        return jsonify(ok=False,error="bad signup data"),400
    if not _store_on():
        # Never create an account on ephemeral disk again:
        # it would delete itself on the next server change.
        return jsonify(ok=False,status="store_not_setup",
            error="Account saving is not set up yet. Ask admin to set it up first."),503
    if not _hub_mail_configured():
        return jsonify(ok=False,status="mail_not_setup",
            error="OTP email is not set up yet. Ask admin to set up email first."),503
    if _hub_signup_rate_limited():
        return jsonify(ok=False,error="too many signups - wait and try again"),429
    with _hub_lock:
        acct=_hub_load(username)
        if acct and _hub_status(acct)!="rejected":
            # Same person retrying their own pending signup
            # (same email + password) = resend the OTP.
            if (_hub_status(acct)=="pending_otp"
                    and str(acct.get("email") or "").lower()==email
                    and _hmac_hub.compare_digest(
                        str(acct.get("verifier") or ""),
                        _hub_verifier(auth_hash))):
                return _hub_resend_locked(acct)
            return jsonify(ok=False,available=False,
                           error="username not available"),409
        for other in _hub_all_accounts():
            if (str(other.get("username") or "").lower()!=username.lower()
                    and str(other.get("email") or "").lower()==email
                    and _hub_status(other)!="rejected"):
                return jsonify(ok=False,
                               error="this email is already used"),409
        acct={"username":username,"email":email,
              "email_verified":False,"status":"pending_otp",
              "verifier":_hub_verifier(auth_hash),
              "blob":"","updated_at":"","revision":0,
              "created_at":_t_top.strftime("%Y-%m-%d %H:%M")}
        code=_hub_new_otp(acct)
        try:
            _hub_save(username,acct)
        except OSError:
            return jsonify(ok=False,error="Could not reach the server"),500
    if not _hub_send_otp(email,username,code):
        return jsonify(ok=False,status="pending_otp",
            error="OTP email could not be sent. Press resend to try again."),502
    return jsonify(ok=True,status="pending_otp",
                   message="OTP sent to your email")

def _hub_resend_locked(acct):
    # Caller holds _hub_lock. Cooldown + total-send cap stop
    # OTP mail spam; no captcha by design (Zahid).
    now=int(_t_top.time())
    if now-int(acct.get("otp_last_sent") or 0)<60:
        return jsonify(ok=False,status="pending_otp",
            error="wait 1 minute, then resend the OTP"),429
    if int(acct.get("otp_sends") or 0)>=10:
        return jsonify(ok=False,status="pending_otp",
            error="too many OTP emails - contact admin"),429
    code=_hub_new_otp(acct)
    try:
        _hub_save(str(acct.get("username")),acct)
    except OSError:
        return jsonify(ok=False,error="Could not reach the server"),500
    email=str(acct.get("email") or "")
    username=str(acct.get("username") or "")
    # Send after releasing nothing: mail is quick (20s cap)
    # and this keeps the stored code and sent code in step.
    if not _hub_send_otp(email,username,code):
        return jsonify(ok=False,status="pending_otp",
            error="OTP email could not be sent. Try again."),502
    return jsonify(ok=True,status="pending_otp",
                   message="OTP sent to your email")

@app.route("/hub/signup/resend",methods=["POST"])
def hub_signup_resend():
    data=_hub_body()
    username=str(data.get("username") or "").strip()
    email=str(data.get("email") or "").strip().lower()
    if not _store_on():
        # Never create an account on ephemeral disk again:
        # it would delete itself on the next server change.
        return jsonify(ok=False,status="store_not_setup",
            error="Account saving is not set up yet. Ask admin to set it up first."),503
    if not _hub_mail_configured():
        return jsonify(ok=False,status="mail_not_setup",
            error="OTP email is not set up yet. Ask admin to set up email first."),503
    with _hub_lock:
        acct=_hub_load(username) if _hub_user_ok(username) else None
        if (not acct or _hub_status(acct)!="pending_otp"
                or str(acct.get("email") or "").lower()!=email):
            return jsonify(ok=False,
                error="no pending signup for this username and email"),404
        return _hub_resend_locked(acct)

@app.route("/hub/signup/verify",methods=["POST"])
def hub_signup_verify():
    data=_hub_body()
    username=str(data.get("username") or "").strip()
    code=str(data.get("otp") or "").strip()
    if not _hub_user_ok(username) or not _re_top.fullmatch(r"\d{6}",code):
        return jsonify(ok=False,error="enter the 6-digit OTP from your email"),400
    with _hub_lock:
        acct=_hub_load(username)
        if not acct or _hub_status(acct)!="pending_otp":
            return jsonify(ok=False,error="no pending signup for this username"),404
        if int(_t_top.time())>int(acct.get("otp_expires") or 0):
            return jsonify(ok=False,status="pending_otp",
                error="OTP expired - resend a new OTP"),400
        if int(acct.get("otp_attempts") or 0)>=5:
            return jsonify(ok=False,status="pending_otp",
                error="too many wrong OTP tries - resend a new OTP"),429
        want=_hashlib.sha256(
            (username.lower()+":"+code).encode()).hexdigest()
        if not _hmac_hub.compare_digest(
                str(acct.get("otp_hash") or ""),want):
            acct["otp_attempts"]=int(acct.get("otp_attempts") or 0)+1
            try: _hub_save(username,acct)
            except OSError: pass
            return jsonify(ok=False,status="pending_otp",
                           error="wrong OTP"),401
        acct["status"]="pending_approval"
        acct["email_verified"]=True
        acct["verified_at"]=_t_top.strftime("%Y-%m-%d %H:%M")
        for k in ("otp_hash","otp_expires","otp_attempts",
                  "otp_last_sent","otp_sends"):
            acct.pop(k,None)
        try:
            _hub_save(username,acct)
        except OSError:
            return jsonify(ok=False,error="Could not reach the server"),500
    return jsonify(ok=True,status="pending_approval",
        message="Email verified. Waiting for admin approval.")

# ---- ZK Hub forgot password (v2.7): email OTP reset ----
# Username + the email used at signup -> 6-digit OTP ->
# new password. The password itself never reaches the
# server (client sends the PBKDF2 auth hash). Reset clears
# the synced settings blob: it was encrypted with a key
# derived from the OLD password and could never be opened
# again; profiles on the PC itself are untouched and
# re-push on next login. Legacy accounts with no email
# cannot use this and must contact admin / sign up again.
def _hub_new_reset_otp(acct):
    code="%06d"%_secrets_hub.randbelow(1000000)
    acct["reset_otp_hash"]=_hashlib.sha256(
        ("reset:"+str(acct.get("username") or "").strip().lower()
         +":"+code).encode()).hexdigest()
    acct["reset_otp_expires"]=int(_t_top.time())+600
    acct["reset_otp_attempts"]=0
    acct["reset_otp_last_sent"]=int(_t_top.time())
    acct["reset_otp_sends"]=int(acct.get("reset_otp_sends") or 0)+1
    return code

@app.route("/hub/password/forgot",methods=["POST"])
def hub_password_forgot():
    data=_hub_body()
    username=str(data.get("username") or "").strip()
    email=str(data.get("email") or "").strip().lower()
    if not _hub_user_ok(username):
        return jsonify(ok=False,error="username is not valid"),400
    if not _hub_email_ok(email):
        return jsonify(ok=False,error="email is not valid"),400
    if not _store_on():
        # Never create an account on ephemeral disk again:
        # it would delete itself on the next server change.
        return jsonify(ok=False,status="store_not_setup",
            error="Account saving is not set up yet. Ask admin to set it up first."),503
    if not _hub_mail_configured():
        return jsonify(ok=False,status="mail_not_setup",
            error="OTP email is not set up yet. Ask admin to set up email first."),503
    if _hub_signup_rate_limited():
        return jsonify(ok=False,error="too many tries - wait and try again"),429
    with _hub_lock:
        acct=_hub_load(username)
        if not acct or _hub_status(acct)=="rejected":
            return jsonify(ok=False,status="not_found",
                error="account not found - sign up first"),404
        if not str(acct.get("email") or ""):
            return jsonify(ok=False,status="no_email",
                error="this account has no email - contact admin"),400
        if str(acct.get("email") or "").lower()!=email:
            return jsonify(ok=False,status="email_mismatch",
                error="email does not match this username"),400
        if _hub_status(acct)=="pending_otp":
            return jsonify(ok=False,status="pending_otp",
                error="verify your email OTP first, then wait for admin approval"),403
        now=int(_t_top.time())
        if now-int(acct.get("reset_otp_last_sent") or 0)<60:
            return jsonify(ok=False,
                error="wait 1 minute, then resend the OTP"),429
        if int(acct.get("reset_otp_sends") or 0)>=10:
            return jsonify(ok=False,
                error="too many OTP emails - contact admin"),429
        code=_hub_new_reset_otp(acct)
        try:
            _hub_save(username,acct)
        except OSError:
            return jsonify(ok=False,error="Could not reach the server"),500
    if not _hub_send_otp(email,username,code,"reset"):
        return jsonify(ok=False,
            error="OTP email could not be sent. Try again."),502
    return jsonify(ok=True,message="OTP sent to your email")

@app.route("/hub/password/reset",methods=["POST"])
def hub_password_reset():
    data=_hub_body()
    username=str(data.get("username") or "").strip()
    code=str(data.get("otp") or "").strip()
    auth_hash=str(data.get("auth_hash") or "").lower()
    if not _hub_user_ok(username) or not _re_top.fullmatch(r"\d{6}",code):
        return jsonify(ok=False,error="enter the 6-digit OTP from your email"),400
    if not (len(auth_hash)==64 and all(c in "0123456789abcdef" for c in auth_hash)):
        return jsonify(ok=False,error="bad reset data"),400
    with _hub_lock:
        acct=_hub_load(username)
        if not acct or not acct.get("reset_otp_hash"):
            return jsonify(ok=False,status="not_found",
                error="no password reset started for this username"),404
        if int(_t_top.time())>int(acct.get("reset_otp_expires") or 0):
            return jsonify(ok=False,
                error="OTP expired - send a new OTP"),400
        if int(acct.get("reset_otp_attempts") or 0)>=5:
            return jsonify(ok=False,
                error="too many wrong OTP tries - send a new OTP"),429
        want=_hashlib.sha256(
            ("reset:"+username.lower()+":"+code).encode()).hexdigest()
        if not _hmac_hub.compare_digest(
                str(acct.get("reset_otp_hash") or ""),want):
            acct["reset_otp_attempts"]=int(acct.get("reset_otp_attempts") or 0)+1
            try: _hub_save(username,acct)
            except OSError: pass
            return jsonify(ok=False,error="wrong OTP"),401
        acct["verifier"]=_hub_verifier(auth_hash)
        acct["blob"]=""  # old-password ciphertext, unopenable now
        acct["updated_at"]=""
        acct["password_reset_at"]=_t_top.strftime("%Y-%m-%d %H:%M")
        for k in ("reset_otp_hash","reset_otp_expires",
                  "reset_otp_attempts","reset_otp_last_sent",
                  "reset_otp_sends"):
            acct.pop(k,None)
        try:
            _hub_save(username,acct)
        except OSError:
            return jsonify(ok=False,error="Could not reach the server"),500
    return jsonify(ok=True,
        message="Password changed. Log in with your new password.")

def _hub_admin_ok(data):
    # Same admin token ZK Admin already uses for the device
    # list; only its sha256 verifier lives in this file.
    return _dev_auth_ok(data.get("auth"),_DEVICES_ADMIN_VERIFIER)

@app.route("/hub/admin/requests",methods=["POST"])
def hub_admin_requests():
    if not _hub_admin_ok(_hub_body()):
        return jsonify(ok=False,error="bad auth"),401
    with _hub_lock:
        rows=[]
        for acct in _hub_all_accounts():
            rows.append({
                "username":str(acct.get("username") or ""),
                "email":str(acct.get("email") or ""),
                "email_verified":bool(acct.get("email_verified")),
                "status":_hub_status(acct),
                "created_at":str(acct.get("created_at") or ""),
                "verified_at":str(acct.get("verified_at") or ""),
                "approved_at":str(acct.get("approved_at") or "")})
    rows.sort(key=lambda r:(r["status"]!="pending_approval",
                            r["created_at"]),reverse=False)
    pending=sum(1 for r in rows if r["status"]=="pending_approval")
    return jsonify(ok=True,count=len(rows),pending=pending,
                   requests=rows)

def _hub_admin_set_status(new_status):
    data=_hub_body()
    if not _hub_admin_ok(data):
        return jsonify(ok=False,error="bad auth"),401
    username=str(data.get("username") or "").strip()
    if not _hub_user_ok(username):
        return jsonify(ok=False,error="username is not valid"),400
    with _hub_lock:
        acct=_hub_load(username)
        if not acct:
            return jsonify(ok=False,error="account not found"),404
        acct["status"]=new_status
        if new_status=="approved":
            acct["approved_at"]=_t_top.strftime("%Y-%m-%d %H:%M")
        for k in ("otp_hash","otp_expires","otp_attempts",
                  "otp_last_sent","otp_sends"):
            acct.pop(k,None)
        try:
            _hub_save(username,acct)
        except OSError:
            return jsonify(ok=False,error="Could not reach the server"),500
    return jsonify(ok=True,username=username,status=new_status)

@app.route("/hub/admin/approve",methods=["POST"])
def hub_admin_approve():
    return _hub_admin_set_status("approved")

@app.route("/hub/admin/reject",methods=["POST"])
def hub_admin_reject():
    return _hub_admin_set_status("rejected")

@app.route("/hub/login",methods=["POST"])
def hub_login():
    data=_hub_body()
    username=str(data.get("username") or "").strip()
    with _hub_lock:
        acct,err=_hub_auth(username,str(data.get("auth_hash") or "").lower())
    if err: return err
    return jsonify(ok=True,username=username,
                   has_blob=bool(acct.get("blob")),
                   updated_at=acct.get("updated_at") or "")

@app.route("/hub/sync/push",methods=["POST"])
def hub_sync_push():
    data=_hub_body()
    username=str(data.get("username") or "").strip()
    blob=data.get("blob")
    if not isinstance(blob,str) or not blob or len(blob)>2*1024*1024:
        return jsonify(ok=False,error="sync data missing or too large"),400
    with _hub_lock:
        acct,err=_hub_auth(username,str(data.get("auth_hash") or "").lower())
        if err: return err
        acct["blob"]=blob  # ciphertext only; server cannot read it
        acct["updated_at"]=_t_top.strftime("%Y-%m-%d %H:%M")
        acct["revision"]=int(acct.get("revision") or 0)+1
        try:
            _hub_save(username,acct)
        except OSError as e:
            return jsonify(ok=False,error="Could not reach the server"),500
    return jsonify(ok=True,updated_at=acct["updated_at"],
                   revision=acct["revision"])

@app.route("/hub/sync/pull",methods=["POST"])
def hub_sync_pull():
    data=_hub_body()
    username=str(data.get("username") or "").strip()
    with _hub_lock:
        acct,err=_hub_auth(username,str(data.get("auth_hash") or "").lower())
    if err: return err
    return jsonify(ok=True,has_blob=bool(acct.get("blob")),
                   blob=acct.get("blob") or "",
                   updated_at=acct.get("updated_at") or "",
                   revision=int(acct.get("revision") or 0))

# ---- ZK device registry (v16.4): Admin device list ----
# Downloader clients send auth=sha256("zk-device-register|"+
# app SECRET) as a hex string; Hub clients send their Hub
# account auth_hash instead and are verified by _hub_auth
# above (no register token for hub). Only sha256 verifier
# hashes of the register/admin tokens are stored here -
# never the tokens or the app SECRET themselves.
import json as _json_dev, hmac as _hmac_dev
_DEVICES_REGISTER_VERIFIER="d4a629d6ab4b86f000b149fed66248bb9fdf0aa665d9421b6f7b539283206f71"
_DEVICES_ADMIN_VERIFIER="c00ed6c26fb90ee310576c74ee1db8fedc9e8311ae30d86e0bbe88bb6501b244"
_DEVICES_MAX=5000
_devices_lock=_th_top.Lock()
_devices_hits={}  # ip -> [register attempt timestamps, last hour]

def _devices_dir():
    return os.environ.get("ZK_DEVICES_DIR") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)),"devices_data")

def _devices_path():
    return os.path.join(_devices_dir(),"devices.json")

def _dev_auth_ok(auth,verifier):
    if not isinstance(auth,str) or not auth:
        return False
    digest=_hashlib.sha256(auth.encode("utf-8")).hexdigest()
    return _hmac_dev.compare_digest(digest,verifier)

def _dev_clean(value,limit):
    # Optional text fields: strings (numbers coerced), control
    # characters stripped, truncated to limit.
    if value is None:
        return ""
    if isinstance(value,bool) or not isinstance(value,(str,int,float)):
        return ""
    text="".join(c for c in str(value)
                 if ord(c)>=32 and ord(c)!=127)
    return text.strip()[:limit].strip()

def _dev_username_ok(username):
    return (isinstance(username,str)
            and 1<=len(username.strip())<=40
            and all(ord(c)>=32 and ord(c)!=127
                    for c in username.strip()))

def _dev_code_ok(device_code):
    return (isinstance(device_code,str)
            and _re_top.fullmatch(r"[A-Za-z0-9-]{4,32}",
                                  device_code.strip()) is not None)

def _dev_app(data):
    # Missing/empty app = "downloader" (backward compat);
    # anything else must be exactly downloader or hub.
    app=data.get("app")
    if app is None or (isinstance(app,str) and not app.strip()):
        return "downloader"
    if isinstance(app,str) and app.strip().lower() in ("downloader","hub"):
        return app.strip().lower()
    return None

def _dev_key(entry):
    app=str(entry.get("app") or "downloader").strip().lower()
    if app not in ("downloader","hub"):
        app="downloader"
    return (app,
            str(entry.get("username") or "").strip().lower(),
            str(entry.get("device_code") or "").strip().upper())

def _dev_load_local():
    try:
        with open(_devices_path(),encoding="utf-8") as f:
            data=_json_dev.load(f)
    except Exception:
        return []
    rows=data.get("devices") if isinstance(data,dict) else data
    if not isinstance(rows,list):
        return []
    return [r for r in rows if isinstance(r,dict)]

def _dev_load():
    if _store_on():
        raw=_store_cmd("GET","zk:devices")
        if raw:
            try:
                rows=_json_dev.loads(raw)
                if isinstance(rows,list):
                    return [r for r in rows if isinstance(r,dict)]
            except Exception:
                pass
        local=_dev_load_local()
        if local:
            try: _dev_save(local)
            except OSError: pass
        return local
    return _dev_load_local()

def _dev_save(devices):
    if _store_on():
        _store_cmd("SET","zk:devices",_json_dev.dumps(devices))
        try: _dev_save_local(devices)
        except Exception: pass
        return
    _dev_save_local(devices)

def _dev_save_local(devices):
    folder=_devices_dir()
    os.makedirs(folder,exist_ok=True)
    path=os.path.join(folder,"devices.json")
    tmp="%s.tmp.%d.%d" % (path,os.getpid(),_th_top.get_ident())
    try:
        with open(tmp,"w",encoding="utf-8") as f:
            _json_dev.dump({"devices":devices},f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp,path)  # atomic replace
    finally:
        try: os.unlink(tmp)
        except OSError: pass

def _dev_rate_limited():
    # Simple per-IP limit: 120 register attempts per hour.
    ip=((request.headers.get("X-Forwarded-For")
         or request.remote_addr or "?").split(",")[0].strip())
    now=_t_top.time()
    if len(_devices_hits)>5000:
        for old in [k for k,v in _devices_hits.items()
                    if not v or now-v[-1]>=3600]:
            _devices_hits.pop(old,None)
    hits=[t for t in _devices_hits.get(ip,[]) if now-t<3600]
    if len(hits)>=120:
        _devices_hits[ip]=hits
        return True
    hits.append(now)
    _devices_hits[ip]=hits
    return False

@app.route("/devices/register",methods=["POST"])
def devices_register():
    data=_hub_body()
    if _dev_rate_limited():
        return jsonify(ok=False,
            error="too many registrations - wait and try again"),429
    app_name=_dev_app(data)
    if app_name is None:
        return jsonify(ok=False,error="app must be downloader or hub"),400
    username=data.get("username")
    device_code=data.get("device_code")
    if not _dev_username_ok(username):
        return jsonify(ok=False,
            error="username must be 1-40 characters"),400
    if not _dev_code_ok(device_code):
        return jsonify(ok=False,
            error="device_code must be 4-32 letters, numbers or -"),400
    username=username.strip()
    device_code=device_code.strip().upper()
    if app_name=="hub":
        # Same check as /hub/login; no register token for hub.
        with _hub_lock:
            _acct,err=_hub_auth(
                username,str(data.get("auth_hash") or "").lower())
        if err: return err
    elif not _dev_auth_ok(data.get("auth"),
                          _DEVICES_REGISTER_VERIFIER):
        return jsonify(ok=False,error="bad auth"),401
    now=_t_top.strftime("%Y-%m-%d %H:%M",_t_top.gmtime())
    entry={"app":app_name,"username":username,
           "device_code":device_code,
           "device_name":_dev_clean(data.get("device_name"),80),
           "platform":_dev_clean(data.get("platform"),20),
           "app_version":_dev_clean(data.get("app_version"),20),
           "first_seen":now,"last_seen":now,"register_count":1}
    key=_dev_key(entry)
    with _devices_lock:
        devices=_dev_load()
        for i,old in enumerate(devices):
            if _dev_key(old)==key:
                entry["first_seen"]=str(old.get("first_seen") or now)
                try:
                    entry["register_count"]=int(
                        old.get("register_count") or 0)+1
                except Exception:
                    entry["register_count"]=1
                devices[i]=entry
                break
        else:
            if len(devices)>=_DEVICES_MAX:
                return jsonify(ok=False,
                    error="device registry is full"),403
            devices.append(entry)
        try:
            _dev_save(devices)
        except OSError as e:
            return jsonify(ok=False,
                error="Could not reach the server"),500
        count=len(devices)
    return jsonify(ok=True,count=count,device=entry)

@app.route("/devices/list",methods=["POST"])
def devices_list():
    data=_hub_body()
    if not _dev_auth_ok(data.get("auth"),_DEVICES_ADMIN_VERIFIER):
        return jsonify(ok=False,error="bad auth"),401
    with _devices_lock:
        devices=_dev_load()
    devices=sorted(devices,key=lambda d:(
        str(d.get("username") or "").lower(),
        str(d.get("app") or ""),str(d.get("device_code") or "")))
    devices.sort(key=lambda d:str(d.get("last_seen") or ""),
                 reverse=True)  # last_seen desc, stable tie-break
    return jsonify(ok=True,count=len(devices),devices=devices)

@app.route("/devices/delete",methods=["POST"])
def devices_delete():
    data=_hub_body()
    if not _dev_auth_ok(data.get("auth"),_DEVICES_ADMIN_VERIFIER):
        return jsonify(ok=False,error="bad auth"),401
    app_name=_dev_app(data)
    if app_name is None:
        return jsonify(ok=False,error="app must be downloader or hub"),400
    username=data.get("username")
    device_code=data.get("device_code")
    if not _dev_username_ok(username):
        return jsonify(ok=False,
            error="username must be 1-40 characters"),400
    if not _dev_code_ok(device_code):
        return jsonify(ok=False,
            error="device_code must be 4-32 letters, numbers or -"),400
    key=(app_name,username.strip().lower(),
         device_code.strip().upper())
    with _devices_lock:
        devices=_dev_load()
        kept=[d for d in devices if _dev_key(d)!=key]
        deleted=len(kept)!=len(devices)
        if deleted:
            try:
                _dev_save(kept)
            except OSError as e:
                return jsonify(ok=False,
                    error="Could not reach the server"),500
        count=len(kept)
    return jsonify(ok=True,count=count,deleted=deleted)

# ---- ZK Transfer Anywhere Transfer (anywhere 1.0) ----
# Encrypted chunk relay (see header note). The sender creates
# a room, uploads opaque encrypted chunks c0..c<n-1>, marks
# complete; the receiver polls info, downloads the chunks and
# calls done to delete the room. Storage is plain files under
# /tmp/zkanywhere/<room_hash>/ so both gunicorn workers share
# it; every write is tmp-file + os.replace (atomic), and room
# creation uses os.mkdir as the atomic claim, so concurrent
# workers/threads cannot half-create or half-overwrite a room
# or chunk. Rooms expire 2h after creation: expired rooms are
# swept opportunistically on create/info, and any endpoint
# treats an expired room as unknown. Knowing a room_hash lets
# someone fetch/delete that room's ciphertext, but the AES-GCM
# key is only in the transfer code the clients exchange, so
# the server (and a room_hash holder) cannot read the file.
import json as _json_any, shutil as _shutil_any
_ANY_TTL=2*3600            # room lifetime, seconds
_ANY_MAX_CHUNKS=8192
_ANY_MAX_SIZE=2*1024*1024*1024
_ANY_MAX_CHUNK=300000

def _any_base():
    return os.environ.get("ZK_ANYWHERE_DIR") or "/tmp/zkanywhere"

def _any_hash_ok(v):
    return (isinstance(v,str)
            and _re_top.fullmatch(r"[0-9a-fA-F]{64}",v) is not None)

def _any_room_dir(room_hash):
    # room_hash is validated 64-hex before this is called, so
    # the join can never escape the base directory.
    return os.path.join(_any_base(),room_hash.lower())

def _any_is_int(v):
    return isinstance(v,int) and not isinstance(v,bool)

def _any_read_meta(room_dir):
    try:
        with open(os.path.join(room_dir,"meta.json"),
                  encoding="utf-8") as f:
            meta=_json_any.load(f)
    except Exception:
        return None
    if not isinstance(meta,dict): return None
    if not (_any_is_int(meta.get("total_chunks"))
            and 1<=meta["total_chunks"]<=_ANY_MAX_CHUNKS
            and _any_is_int(meta.get("total_size"))
            and 0<meta["total_size"]<=_ANY_MAX_SIZE
            and isinstance(meta.get("created"),(int,float))
            and not isinstance(meta.get("created"),bool)):
        return None
    return {"total_chunks":meta["total_chunks"],
            "total_size":meta["total_size"],
            "created":meta["created"],
            "complete":bool(meta.get("complete"))}

def _any_expired(meta,now=None):
    return (now if now is not None else _t_top.time()) \
        -meta["created"]>_ANY_TTL

def _any_remove(room_dir):
    _shutil_any.rmtree(room_dir,ignore_errors=True)

def _any_load(room_hash):
    # (room_dir, meta) with meta None when the room is unknown
    # or expired (an expired room is deleted here, so a chunk
    # upload can never resurrect an old room).
    room_dir=_any_room_dir(room_hash)
    meta=_any_read_meta(room_dir)
    if meta is not None and _any_expired(meta):
        _any_remove(room_dir)
        return room_dir,None
    return room_dir,meta

def _any_sweep():
    # Opportunistic expiry cleanup on create/info. Best
    # effort: a room another worker is creating has no
    # meta.json yet but a fresh directory mtime, so the
    # no-meta branch only removes directories older than the
    # TTL (crashed creates / corrupt meta), never a live one.
    base=_any_base(); now=_t_top.time()
    try: names=os.listdir(base)
    except OSError: return
    for name in names:
        if not _any_hash_ok(name): continue
        room_dir=os.path.join(base,name)
        if not os.path.isdir(room_dir): continue
        meta=_any_read_meta(room_dir)
        if meta is not None:
            if _any_expired(meta,now): _any_remove(room_dir)
        else:
            try:
                if now-os.path.getmtime(room_dir)>_ANY_TTL:
                    _any_remove(room_dir)
            except OSError:
                pass

def _any_write_atomic(path,data):
    # Unique tmp file in the same directory + rename: readers
    # in either worker see the old file or the new one, never
    # a partial write, and parallel writes to the same chunk
    # index do not collide on the tmp name.
    fd,tmp=tempfile.mkstemp(dir=os.path.dirname(path),
                            prefix=".tmp-")
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(data)
        os.replace(tmp,path)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        raise

def _any_write_meta(room_dir,meta):
    _any_write_atomic(os.path.join(room_dir,"meta.json"),
                      _json_any.dumps(meta).encode("utf-8"))

def _any_have(room_dir,total_chunks):
    # Distinct in-range chunk indices present (c<i> files);
    # tmp files and anything else in the room are ignored.
    try: names=os.listdir(room_dir)
    except OSError: return 0
    found=set()
    for name in names:
        m=_re_top.fullmatch(r"c(\d+)",name)
        if m:
            i=int(m.group(1))
            if i<total_chunks: found.add(i)
    return len(found)

def _any_body():
    data=request.get_json(silent=True)
    return data if isinstance(data,dict) else {}

@app.route("/anywhere/create",methods=["POST"])
def anywhere_create():
    _any_sweep()
    body=_any_body()
    room_hash=body.get("room_hash")
    total_chunks=body.get("total_chunks")
    total_size=body.get("total_size")
    if not _any_hash_ok(room_hash):
        return jsonify(ok=False,error="bad room_hash"),400
    if not (_any_is_int(total_chunks)
            and 1<=total_chunks<=_ANY_MAX_CHUNKS):
        return jsonify(ok=False,error="bad total_chunks"),400
    if not (_any_is_int(total_size)
            and 0<total_size<=_ANY_MAX_SIZE):
        return jsonify(ok=False,error="bad total_size"),400
    room_hash=room_hash.lower()
    room_dir=_any_room_dir(room_hash)
    try:
        os.makedirs(_any_base(),exist_ok=True)
    except OSError as e:
        return jsonify(ok=False,error="server storage error: "
                       +str(e)[:120]),500
    # os.mkdir is the atomic claim across workers. An existing
    # live room is a 409; an expired room (or a meta-less
    # directory left by a crashed create over a minute ago) is
    # removed and the claim retried.
    for _attempt in range(3):
        try:
            os.mkdir(room_dir)
            break
        except FileExistsError:
            meta=_any_read_meta(room_dir)
            if meta is not None:
                if not _any_expired(meta):
                    return jsonify(ok=False,
                                   error="room already exists"),409
                _any_remove(room_dir)
                continue
            try:
                age=_t_top.time()-os.path.getmtime(room_dir)
            except OSError:
                continue  # vanished under us; retry the claim
            if age<60:
                # Another worker is creating this room now.
                return jsonify(ok=False,
                               error="room already exists"),409
            _any_remove(room_dir)
        except OSError as e:
            return jsonify(ok=False,error="server storage error: "
                           +str(e)[:120]),500
    else:
        return jsonify(ok=False,error="room already exists"),409
    meta={"total_chunks":total_chunks,"total_size":total_size,
          "created":int(_t_top.time()),"complete":False}
    try:
        _any_write_meta(room_dir,meta)
    except OSError as e:
        _any_remove(room_dir)
        return jsonify(ok=False,error="server storage error: "
                       +str(e)[:120]),500
    return jsonify(ok=True)

@app.route("/anywhere/chunk",methods=["POST"])
def anywhere_chunk_upload():
    room_hash=request.args.get("room_hash","")
    i_raw=request.args.get("i","")
    if not _any_hash_ok(room_hash):
        return jsonify(ok=False,error="bad room_hash"),400
    if _re_top.fullmatch(r"-?\d+",i_raw or "") is None:
        return jsonify(ok=False,error="bad chunk index"),400
    i=int(i_raw)
    if i<0:
        return jsonify(ok=False,error="bad chunk index"),400
    if (request.content_length is not None
            and request.content_length>_ANY_MAX_CHUNK):
        return jsonify(ok=False,error="chunk too large"),400
    room_dir,meta=_any_load(room_hash)
    if meta is None:
        return jsonify(ok=False,error="unknown room"),404
    if i>=meta["total_chunks"]:
        return jsonify(ok=False,error="bad chunk index"),400
    # Read at most one byte past the limit so an oversized or
    # chunked body is rejected without buffering it whole.
    data=request.stream.read(_ANY_MAX_CHUNK+1)
    if not data:
        return jsonify(ok=False,error="empty chunk"),400
    if len(data)>_ANY_MAX_CHUNK:
        return jsonify(ok=False,error="chunk too large"),400
    try:
        _any_write_atomic(os.path.join(room_dir,"c%d"%i),data)
    except FileNotFoundError:
        return jsonify(ok=False,error="unknown room"),404
    except OSError as e:
        return jsonify(ok=False,error="server storage error: "
                       +str(e)[:120]),500
    return jsonify(ok=True)

@app.route("/anywhere/complete",methods=["POST"])
def anywhere_complete():
    room_hash=_any_body().get("room_hash")
    if not _any_hash_ok(room_hash):
        return jsonify(ok=False,error="bad room_hash"),400
    room_dir,meta=_any_load(room_hash)
    if meta is None:
        return jsonify(ok=False,error="unknown room"),404
    have=_any_have(room_dir,meta["total_chunks"])
    if have<meta["total_chunks"]:
        return jsonify(ok=False,have=have,
                       error="incomplete"),409
    if not meta["complete"]:
        meta["complete"]=True
        try:
            _any_write_meta(room_dir,meta)
        except OSError as e:
            return jsonify(ok=False,error="server storage error: "
                           +str(e)[:120]),500
    return jsonify(ok=True,have=have,complete=True)

@app.route("/anywhere/info",methods=["POST"])
def anywhere_info():
    _any_sweep()
    room_hash=_any_body().get("room_hash")
    if not _any_hash_ok(room_hash):
        return jsonify(ok=False,error="bad room_hash"),400
    room_dir,meta=_any_load(room_hash)
    if meta is None:
        return jsonify(ok=False,error="unknown room"),404
    return jsonify(ok=True,
                   total_chunks=meta["total_chunks"],
                   total_size=meta["total_size"],
                   have=_any_have(room_dir,meta["total_chunks"]),
                   complete=meta["complete"],
                   created=meta["created"])

@app.route("/anywhere/chunk",methods=["GET"])
def anywhere_chunk_download():
    # Any problem (bad hash/index, unknown or expired room,
    # chunk not uploaded yet) is a plain 404.
    room_hash=request.args.get("room_hash","")
    i_raw=request.args.get("i","")
    if (not _any_hash_ok(room_hash)
            or _re_top.fullmatch(r"-?\d+",i_raw or "") is None):
        return jsonify(ok=False,error="not found"),404
    i=int(i_raw)
    room_dir,meta=_any_load(room_hash)
    if meta is None or i<0 or i>=meta["total_chunks"]:
        return jsonify(ok=False,error="not found"),404
    try:
        with open(os.path.join(room_dir,"c%d"%i),"rb") as f:
            data=f.read()
    except OSError:
        return jsonify(ok=False,error="not found"),404
    resp=Response(data,mimetype="application/octet-stream")
    resp.headers["Content-Length"]=str(len(data))
    resp.headers["Cache-Control"]="no-store"
    return resp

@app.route("/anywhere/done",methods=["POST"])
def anywhere_done():
    room_hash=_any_body().get("room_hash")
    if not _any_hash_ok(room_hash):
        return jsonify(ok=False,error="bad room_hash"),400
    # Idempotent: deleting an unknown/already-deleted room is
    # still ok, so the receiver can safely retry.
    _any_remove(_any_room_dir(room_hash))
    return jsonify(ok=True)

@app.route("/version")
def version():
    return jsonify(ok=True,version=APP_VERSION,
                   appVersion=APP_VERSION,
                   hub_sync="2.3",
                   hub_signup="1.2",
                   persistent_accounts=_store_on(),
                   devices="1.0",
                   anywhere="1.0",
                   server="ZK Downloader")

@app.route("/")
def home(): return "ZK Downloader server OK"
if __name__=="__main__":
    # threaded=True so one long /catsearch or extraction does not
    # block every other request. (gunicorn would be better
    # still, but the Railway start command is not changed here
    # so the existing deploy keeps working.)
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT",8080)),threaded=True)
