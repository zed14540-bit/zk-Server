# ZK Downloader server v12.62 - YouTube + Instagram via yt-dlp
# v12.62: YouTube client-set fix, /ig, /igdl + the
# v12.55/v12.56 Instagram-listing fixes merged in, WITHOUT any
# residential-proxy support (Zahid: proxy not needed). Shared
# logged-out session + pacing, GraphQL reels>posts>root (up to
# 3, stops on rate limit), 60-min caches, strict CDN host
# checks, temp cookie files deleted. Endpoints stay keyless
# like before (the app sends no key); see CHANGELOG v12.62.
# Speed-fix build of v12.62 (version stays v12.62, Zahid's
# approval pending, NOT deployed): direct CDN URLs returned
# alongside the wrapped ones, last-good YouTube client-set
# tried first, ~10-min in-memory extraction cache (never for
# cookie requests), /dl Range pass-through, 256KB stream
# chunks. No proxy, no login change, all old fields kept.
from flask import Flask, request, jsonify, Response
import urllib.request, urllib.parse
import yt_dlp, os, tempfile, time, threading
app=Flask(__name__)

# --- speed-fix state (in-memory only, dies on restart) ---
_speed_lock=threading.Lock()
_yt_last_good_clients=[None]  # list like ["visionos"], or None
_CACHE_TTL=600                # ~10 min: signed CDN URLs expire,
                              # so cached answers must not outlive it
_CACHE_MAX=128                # bounded entries per cache
_yt_cache={}                  # (vid,target) -> (ts, payload)
_ig_cache={}                  # url -> (ts, payload)

def _cache_get(cache,key):
    now=time.time()
    with _speed_lock:
        hit=cache.get(key)
        if hit and now-hit[0]<_CACHE_TTL:
            return hit[1]
        if hit:
            del cache[key]    # expired: never serve stale CDN URLs
    return None

def _cache_put(cache,key,payload):
    now=time.time()
    with _speed_lock:
        for k in [k for k,(ts,_) in cache.items()
                  if now-ts>=_CACHE_TTL]:
            del cache[k]
        cache[key]=(now,payload)
        while len(cache)>_CACHE_MAX:
            cache.pop(next(iter(cache)))  # evict oldest first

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
        # v12.62: cookie temp files hold session secrets; never
        # leave them on disk after extraction.
        if cookie_path:
            try: os.unlink(cookie_path)
            except OSError: pass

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
        with urllib.request.urlopen(req,timeout=30) as r:
            return len(r.read(65536))>1000
    except Exception:
        return False

def _yt_json(p):
    # Wrapped URLs are rebuilt with THIS request's host, so a
    # cached payload stays correct behind any domain. The new
    # direct*Url fields are the raw CDN URLs (may be null):
    # the app tries them first (no Railway hop = full speed)
    # and falls back to the wrapped videoUrl/audioUrl on
    # 403/failure, since a signed URL can be IP-bound.
    base="https://"+request.host
    wrap=lambda u: (base+"/dl?url="+urllib.parse.quote(u,safe="")) if u else None
    return jsonify(title=p["title"],height=p["height"],
                   videoUrl=wrap(p["video"]),audioUrl=wrap(p["audio"]),
                   directVideoUrl=p["video"],directAudioUrl=p["audio"],
                   formats=p["formats"],formatHeights=p["formatHeights"],
                   error=p["error"])

@app.route("/yt",methods=["GET","POST"])
def yt():
    vid=request.args.get("id","")
    if not vid: return jsonify(error="no id"),400
    ck=(request.get_json(silent=True) or {}).get("cookies","") or os.environ.get("YT_COOKIES","")
    try: target=int(request.args.get("h","0"))
    except Exception: target=0
    # Speed: repeat asks for the same video+height inside
    # ~10 min skip extraction entirely. NEVER when cookies are
    # in play (body or YT_COOKIES env): those answers are
    # session-specific and must not be shared or replayed.
    if not ck:
        hit=_cache_get(_yt_cache,(vid,target))
        if hit is not None:
            return _yt_json(hit)
    video=audio=None; h=-1; info={}; best_score=-1; errors=[]
    best_clients=None
    # Try each client set on its own so one walled client cannot
    # poison the whole extraction; keep the real error text so an
    # empty answer says why instead of a bare null.
    # Speed: the client-set that last produced a usable answer
    # goes first; the rest still run if its quality is not
    # enough, so the old quality logic is unchanged.
    client_sets=[["visionos"],["ios_producer"],["android_vr"],
                 ["visionos","ios_producer","android_vr"],
                 ["web","mweb","tv","ios","android_vr","visionos"]]
    with _speed_lock:
        last_good=_yt_last_good_clients[0]
    if last_good in client_sets:
        client_sets.remove(last_good)
        client_sets.insert(0,last_good)
    for clients in client_sets:
        try:
            cur=extract(f"https://www.youtube.com/watch?v={vid}",ck,clients)
        except Exception as e:
            errors.append(clients[0]+": "+str(e)[:120]); continue
        v,a,hh=pick(cur,target)
        if not v:
            errors.append(clients[0]+": no avc1 mp4 url in %d formats"
                          % len(cur.get("formats") or [])); continue
        score=hh+(500 if a else 0)
        if score>best_score:
            best_score=score; info,video,audio,h=cur,v,a,hh
            best_clients=clients
        # check_url(a) stays: a verified video URL does not
        # prove the separate audio URL works, and skipping it
        # could hand the app a dead audio link. Correctness
        # over that one 64KB probe.
        if v and (a or hh<=360) and (hh>=720 if not target else hh<=target) and check_url(v) and (not a or check_url(a)):
            info,video,audio,h=cur,v,a,hh; best_clients=clients; break
    if video and best_clients:
        with _speed_lock:
            _yt_last_good_clients[0]=list(best_clients)
    heights=sorted({(f.get("height") or 0) for f in (info.get("formats",[]) or [])
                    if f.get("url") and f.get("vcodec") not in (None,"none") and f.get("ext")=="mp4" and (f.get("height") or 0)>0},reverse=True)
    payload={"title":info.get("title","YouTube video"),"height":h,
             "video":video,"audio":audio,
             "formats":len(info.get("formats",[]) or []),
             "formatHeights":heights,
             "error":"" if video else ("; ".join(errors)[:400] or "no video")}
    # Only successful, cookie-free answers are cached.
    if video and not ck:
        _cache_put(_yt_cache,(vid,target),payload)
    return _yt_json(payload)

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

def _ig_json(p):
    # Same contract as _yt_json: wrapped URLs rebuilt with this
    # request's host; direct*Url are the raw CDN URLs (may be
    # null) for the app to try first, wrapped as fallback.
    base="https://"+request.host
    wrap=lambda u: (base+"/igdl?url="+urllib.parse.quote(u,safe="")) if u else None
    return jsonify(title=p["title"],caption=p["caption"],
                   author=p["author"],duration=p["duration"],
                   height=p["height"],videoUrl=wrap(p["video"]),
                   audioUrl=wrap(p["audio"]),
                   directVideoUrl=p["video"],directAudioUrl=p["audio"],
                   thumbnail=p["thumbnail"],canonical=p["canonical"],
                   code=p["code"])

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
    # Speed: same ~10-min cache as /yt, keyed by the exact URL,
    # and likewise never read or written when cookies were
    # supplied (session-specific answer). Wrapped URLs are
    # rebuilt per request host in _ig_json below.
    if not ck:
        hit=_cache_get(_ig_cache,url)
        if hit is not None:
            return _ig_json(hit)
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
    payload={"title":info.get("title","Instagram video"),
             "caption":info.get("description") or "",
             "author":info.get("uploader") or info.get("channel") or "",
             "duration":info.get("duration") or 0,
             "height":h,"video":video,"audio":audio,
             "thumbnail":info.get("thumbnail",""),
             "canonical":info.get("webpage_url") or "",
             "code":info.get("display_id") or ""}
    # Only successful, cookie-free answers are cached.
    if not ck:
        _cache_put(_ig_cache,url,payload)
    return _ig_json(payload)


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
        _iglist_cache[cache_key]=(_time.time(),links)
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
            _iglist_cache[cache_key]=(_time.time(),links)
            return jsonify(user=user,links=links,error="",
                           source="graphql"+suffix)
    if rate_limited or _ig_rate_limited("; ".join(errors)):
        # Stop here: yt-dlp would only deepen the limit. Cache
        # the empty answer an hour and say when to retry.
        err=("; ".join(errors)[:420]
             + "; rate-limited by Instagram - retry after ~60 min")
        _iglist_cache[neg_key]=(_time.time(),err,3600)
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
        _iglist_cache[cache_key]=(_time.time(),links[:30])
        return jsonify(user=user,links=links[:30],error="",source="yt-dlp"+suffix)
    if not saw_profile:
        errors.append("profile page not served (not found or walled)")
    err="; ".join(errors)[:500] or "no posts served"
    _iglist_cache[neg_key]=(_time.time(),err,3600)
    return jsonify(user=user,links=[],error=err,source="none"+suffix)


@app.route("/dl")
def dl():
    url=request.args.get("url","")
    # v12.62: real hostname check (the old substring test let
    # https://evil.example/googlevideo.com through).
    host=urllib.parse.urlparse(url).hostname or ""
    if host!="googlevideo.com" and not host.endswith(".googlevideo.com"):
        return jsonify(error="bad url"),400
    # Speed: forward Range like /igdl always did, so the app
    # can resume/seek and parallelise instead of restarting
    # from byte 0; upstream status + length headers pass
    # through untouched (206 stays 206).
    headers={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
             "Referer":"https://www.youtube.com/","Origin":"https://www.youtube.com"}
    rng=request.headers.get("Range")
    if rng: headers["Range"]=rng
    for _ in range(3):
        try:
            req=urllib.request.Request(url,headers=headers)
            r=urllib.request.urlopen(req,timeout=120)
            first=r.read(65536)
            # A tail Range can legitimately be <=1000 bytes.
            if len(first)>1000 or (rng and first):
                def gen(first=first,r=r):
                    yield first
                    while True:
                        # 256KB chunks: fewer, bigger writes.
                        # First read stays 64KB so a dead/slow
                        # upstream is spotted before responding.
                        chunk=r.read(262144)
                        if not chunk: break
                        yield chunk
                resp=Response(gen(),status=r.status,
                              content_type=r.headers.get("Content-Type","video/mp4"))
                for h in ("Content-Length","Content-Range","Accept-Ranges"):
                    if r.headers.get(h): resp.headers[h]=r.headers[h]
                return resp
            r.close()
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
    # v12.62: dot-suffix so evilcdninstagram.com is rejected.
    if not (host=="cdninstagram.com" or host.endswith(".cdninstagram.com")
            or host=="fbcdn.net" or host.endswith(".fbcdn.net")
            or host=="instagram.com" or host.endswith(".instagram.com")):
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
                        # 256KB chunks, same as /dl (first read
                        # stays 64KB for the liveness check).
                        chunk=r.read(262144)
                        if not chunk: break
                        yield chunk
                resp=Response(gen(),status=r.status,
                              content_type=r.headers.get("Content-Type","video/mp4"))
                for h in ("Content-Length","Content-Range","Accept-Ranges"):
                    if r.headers.get(h): resp.headers[h]=r.headers[h]
                return resp
            r.close()
        except Exception:
            continue
    return jsonify(error="fetch failed"),502

@app.route("/")
def home(): return "ZK Downloader server OK"
if __name__=="__main__":
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT",8080)))
