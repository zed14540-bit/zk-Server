# ZK Downloader server v12.65 - YouTube + Instagram via yt-dlp
from flask import Flask, request, jsonify, Response
import urllib.request, urllib.parse
import yt_dlp, os, tempfile
app=Flask(__name__)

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

@app.route("/yt",methods=["GET","POST"])
def yt():
    vid=request.args.get("id","")
    if not vid: return jsonify(error="no id"),400
    body=request.get_json(silent=True) or {}
    ck=body.get("cookies","") or os.environ.get("YT_COOKIES","")
    try: target=int(request.args.get("h","0"))
    except Exception: target=0
    ckey=vid+"|"+str(target)
    now=_t.time()
    hit=_yt_cache.get(ckey)
    if hit and not body.get("fresh"):
        age=now-hit[0]
        if hit[1].get("videoUrl") and age<7200:
            out=dict(hit[1]); out["cached"]=True; return jsonify(out)
        if not hit[1].get("videoUrl") and age<90:
            out=dict(hit[1]); out["cached"]=True; return jsonify(out)
    with _yt_lock:
        # Another request may have filled the cache while waiting.
        hit=_yt_cache.get(ckey)
        if hit and not body.get("fresh") and hit[1].get("videoUrl") \
                and _t.time()-hit[0]<7200:
            out=dict(hit[1]); out["cached"]=True; return jsonify(out)
        gap=15 if _yt_last[1] else 3
        wait=_yt_last[0]+gap-_t.time()
        if wait>0: _t.sleep(min(wait,20))
        return _yt_extract(vid,ck,target,ckey)

def _yt_extract(vid,ck,target,ckey):
    video=audio=None; h=-1; info={}; best_score=-1; errors=[]
    for clients in (["visionos"],["ios_producer"],["tv_embedded"],
                    ["android_vr"]):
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
        # v12.63: check only the video URL (audio check added a
        # full extra round trip before every download started).
        if v and (a or hh<=360) and (hh>=720 if not target else hh<=target) and check_url(v):
            info,video,audio,h=cur,v,a,hh; break
    base="https://"+request.host
    wrap=lambda u: (base+"/dl?url="+urllib.parse.quote(u,safe="")) if u else None
    heights=sorted({(f.get("height") or 0) for f in (info.get("formats",[]) or [])
                    if f.get("url") and f.get("vcodec") not in (None,"none") and f.get("ext")=="mp4" and (f.get("height") or 0)>0},reverse=True)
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
             formats=len(info.get("formats",[]) or []),
             formatHeights=heights,error=err or ("" if video else "no video"))
    _yt_cache[ckey]=(_t.time(),out)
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


_iglist_cache={}

def _ig_ssr_nodes(html,conn_key):
    # Nodes of one scoped connection (timeline or clips) in the
    # logged-out SSR profile page: (kind, pk, code). Scoping to
    # the connection keeps suggested/other creators out; the
    # clips connection is the profile's own reels tab (collab
    # reels included, as Instagram shows them there).
    import re as _re
    i=html.find(conn_key)
    if i<0: return []
    seg=html[i:i+350000]
    out=[]
    pat=_re.compile(r'"__typename":"XIGPolaris(Video|Image|Carousel)Media"'
                    r'[\s\S]{0,200}?"pk":"(\d+)"[\s\S]{0,900}?"code":"([A-Za-z0-9_-]{8,})"')
    for m in pat.finditer(seg):
        out.append((m.group(1),int(m.group(2)),m.group(3)))
        if len(out)>=24: break
    return out

@app.route("/iglist",methods=["GET","POST"])
def iglist():
    # Instagram profile listing, logged out (no cookies).
    # v12.51: web_profile_info and yt-dlp profile listing are
    # both walled from datacenter IPs (live test 2026-12-23:
    # web_profile_info HTTP 429 for every profile, yt-dlp
    # returned no entries), so Daily server listing always came
    # back empty. The logged-out SSR profile/reels pages DO
    # answer from this server: their embedded Relay data carries
    # polaris_ordered_timeline_connection (recent posts) and
    # polaris_clips_connection (reels tab) with media codes.
    # Navigation-shaped headers are required; without the
    # Sec-Fetch headers Instagram serves a shell with no codes.
    # Videos first, newest (highest media pk) first so pinned
    # old reels sink; carousels next, photos last. A short
    # in-memory cache keeps repeat Daily runs from re-hitting
    # Instagram and earning a rate limit on this server.
    import re as _re, time as _time
    # v12.56: app POSTs {"user":..., "cookies": <Netscape text>}
    # with the user's own saved Instagram login (optional; only
    # sent to this server over https). Logged-out listing is
    # walled/rate-limited on this datacenter IP; signed-in SSR
    # pages answer normally. Cookie values are never logged or
    # returned. GET ?user= still works (logged-out, for testing).
    body=request.get_json(silent=True) or {}
    user=(request.args.get("user","") or body.get("user","")
          or "").strip().lstrip("@").lower()
    if not _re.fullmatch(r"[a-z0-9._]{1,30}",user or ""):
        return jsonify(error="no user",links=[]),400
    auth_cookies={}
    for ln in (body.get("cookies","") or "").splitlines():
        parts=ln.split("\t")
        if len(parts)==7 and "instagram.com" in parts[0]:
            auth_cookies[parts[5]]=parts[6]
        elif "=" in ln and "\t" not in ln:
            for pair in ln.split(";"):
                pair=pair.strip()
                if "=" in pair:
                    k,v=pair.split("=",1); auth_cookies[k.strip()]=v.strip()
    if "sessionid" not in auth_cookies: auth_cookies={}
    # Auth and logged-out answers are cached separately: a
    # logged-out negative answer must not block a signed-in
    # request, and signed-in (followed/private) links must not
    # be served to a logged-out request.
    ckey=user+("|auth" if auth_cookies else "")
    now=_time.time()
    hit=_iglist_cache.get(ckey)
    if hit and now-hit[0]<1200 and hit[1]:
        return jsonify(user=user,links=hit[1],error="",source="cache")
    # v12.54 negative cache: live 2026-12-23 GraphQL answered
    # "Rate limit exceeded" (1675004) for every profile and SSR
    # was walled on Railway. Re-asking per Daily run (home +
    # profile + reels + 3 GraphQL + yt-dlp) only deepens it.
    # Remember an empty answer 15 min and answer instantly.
    neg=_iglist_cache.get("!"+ckey)
    if neg and now-neg[0]<900:
        return jsonify(user=user,links=[],error=neg[1],source="none")
    nav={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
         "Accept":"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
         "Accept-Language":"en-US,en;q=0.9",
         "Sec-Fetch-Dest":"document","Sec-Fetch-Mode":"navigate",
         "Sec-Fetch-Site":"none","Upgrade-Insecure-Requests":"1"}
    vids={}; cars={}; pics={}; errors=[]; saw_profile=False
    # v12.52: keep cookies from the page fetch. Live test
    # 2026-12-23: deployed Railway /iglist returned empty for
    # every profile ("profile page not served") while the same
    # code works from other IPs - Instagram walls the SSR
    # profile data for the Railway IP and serves a shell. The
    # shell still carries csrftoken/lsd, and the logged-out
    # Polaris GraphQL query (doc_id harvested from the page,
    # last-known ids as fallback) answers with the same
    # polaris_clips_connection when sent with that lsd+cookies
    # (proven locally). So: SSR first, GraphQL second, yt-dlp
    # last. Diagnostics (http/length/markers) ride in the
    # error so the next empty answer says exactly what came.
    import http.cookiejar as _cj, json as _json
    jar=_cj.CookieJar()
    for _k,_v in auth_cookies.items():
        jar.set_cookie(_cj.Cookie(0,_k,_v,None,False,
            ".instagram.com",True,True,"/",True,True,
            None,False,None,None,{}))
    opener=urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar))
    page_html={}
    # v12.53 homepage warm-up (yt-dlp/FxEmbed logged-out flow):
    # collect cookies + LSD from instagram.com/ first. Fetching
    # the profile shell directly gave GraphQL len=114 errors on
    # Railway (live 2026-12-23 ellierose.fit http=200 len=451275
    # conn=False, graphql len=114 clips=False).
    home_lsd=""
    try:
        req=urllib.request.Request("https://www.instagram.com/",headers=nav)
        with opener.open(req,timeout=25) as r:
            home=r.read().decode("utf-8","ignore")
            page_html["home"]=home
            m=_re.search(r'"LSD",\[\],\{"token":"([^"]+)"',home) or _re.search(r'__eqmc[^<]{0,2000}?"lsd":"([^"]+)"',home) or _re.search(r'"lsd":"([A-Za-z0-9_-]{8,})"',home)
            home_lsd=m.group(1) if m else ""
            errors.append("home http=%s len=%d lsd=%s cookies=%d" % (r.status,len(home),bool(home_lsd),len(list(jar))))
    except Exception as e:
        errors.append("home: "+str(e)[:80])
    for path,conn in ((f"https://www.instagram.com/{user}/",
                       "polaris_ordered_timeline_connection"),
                      (f"https://www.instagram.com/{user}/reels/",
                       "polaris_clips_connection")):
        # Reels page only when the timeline gave few videos.
        if "reels" in path and len(vids)>=8: break
        try:
            req=urllib.request.Request(path,headers=nav)
            with opener.open(req,timeout=25) as r:
                html=r.read().decode("utf-8","ignore")
                page_html[path]=html
                errors.append("%s http=%s len=%d conn=%s user=%s" % (
                    path.rsplit("/",2)[-2] or "profile",r.status,
                    len(html),conn in html,
                    ('"username":"%s"'%user) in html))
        except Exception as e:
            errors.append(path.rsplit("/",2)[-2]+": "+str(e)[:100])
            continue
        if "profilePage_" in html or f'"username":"{user}"' in html:
            saw_profile=True
        if '"is_private":true' in html and not _ig_ssr_nodes(html,conn):
            return jsonify(user=user,links=[],error="private",source="ssr")
        for kind,pk,code in _ig_ssr_nodes(html,conn):
            bucket=vids if kind=="Video" else cars if kind=="Carousel" else pics
            if code not in vids and code not in cars and code not in pics:
                bucket[code]=pk
    links=[]
    for bucket,kind in ((vids,"reel"),(cars,"p"),(pics,"p")):
        for code,pk in sorted(bucket.items(),key=lambda kv:-kv[1]):
            links.append(f"https://www.instagram.com/{kind}/{code}/")
    links=links[:30]
    if links:
        _iglist_cache[ckey]=(now,links)
        return jsonify(user=user,links=links,error="",source="ssr")
    # GraphQL fallback (v12.52): logged-out Polaris queries
    # with the lsd + cookies from the page fetch above.
    if not links:
        html_all="".join(page_html.values())
        m=_re.search(r'"LSD",\[\],\{"token":"([^"]+)"',html_all)
        lsd=home_lsd or (m.group(1) if m else "")
        csrf=""
        for c in jar:
            if c.name=="csrftoken": csrf=c.value
        queries=[]
        for mm in _re.finditer(
                r'"queryID":"(\d+)","variables":(\{[^}]*\}),'
                r'"queryName":"(PolarisLoggedOut[^"]*)"',html_all):
            if "Profile" in mm.group(3):
                queries.append((mm.group(1),mm.group(3),mm.group(2)))
        if not queries:
            # Last-known logged-out profile doc_ids (2026-12-23);
            # they rotate, so harvested ids above win when present.
            queries=[("30218390884417269",
                      "PolarisLoggedOutDesktopWWWProfileReelsTabContentQuery",
                      _json.dumps({"first":12,"username":user})),
                     ("29483846714553007",
                      "PolarisLoggedOutDesktopWWWProfilePostsTabContentQuery",
                      _json.dumps({"first":12,"username":user})),
                     ("27981003384861049",
                      "PolarisLoggedOutDesktopWWWProfileRootContentQuery",
                      _json.dumps({"username":user}))]
        seen=set(); gql_rate=False
        for doc,qname,vars_ in queries[:1]:
            if doc in seen or links: continue
            seen.add(doc)
            if '"username"' not in vars_:
                vars_=_json.dumps({"first":12,"username":user})
            _uid=auth_cookies.get("ds_user_id","0")
            body=urllib.parse.urlencode({
                "av":_uid,"__d":"www","__user":_uid,"__a":"1",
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
                with opener.open(req,timeout=25) as r:
                    resp=r.read().decode("utf-8","ignore")
                if "Rate limit exceeded" in resp: gql_rate=True
                snip=_re.sub(r'[^A-Za-z0-9 _.:/-]','',resp[:110])
                errors.append("graphql %s http=%s len=%d clips=%s %s" % (
                    qname[-28:],r.status,len(resp),
                    "polaris_clips_connection" in resp,snip))
                gv={}; gc={}; gp={}
                for conn in ("polaris_clips_connection",
                             "polaris_ordered_timeline_connection"):
                    for kind,pk,code in _ig_ssr_nodes(resp,conn):
                        bucket=gv if kind=="Video" else gc if kind=="Carousel" else gp
                        if code not in gv and code not in gc and code not in gp:
                            bucket[code]=pk
                for bucket,kind in ((gv,"reel"),(gc,"p"),(gp,"p")):
                    for code,pk in sorted(bucket.items(),
                                          key=lambda kv:-kv[1]):
                        links.append(
                            f"https://www.instagram.com/{kind}/{code}/")
                links=links[:30]
            except Exception as e:
                errors.append("graphql: "+str(e)[:100])
        if links:
            _iglist_cache[ckey]=(now,links)
            return jsonify(user=user,links=links,error="",
                           source="graphql")
    # SSR+GraphQL gave nothing: last-resort yt-dlp listing, as
    # before. web_profile_info is dropped: it 429s from
    # datacenter IPs and only earns a deeper limit.
    for url in (() if any("Rate limit exceeded" in e for e in errors) else
                (f"https://www.instagram.com/{user}/reels/",
                 f"https://www.instagram.com/{user}/")):
        try:
            opts={"quiet":True,"no_warnings":True,"extract_flat":True,
                  "playlistend":30,"ignoreerrors":True}
            if auth_cookies:
                _cf=tempfile.NamedTemporaryFile("w",delete=False,suffix=".txt")
                _cf.write("# Netscape HTTP Cookie File\n"+"\n".join(
                    ".instagram.com\tTRUE\t/\tTRUE\t0\t%s\t%s"%(k,v)
                    for k,v in auth_cookies.items())); _cf.close()
                opts["cookiefile"]=_cf.name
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
    if links:
        _iglist_cache[ckey]=(now,links[:30])
        return jsonify(user=user,links=links[:30],error="",source="yt-dlp")
    if not saw_profile:
        errors.append("profile page not served (not found or walled)")
    err="; ".join(errors)[:500] or "no posts served"
    _iglist_cache["!"+ckey]=(now,err)
    return jsonify(user=user,links=[],error=err,source="none")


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
    if "googlevideo.com" not in url: return jsonify(error="bad url"),400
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
    host=urllib.parse.urlparse(url).hostname or ""
    if not (host.endswith("cdninstagram.com") or host.endswith("fbcdn.net")
            or host.endswith("instagram.com")):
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
    _fb_cache[user.lower()]=(now,result)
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
_cat_cache={}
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
@app.route("/catsearch")
def catsearch():
    plat=(request.args.get("plat","") or "").strip().lower()
    q=(request.args.get("q","") or "").strip().lstrip("#")[:80]
    if plat not in _CAT_PATTERNS or not q:
        return jsonify(users=[],error="bad plat/q"),400
    # v12.74: deeper variant pool (app showed only 7 of 15);
    # cache key bumped so an old shallow pool is not reused.
    key="v3|"+plat+"|"+q.lower(); now=_t.time()
    hit=_cat_cache.get(key)
    if hit and now-hit[0]<3600:
        return jsonify(users=hit[1],cached=True)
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
    users=[]
    for url in engines:
        if len(users)>=60: break
        for query in queries:
            if len(users)>=80: break
            code,html=_fb_get(url+urllib.parse.quote(query),_FB_DESK)
            if html: _cat_parse(plat,html,users)
            _t.sleep(0.4)
            if url.endswith("format=rss&q=") and len(users)>=60:
                break
    # v12.76: never cache an empty pool - one walled search
    # poisoned the next hour of retries with "no creators".
    if users: _cat_cache[key]=(now,users)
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
    if out.get("found"): _xprof_cache[user.lower()]=(now,out)
    return jsonify(out)

@app.route("/")
def home(): return "ZK Downloader server OK"
if __name__=="__main__":
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT",8080)))
