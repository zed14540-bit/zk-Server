# ZK Downloader YouTube server - run: pip install flask yt-dlp && python server.py
from flask import Flask, request, jsonify
import yt_dlp, os, tempfile
app=Flask(__name__)
@app.route("/yt",methods=["GET","POST"])
def yt():
    vid=request.args.get("id","")
    if not vid: return jsonify(error="no id"),400
    opts={"quiet":True,"no_warnings":True,"extractor_args":{"youtube":{"player_client":["ios","android_vr","tv"]}}}
    ck=(request.get_json(silent=True) or {}).get("cookies","") or os.environ.get("YT_COOKIES","")
    if ck:
        f=tempfile.NamedTemporaryFile("w",delete=False,suffix=".txt"); f.write(ck); f.close()
        opts["cookiefile"]=f.name
    with yt_dlp.YoutubeDL(opts) as y:
        info=y.extract_info(f"https://www.youtube.com/watch?v={vid}",download=False)
    fmts=info.get("formats",[])
    video=audio=None; best_h=-1; best_br=-1
    for f in fmts:
        if not f.get("url"): continue
        if f.get("vcodec") not in (None,"none") and f.get("ext")=="mp4":
            h=f.get("height") or 0
            if h>best_h: best_h=h; video=f["url"]
        if f.get("acodec") not in (None,"none") and f.get("vcodec") in (None,"none"):
            br=f.get("abr") or 0
            if br>best_br: best_br=br; audio=f["url"]
    return jsonify(title=info.get("title","YouTube video"),height=best_h,videoUrl=video,audioUrl=audio)
@app.route("/")
def home(): return "ZK Downloader server OK"
if __name__=="__main__":
    import os; app.run(host="0.0.0.0",port=int(os.environ.get("PORT",8080)))
