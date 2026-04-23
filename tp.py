#!/usr/bin/env python3
"""XNS HOSTER v2.0 — ULTRA GOD TIER"""
import http.server, socketserver, threading, subprocess
import json, os, sys, time, hashlib, signal, queue, secrets, string, logging, platform
from pathlib import Path
from datetime import datetime

HOST       = "0.0.0.0"
PORT       = int(os.getenv("XNS_PORT", "7474"))
ADMIN_USER = os.getenv("XNS_ADMIN_USER", "xns")
ADMIN_PW   = os.getenv("XNS_ADMIN_PW",   "admin@123")
DATA_DIR   = Path(os.getenv("XNS_DATA",  "XNS_data"))
USERS_FILE = DATA_DIR / "users.json"
KEYS_FILE  = DATA_DIR / "keys.json"
VERSION    = "v3.0"
MAX_UPLOAD = 50 * 1024 * 1024
SESSION_TTL= 86400 * 7

DATA_DIR.mkdir(exist_ok=True)
SERVER_START = time.time()
logging.basicConfig(level=logging.INFO,format="[%(asctime)s] %(message)s",datefmt="%H:%M:%S")
log = logging.getLogger("XNS")

sessions  = {}
processes = {}
watches   = {}
proc_lock = threading.Lock()
data_lock = threading.Lock()

def load_json(p,d=None):
    try:
        if Path(p).exists():
            with open(p) as f: return json.load(f)
    except Exception as e: log.warning(f"load_json {p}: {e}")
    return d if d is not None else {}

def save_json(p,d):
    with open(p,"w") as f: json.dump(d,f,indent=2)

def load_users(): return load_json(USERS_FILE)
def save_users(u): save_json(USERS_FILE,u)
def load_keys(): return load_json(KEYS_FILE)
def save_keys(k): save_json(KEYS_FILE,k)

def hash_pw(pw,salt=None):
    if salt is None: salt=secrets.token_hex(16)
    h=hashlib.pbkdf2_hmac("sha256",pw.encode(),salt.encode(),200_000)
    return salt+":"+h.hex()

def verify_pw(pw,stored):
    try:
        salt,_=stored.split(":",1)
        return hash_pw(pw,salt)==stored
    except Exception:
        return hashlib.sha256(pw.encode()).hexdigest()==stored

def user_dir(u):
    d=DATA_DIR/"users"/u; d.mkdir(parents=True,exist_ok=True); return d

def get_session(t):
    s=sessions.get(t)
    if s and time.time()-s["created"]<SESSION_TTL: return s
    if s: sessions.pop(t,None)
    return None

def new_session(u,tp="user"):
    t=secrets.token_hex(32)
    sessions[t]={"username":u,"created":time.time(),"type":tp}
    return t

def safe_path(u,fn):
    try:
        p=(user_dir(u)/fn).resolve(); b=user_dir(u).resolve()
        if str(p).startswith(str(b)+os.sep) or p==b: return p
    except Exception: pass
    return None

def list_files(u,lang_filter=None):
    d=user_dir(u); out=[]
    LANG_EXTS={"py":{".py"},"js":{".js",".ts",".jsx",".mjs",".cjs",".yjs",".svelte",".vue",".esm"}}
    try:
        for f in sorted(d.iterdir()):
            if not f.is_file(): continue
            ext=f.suffix.lower()
            if lang_filter and ext not in LANG_EXTS.get(lang_filter,set()): continue
            st=f.stat()
            out.append({"name":f.name,"size":st.st_size,
                        "modified":datetime.fromtimestamp(st.st_mtime).strftime("%d %b, %H:%M"),
                        "mtime":st.st_mtime,"ext":ext})
    except Exception as e: log.warning(f"list_files {u}: {e}")
    return out

def fmt_sz(b):
    if b<1024: return f"{b}B"
    if b<1048576: return f"{b/1024:.1f}KB"
    if b<1073741824: return f"{b/1048576:.2f}MB"
    return f"{b/1073741824:.2f}GB"

# ── Keys ────────────────────────────────────────────────────
def gen_key():
    c=string.ascii_uppercase+string.digits
    return "-".join("".join(secrets.choice(c) for _ in range(5)) for _ in range(4))

def create_key(dur_h=None,label=""):
    keys=load_keys(); k=gen_key()
    keys[k]={"created":time.time(),
              "expires":time.time()+dur_h*3600 if dur_h else None,
              "label":label,"used":False,"used_by":None,"used_at":None}
    save_keys(keys); return k

def validate_key(k):
    info=load_keys().get(k)
    if not info: return False,"Invalid invite key"
    if info["used"]: return False,"Key already used"
    if info["expires"] and time.time()>info["expires"]: return False,"Key expired"
    return True,info

def consume_key(k,u):
    with data_lock:
        keys=load_keys()
        if k not in keys: return
        keys[k].update({"used":True,"used_by":u,
                         "used_at":datetime.now().strftime("%Y-%m-%d %H:%M")})
        save_keys(keys)

def delete_account(username):
    """Delete a user account and all their files/sessions."""
    import shutil
    with data_lock:
        users=load_users()
        if username in users: del users[username]; save_users(users)
    ud=user_dir(username)
    try: shutil.rmtree(str(ud))
    except Exception as e: log.warning(f"delete_account rmtree {username}: {e}")
    # kill sessions
    for t,s in list(sessions.items()):
        if s.get("username")==username: kill_proc(t); sessions.pop(t,None)

def suspend_user(username,reason="Suspended by admin"):
    with data_lock:
        users=load_users()
        if username in users:
            users[username]["suspended"]=True
            users[username]["suspend_reason"]=reason
            save_users(users)
    for t,s in list(sessions.items()):
        if s.get("username")==username: kill_proc(t); sessions.pop(t,None)

def unsuspend_user(username):
    with data_lock:
        users=load_users()
        if username in users:
            users[username]["suspended"]=False
            users[username]["suspend_reason"]=""
            save_users(users)

def is_suspended(username):
    users=load_users()
    return users.get(username,{}).get("suspended",False), users.get(username,{}).get("suspend_reason","")

def get_user_key_info(username):
    keys=load_keys()
    for k,info in keys.items():
        if info.get("used_by")==username:
            return {"key":k,**info}
    users=load_users()
    ik=users.get(username,{}).get("invite_key")
    if ik:
        info=keys.get(ik)
        if info: return {"key":ik,**info}
    return None

# ── Resource stats ───────────────────────────────────────────
def get_sys_stats():
    stats={}
    try:
        with open("/proc/meminfo") as f: lines=f.readlines()
        mem={}
        for l in lines[:8]:
            parts=l.split(":")
            if len(parts)==2: mem[parts[0].strip()]=int(parts[1].strip().split()[0])
        total=mem.get("MemTotal",0); avail=mem.get("MemAvailable",mem.get("MemFree",0))
        used=total-avail
        stats["ram_total_mb"]=round(total/1024); stats["ram_used_mb"]=round(used/1024)
        stats["ram_pct"]=round(used/total*100) if total else 0
    except Exception:
        stats["ram_total_mb"]=stats["ram_used_mb"]=stats["ram_pct"]=0
    try:
        st=os.statvfs(str(DATA_DIR))
        total_b=st.f_blocks*st.f_frsize; free_b=st.f_bavail*st.f_frsize; used_b=total_b-free_b
        stats["disk_total"]=fmt_sz(total_b); stats["disk_used"]=fmt_sz(used_b)
        stats["disk_pct"]=round(used_b/total_b*100) if total_b else 0
    except Exception:
        stats["disk_total"]=stats["disk_used"]="?"; stats["disk_pct"]=0
    stats["platform"]=platform.system(); stats["python"]=platform.python_version()
    return stats

# ── Process Manager ──────────────────────────────────────────
def _build_cmd(fn):
    ext=Path(fn).suffix.lower()
    return {".py":["python3","-u",fn],".js":["node",fn],".mjs":["node",fn],
            ".ts":["npx","ts-node",fn],".sh":["bash",fn],".rb":["ruby",fn]
            }.get(ext,["python3","-u",fn])

def _launch(tok,fn,cwd,restart=False):
    cmd_list=_build_cmd(fn)
    env=os.environ.copy(); env["PYTHONUNBUFFERED"]="1"
    q_obj=queue.Queue()
    def reader(stream,pfx=""):
        try:
            for line in iter(stream.readline,b""):
                q_obj.put(pfx+line.decode("utf-8",errors="replace").rstrip("\n"))
        except Exception: pass
        finally: q_obj.put(None)
    try:
        proc=subprocess.Popen(cmd_list,cwd=str(cwd),
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,stdin=subprocess.PIPE,env=env)
    except Exception as e: return False,str(e)
    threading.Thread(target=reader,args=(proc.stdout,""),daemon=True).start()
    threading.Thread(target=reader,args=(proc.stderr,"[ERR] "),daemon=True).start()
    with proc_lock:
        old=processes.get(tok)
        rc=(old.get("restart_count",0)+1) if (restart and old) else 0
        processes[tok]={"proc":proc,"q":q_obj,"cmd":" ".join(cmd_list),
                        "file":fn,"cwd":str(cwd),
                        "restart":processes.get(tok,{}).get("restart",False),
                        "restart_count":rc,"started_at":time.time(),
                        "lang":Path(fn).suffix.lower()}
    return True,proc.pid

def _watchdog(tok):
    while True:
        time.sleep(3)
        with proc_lock: info=processes.get(tok)
        if not info: break
        if info["proc"].poll() is None: continue
        if not info.get("restart"): break
        fn=info["file"]; cwd=info["cwd"]
        log.info(f"[watchdog] Restarting {fn} for {tok[:8]}")
        with proc_lock:
            if tok in processes: processes[tok]["q"].put(f"\n[XNS] ↻ Auto-restarting {fn}…\n")
        _launch(tok,fn,cwd,restart=True)

def run_file(tok,fn,cwd,auto_restart=False):
    kill_proc(tok)
    ok,result=_launch(tok,fn,cwd)
    if not ok: return False,result
    with proc_lock:
        if tok in processes: processes[tok]["restart"]=auto_restart
    if auto_restart and tok not in watches:
        t=threading.Thread(target=_watchdog,args=(tok,),daemon=True)
        t.start(); watches[tok]=t
    return True,result

def run_cmd(tok,cmd_str,cwd):
    kill_proc(tok)
    q_obj=queue.Queue()
    env=os.environ.copy(); env["PYTHONUNBUFFERED"]="1"
    def reader(stream,pfx=""):
        try:
            for line in iter(stream.readline,b""):
                q_obj.put(pfx+line.decode("utf-8",errors="replace").rstrip("\n"))
        except Exception: pass
        finally: q_obj.put(None)
    try:
        proc=subprocess.Popen(cmd_str,shell=True,cwd=str(cwd),
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,stdin=subprocess.PIPE,env=env)
    except Exception as e: return False,str(e)
    threading.Thread(target=reader,args=(proc.stdout,""),daemon=True).start()
    threading.Thread(target=reader,args=(proc.stderr,"[ERR] "),daemon=True).start()
    with proc_lock:
        processes[tok]={"proc":proc,"q":q_obj,"cmd":cmd_str,
                        "file":"","cwd":str(cwd),"restart":False,
                        "restart_count":0,"started_at":time.time(),"lang":""}
    return True,proc.pid

def kill_proc(tok):
    with proc_lock:
        info=processes.pop(tok,None); watches.pop(tok,None)
    if info:
        try: info["proc"].kill()
        except Exception: pass

def stdin_send(tok,txt):
    with proc_lock: info=processes.get(tok)
    if info:
        try:
            info["proc"].stdin.write((txt+"\n").encode())
            info["proc"].stdin.flush(); return True
        except Exception: pass
    return False

def poll_out(tok,n=300):
    with proc_lock: info=processes.get(tok)
    lines=[]
    if info:
        for _ in range(n):
            try:
                item=info["q"].get_nowait()
                if item is not None: lines.append(item)
            except queue.Empty: break
    return lines

def proc_stat(tok):
    with proc_lock: info=processes.get(tok)
    if not info: return "idle",None,False,0,0
    r=info["proc"].poll(); running=r is None
    uptime=int(time.time()-info.get("started_at",time.time())) if running else 0
    return (("running" if running else f"exited({r})"),
            info["proc"].pid if running else None,
            info.get("restart",False),info.get("restart_count",0),uptime)

def all_running_files():
    result={}
    with proc_lock:
        for tok,info in processes.items():
            if info["proc"].poll() is None and info.get("file"):
                result[info["file"]]=tok
    return result


HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>XNS HOSTER v2</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap');
:root{--p:#00e5ff;--s:#00b4cc;--a:#7c4dff;--fire:#ff4500;--gold:#ffd700;--bg:#00000a;--bg2:#03040e;--card:#0c0f1c;--border:#16192a;--txt:#ccd4f0;--mut:#343860;--ok:#00e676;--bad:#ff1744;--warn:#ffab00;--py:#7986ff;--js:#f7df1e;--tc:#00ff88;--te:#ff5252;--ts:#ff9800;--ti:#40cfff;}
*{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent;touch-action:manipulation}
html,body{height:100%;overflow:hidden}
body{background:var(--bg);color:var(--txt);font-family:'Rajdhani',sans-serif;font-size:14px;display:flex;flex-direction:column;overflow:hidden}
html{overflow:hidden}
::-webkit-scrollbar{width:3px;height:3px}::-webkit-scrollbar-thumb{background:var(--p);border-radius:2px}::-webkit-scrollbar-track{background:transparent}
#bgc{position:fixed;inset:0;z-index:0;pointer-events:none;opacity:.4}
body::after{content:'';position:fixed;inset:0;pointer-events:none;z-index:9997;background:repeating-linear-gradient(0deg,transparent,transparent 3px,rgba(0,0,0,.04) 3px,rgba(0,0,0,.04) 4px)}
/* LOCK */
#lock{position:fixed;inset:0;z-index:9000;background:#00000f;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:14px;padding:20px;transition:opacity .6s}
.l-ring{width:80px;height:80px;border-radius:50%;border:2px solid var(--p);display:flex;align-items:center;justify-content:center;font-size:2rem;box-shadow:0 0 24px var(--p);animation:rp 2.5s ease-in-out infinite}
@keyframes rp{0%,100%{box-shadow:0 0 16px var(--p)}50%{box-shadow:0 0 40px var(--p),0 0 80px rgba(0,229,255,.22)}}
.l-title{font-family:'Orbitron',monospace;font-size:clamp(2rem,10vw,3.8rem);font-weight:900;letter-spacing:.2em;text-align:center;background:linear-gradient(135deg,#ff4500,#ff8c00,#ffd700,#00e5ff,#7c4dff,#ff4500);background-size:400%;-webkit-background-clip:text;-webkit-text-fill-color:transparent;animation:tf 3.5s linear infinite}
@keyframes tf{0%{background-position:0%}100%{background-position:400%}}
.l-sub{font-family:'Share Tech Mono',monospace;font-size:.65rem;color:var(--mut);letter-spacing:.3em;text-transform:uppercase}
.l-card{background:rgba(6,9,18,.98);border:1px solid var(--border);border-radius:12px;padding:24px;width:min(370px,100%);display:flex;flex-direction:column;gap:11px;box-shadow:0 24px 80px rgba(0,0,0,.85)}
.ltabs{display:grid;grid-template-columns:1fr 1fr 1fr;gap:5px}
.ltab{padding:9px 4px;background:#040610;border:1px solid var(--border);color:var(--mut);cursor:pointer;font-family:'Orbitron',monospace;font-size:.56rem;letter-spacing:.07em;text-transform:uppercase;border-radius:6px;transition:all .2s;text-align:center}
.ltab.on{border-color:var(--p);color:var(--p);background:rgba(0,229,255,.06)}
.ltab.adm.on{border-color:var(--fire);color:var(--fire);background:rgba(255,69,0,.06)}
.inp{width:100%;background:#030510;border:1px solid var(--border);color:#fff;padding:12px 14px;font-family:'Share Tech Mono',monospace;font-size:.85rem;border-radius:7px;outline:none;transition:border-color .25s;letter-spacing:.04em}
.inp:focus{border-color:var(--p);box-shadow:0 0 0 2px rgba(0,229,255,.1)}
.inp.w:focus{border-color:var(--warn);box-shadow:0 0 0 2px rgba(255,171,0,.1)}
.lbtn{padding:13px;border:none;border-radius:7px;cursor:pointer;font-family:'Orbitron',monospace;font-size:.7rem;font-weight:700;letter-spacing:.12em;text-transform:uppercase;transition:all .25s;width:100%}
.lbtn.cy{background:linear-gradient(135deg,#0099bb,#00e5ff);color:#000;box-shadow:0 0 16px rgba(0,229,255,.3)}.lbtn.cy:active{transform:scale(.98)}
.lbtn.fr{background:linear-gradient(135deg,#bb2200,#ff4500);color:#fff;box-shadow:0 0 16px rgba(255,69,0,.3)}
.lerr{min-height:15px;font-family:'Share Tech Mono',monospace;font-size:.72rem;color:var(--bad);text-align:center}
.lver{position:absolute;bottom:10px;font-family:'Share Tech Mono',monospace;font-size:.58rem;color:#0f1220;letter-spacing:.15em}
/* TOPBAR */
#topbar{background:rgba(3,4,14,.97);border-bottom:1px solid var(--border);display:none;align-items:center;gap:7px;padding:0 11px;min-height:50px;flex-shrink:0;z-index:200;flex-wrap:wrap}
.tb-logo{font-family:'Orbitron',monospace;font-size:.82rem;font-weight:900;letter-spacing:.15em;background:linear-gradient(90deg,#ff4500,#ffd700,#00e5ff);-webkit-background-clip:text;-webkit-text-fill-color:transparent;white-space:nowrap;flex-shrink:0}
.tb-user{font-family:'Share Tech Mono',monospace;font-size:.68rem;color:var(--ok);padding:4px 9px;border:1px solid rgba(0,230,118,.18);background:rgba(0,230,118,.05);border-radius:4px;white-space:nowrap;flex-shrink:0}
/* KEY EXPIRY BADGE */
#keyExpBadge{display:none;align-items:center;gap:4px;font-family:'Share Tech Mono',monospace;font-size:.63rem;padding:4px 9px;border-radius:4px;flex-shrink:0;cursor:pointer;transition:all .3s;white-space:nowrap}
#keyExpBadge.plenty{color:#00ff88;border:1px solid rgba(0,255,136,.22);background:rgba(0,255,136,.05)}
#keyExpBadge.warning{color:var(--warn);border:1px solid rgba(255,171,0,.28);background:rgba(255,171,0,.07);animation:blw .9s ease-in-out infinite}
#keyExpBadge.critical{color:var(--bad);border:1px solid rgba(255,23,68,.35);background:rgba(255,23,68,.08);animation:blw .4s ease-in-out infinite}
#keyExpBadge.permanent{color:var(--mut);border:1px solid rgba(52,56,96,.4);background:transparent}
#keyExpBadge.expired{color:var(--bad);border:1px solid rgba(255,23,68,.55);background:rgba(255,23,68,.1);animation:blw .3s ease-in-out infinite}
@keyframes blw{0%,100%{opacity:1}50%{opacity:.4}}
.tbsp{flex:1}
.tb-btn{background:transparent;border:1px solid var(--border);color:var(--mut);padding:6px 10px;font-family:'Orbitron',monospace;font-size:.54rem;letter-spacing:.07em;text-transform:uppercase;cursor:pointer;border-radius:4px;white-space:nowrap;transition:all .2s;flex-shrink:0}
.tb-btn:active,.tb-btn:hover{border-color:var(--p);color:var(--p);background:rgba(0,229,255,.06)}
.tb-btn.dng:hover{border-color:var(--bad);color:var(--bad);background:rgba(255,23,68,.06)}
.tb-btn.adm{border-color:rgba(255,69,0,.3);color:var(--fire)}.tb-btn.adm:hover{background:rgba(255,69,0,.08)}
#connDot{width:7px;height:7px;border-radius:50%;flex-shrink:0}
#connDot.ok{background:var(--ok);box-shadow:0 0 5px var(--ok);animation:bl 2.5s infinite}
#connDot.err{background:var(--bad);box-shadow:0 0 5px var(--bad)}
@keyframes bl{0%,100%{opacity:1}50%{opacity:.3}}
/* SEC TABS */
#secBar{display:none;flex-shrink:0;background:var(--bg2);border-bottom:1px solid var(--border);padding:0;height:48px;align-items:stretch}
.sec-tab{flex:1;display:flex;align-items:center;justify-content:center;gap:7px;font-family:'Orbitron',monospace;font-size:.65rem;letter-spacing:.1em;text-transform:uppercase;cursor:pointer;border-bottom:3px solid transparent;transition:all .2s;color:var(--mut);background:transparent;border-top:none;border-left:none;border-right:none}
.sec-tab.py.on{color:var(--py);border-bottom-color:var(--py);background:rgba(121,134,255,.05)}
.sec-tab.js.on{color:var(--js);border-bottom-color:var(--js);background:rgba(247,223,30,.04)}
.sec-cnt{font-size:.55rem;padding:2px 6px;border-radius:10px;font-family:'Share Tech Mono',monospace}
.sec-cnt.py{background:rgba(121,134,255,.12);color:var(--py)}.sec-cnt.js{background:rgba(247,223,30,.1);color:var(--js)}
/* FILE BAR */
#fileBar{display:none;flex-shrink:0;background:rgba(3,4,14,.9);border-bottom:1px solid var(--border);padding:7px 12px;align-items:center;gap:7px;flex-wrap:wrap}
.fb-btn{padding:7px 12px;border-radius:6px;border:1px solid var(--border);color:var(--mut);cursor:pointer;font-family:'Orbitron',monospace;font-size:.56rem;letter-spacing:.07em;text-transform:uppercase;transition:all .2s;background:transparent;flex-shrink:0}
.fb-btn:active,.fb-btn:hover{border-color:var(--p);color:var(--p);background:rgba(0,229,255,.06)}
.fb-sp{flex:1}
#fileSearch{background:#030510;border:1px solid var(--border);color:var(--txt);padding:6px 10px;font-family:'Share Tech Mono',monospace;font-size:.75rem;border-radius:5px;outline:none;width:120px}
#fileSearch:focus{border-color:var(--p)}
#sortSel{background:#030510;border:1px solid var(--border);color:var(--mut);padding:5px 7px;font-family:'Orbitron',monospace;font-size:.5rem;border-radius:4px;outline:none;cursor:pointer}
/* APP */
#app{display:none;flex:1;flex-direction:column;overflow-y:auto;overflow-x:hidden;position:relative;z-index:1;-webkit-overflow-scrolling:touch}
#app.on{display:flex}
#viewFiles{flex:1;display:flex;flex-direction:column;overflow:visible}
.flist{flex:1;padding:10px 12px;display:flex;flex-direction:column;gap:8px}
.no-files{padding:50px 20px;text-align:center;color:var(--mut);font-family:'Share Tech Mono',monospace;font-size:.82rem;line-height:2.5}
.no-files-icon{font-size:3rem;opacity:.2;margin-bottom:12px}
/* FILE CARD */
.fcard{background:var(--card);border:1px solid var(--border);border-radius:10px;overflow:hidden;transition:border-color .25s,box-shadow .25s}
.fcard:hover{border-color:rgba(0,229,255,.12)}
.fcard.running{border-color:rgba(0,230,118,.4)!important;box-shadow:0 0 18px rgba(0,230,118,.1)!important}
.fcard.restart-on{border-color:rgba(0,229,255,.3)!important}
.fcard-top{display:flex;align-items:center;gap:10px;padding:13px 14px;cursor:pointer;user-select:none}
.fcard-info{flex:1;min-width:0}
.fcard-name{font-family:'Share Tech Mono',monospace;font-size:.82rem;color:var(--txt);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.fcard-meta{font-size:.64rem;color:var(--mut);margin-top:3px;display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.fcard-chevron{font-size:.9rem;color:var(--mut);transition:transform .25s;flex-shrink:0}
.fcard-chevron.op{transform:rotate(90deg);color:var(--p)}
.fstat{display:flex;align-items:center;gap:5px;font-family:'Orbitron',monospace;font-size:.52rem;letter-spacing:.07em;padding:3px 8px;border-radius:10px;flex-shrink:0;white-space:nowrap}
.fstat.idle{color:#252840;border:1px solid #151825}
.fstat.active{color:var(--ok);border:1px solid rgba(0,230,118,.3);background:rgba(0,230,118,.08)}
.fstat.restart{color:var(--p);border:1px solid rgba(0,229,255,.25);background:rgba(0,229,255,.06)}
.fstat-dot{width:7px;height:7px;border-radius:50%;flex-shrink:0}
.fstat.idle .fstat-dot{background:#1e2235}
.fstat.active .fstat-dot{background:var(--ok);box-shadow:0 0 6px var(--ok);animation:lp 2s ease-in-out infinite}
.fstat.restart .fstat-dot{background:var(--p);box-shadow:0 0 6px var(--p);animation:lp 2s ease-in-out infinite}
@keyframes lp{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.4;transform:scale(.8)}}
.restart-badge{font-size:.48rem;color:var(--p);font-family:'Orbitron',monospace;background:rgba(0,229,255,.08);border:1px solid rgba(0,229,255,.18);padding:1px 5px;border-radius:3px}
.uptime-badge{font-size:.58rem;color:var(--ok);font-family:'Share Tech Mono',monospace;background:rgba(0,230,118,.06);border:1px solid rgba(0,230,118,.14);padding:1px 6px;border-radius:3px}
.fcard-ap{display:none;border-top:1px solid var(--border);background:rgba(0,0,8,.5);padding:14px}
.fcard-ap.op{display:block}
.ap-hd{font-family:'Orbitron',monospace;font-size:.56rem;color:var(--mut);letter-spacing:.1em;text-transform:uppercase;margin:12px 0 7px;padding-bottom:5px;border-bottom:1px solid var(--border)}
.ap-hd:first-child{margin-top:0}
.ap-grid{display:grid;gap:6px;margin-bottom:2px}
.g2{grid-template-columns:1fr 1fr}.g3{grid-template-columns:1fr 1fr 1fr}.g4{grid-template-columns:1fr 1fr 1fr 1fr}
@media(max-width:380px){.g4{grid-template-columns:1fr 1fr 1fr}.g3{grid-template-columns:1fr 1fr}}
.ab{padding:10px 6px;border-radius:6px;border:none;cursor:pointer;font-family:'Orbitron',monospace;font-size:.56rem;letter-spacing:.05em;text-transform:uppercase;text-align:center;transition:all .18s;display:flex;align-items:center;justify-content:center;gap:4px;line-height:1.3;word-break:break-word}
.ab:active{transform:scale(.95)}
.ab.run{background:rgba(0,230,118,.09);color:var(--ok);border:1px solid rgba(0,230,118,.2)}.ab.run:active{background:rgba(0,230,118,.18)}
.ab.stop{background:rgba(255,23,68,.07);color:var(--bad);border:1px solid rgba(255,23,68,.2)}.ab.stop:active{background:rgba(255,23,68,.16)}
.ab.info{background:rgba(0,229,255,.06);color:var(--p);border:1px solid rgba(0,229,255,.16)}.ab.info:active{background:rgba(0,229,255,.14)}
.ab.warn{background:rgba(255,171,0,.06);color:var(--warn);border:1px solid rgba(255,171,0,.16)}.ab.warn:active{background:rgba(255,171,0,.14)}
.ab.dng{background:rgba(255,23,68,.06);color:var(--bad);border:1px solid rgba(255,23,68,.16)}.ab.dng:active{background:rgba(255,23,68,.14)}
.ab.gold{background:rgba(255,215,0,.06);color:var(--gold);border:1px solid rgba(255,215,0,.16)}.ab.gold:active{background:rgba(255,215,0,.14)}
.ab.cyan247{background:rgba(0,229,255,.08);color:var(--p);border:1px solid rgba(0,229,255,.25)}
.ab.cyan247.on{background:rgba(0,229,255,.18);border-color:var(--p);box-shadow:0 0 8px rgba(0,229,255,.2)}
.pkg-wrap{display:flex;flex-wrap:wrap;gap:5px;margin:6px 0}
.pb{padding:6px 10px;border-radius:4px;background:rgba(124,77,255,.07);color:#b388ff;border:1px solid rgba(124,77,255,.16);cursor:pointer;font-family:'Share Tech Mono',monospace;font-size:.72rem;transition:all .18s;white-space:nowrap}
.pb:active{background:rgba(124,77,255,.18)}
.ir{display:flex;gap:6px;margin-top:6px}
.ii{flex:1;background:#030510;border:1px solid var(--border);color:#fff;padding:10px 12px;font-family:'Share Tech Mono',monospace;font-size:.8rem;border-radius:6px;outline:none;min-width:0}
.ii:focus{border-color:var(--p);box-shadow:0 0 0 2px rgba(0,229,255,.08)}
.ii-btn{padding:10px 14px;border-radius:6px;border:none;cursor:pointer;font-family:'Orbitron',monospace;font-size:.58rem;letter-spacing:.06em;text-transform:uppercase;transition:all .2s;flex-shrink:0;white-space:nowrap}
.ii-btn.cy{background:rgba(0,229,255,.1);color:var(--p);border:1px solid rgba(0,229,255,.2)}.ii-btn.cy:active{background:rgba(0,229,255,.2)}
.ii-btn.pu{background:rgba(124,77,255,.1);color:#b388ff;border:1px solid rgba(124,77,255,.2)}.ii-btn.pu:active{background:rgba(124,77,255,.2)}
/* TERMINAL */
.termOverlay{position:fixed;inset:0;z-index:800;background:rgba(0,0,10,.97);display:none;flex-direction:column;overflow:hidden}
.termOverlay.on{display:flex}
.to-hdr{background:#030410;border-bottom:1px solid #0f1020;padding:8px 12px;display:flex;align-items:center;gap:8px;flex-shrink:0;flex-wrap:wrap}
.to-back{padding:6px 12px;background:rgba(0,229,255,.06);border:1px solid rgba(0,229,255,.18);color:var(--p);font-family:'Orbitron',monospace;font-size:.56rem;cursor:pointer;border-radius:5px;transition:all .2s;flex-shrink:0}
.to-back:active{background:rgba(0,229,255,.14)}
.to-title{font-family:'Orbitron',monospace;font-size:.72rem;color:var(--p);letter-spacing:.1em}
.to-file{font-family:'Share Tech Mono',monospace;font-size:.65rem;color:var(--ok);padding:2px 8px;background:rgba(0,230,118,.06);border:1px solid rgba(0,230,118,.15);border-radius:3px;max-width:130px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.to-pid{font-family:'Share Tech Mono',monospace;font-size:.62rem;color:var(--mut);flex-shrink:0}
.to-uptime{font-family:'Share Tech Mono',monospace;font-size:.62rem;color:var(--ok);padding:2px 7px;background:rgba(0,230,118,.05);border:1px solid rgba(0,230,118,.12);border-radius:3px;flex-shrink:0}
.to-tools{display:flex;align-items:center;gap:5px;padding:5px 12px;border-bottom:1px solid #0a0d1a;background:#020309;flex-shrink:0;flex-wrap:wrap}
.tt-btn{padding:4px 9px;background:transparent;border:1px solid var(--border);color:var(--mut);font-family:'Orbitron',monospace;font-size:.48rem;cursor:pointer;border-radius:3px;transition:all .18s;white-space:nowrap}
.tt-btn:active,.tt-btn.on{background:rgba(0,229,255,.08);border-color:rgba(0,229,255,.25);color:var(--p)}
.tt-sep{width:1px;height:14px;background:var(--border);flex-shrink:0}
.tt-fontwrap{display:flex;align-items:center;gap:4px;font-family:'Share Tech Mono',monospace;font-size:.6rem;color:var(--mut)}
.tt-fontwrap input[type=range]{width:55px;accent-color:var(--p)}
.to-out{flex:1;overflow-y:auto;padding:12px 14px;font-family:'Share Tech Mono',monospace;font-size:.83rem;line-height:1.55;white-space:pre-wrap;word-break:break-all}
.to-out.light{background:#f0f4ff;color:#1a1a2e}
.tl{animation:tli .08s ease}
@keyframes tli{from{opacity:0;transform:translateX(-2px)}to{opacity:1}}
.tc{color:var(--tc)}.te{color:var(--te)}.ts{color:var(--ts)}.ti{color:var(--ti)}
.to-inp-row{display:flex;align-items:center;border-top:1px solid #0f1020;background:#020309;flex-shrink:0}
.to-prompt{padding:0 10px;font-family:'Share Tech Mono',monospace;font-size:.82rem;color:var(--p);flex-shrink:0}
.termInput{flex:1;background:transparent;border:none;color:var(--tc);font-family:'Share Tech Mono',monospace;font-size:.82rem;padding:12px 0;outline:none}
.to-send{padding:11px 14px;background:transparent;border:none;border-left:1px solid #0f1020;color:var(--p);cursor:pointer;font-size:1rem;flex-shrink:0}
.to-send:active{background:#0a0c18}
/* EDITOR */
#editOverlay{position:fixed;inset:0;z-index:900;background:rgba(0,0,10,.98);display:none;flex-direction:column;overflow:hidden}
#editOverlay.on{display:flex}
.eo-hdr{background:#030410;border-bottom:1px solid var(--border);padding:10px 14px;display:flex;align-items:center;gap:8px;flex-shrink:0;flex-wrap:wrap}
.eo-back{padding:6px 12px;background:rgba(0,229,255,.06);border:1px solid rgba(0,229,255,.18);color:var(--p);font-family:'Orbitron',monospace;font-size:.56rem;cursor:pointer;border-radius:5px;transition:all .2s;flex-shrink:0}
.eo-fname{font-family:'Share Tech Mono',monospace;font-size:.82rem;color:var(--ok);flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.eo-fname.d{color:var(--warn)}
.eo-stats{font-family:'Share Tech Mono',monospace;font-size:.58rem;color:var(--mut);flex-shrink:0}
.eo-toolbar{display:flex;align-items:center;gap:5px;padding:5px 12px;border-bottom:1px solid var(--border);background:#020308;flex-shrink:0;flex-wrap:wrap}
.eo-tbtn{padding:4px 9px;background:transparent;border:1px solid var(--border);color:var(--mut);font-family:'Orbitron',monospace;font-size:.48rem;cursor:pointer;border-radius:3px;transition:all .18s}
.eo-tbtn:active,.eo-tbtn.on{background:rgba(0,229,255,.08);border-color:rgba(0,229,255,.25);color:var(--p)}
#editArea{flex:1;background:#020308;border:none;color:#dde4ff;font-family:'Share Tech Mono',monospace;font-size:.88rem;line-height:1.65;padding:14px;resize:none;outline:none;tab-size:4;min-height:0;white-space:pre}
#editArea::selection{background:rgba(0,229,255,.2)}
/* ADMIN */
#admPanel{position:fixed;inset:0;z-index:700;background:var(--bg);display:none;flex-direction:column;overflow:hidden}
#admPanel.on{display:flex}
.adm-hdr{background:rgba(255,69,0,.05);border-bottom:1px solid rgba(255,69,0,.12);padding:12px 14px;display:flex;align-items:center;gap:9px;flex-shrink:0;flex-wrap:wrap}
.adm-title{font-family:'Orbitron',monospace;font-size:.85rem;letter-spacing:.14em;color:var(--fire)}
.adm-badge{background:rgba(255,69,0,.1);border:1px solid rgba(255,69,0,.22);color:var(--fire);font-family:'Orbitron',monospace;font-size:.54rem;padding:3px 8px;border-radius:3px}
.adm-sp{flex:1}
.adm-body{flex:1;overflow-y:auto;overflow-x:hidden;padding:14px;-webkit-overflow-scrolling:touch}
.a-card{background:var(--card);border:1px solid var(--border);border-radius:8px;margin-bottom:12px;overflow:hidden}
.a-chd{padding:11px 14px;border-bottom:1px solid var(--border);font-family:'Orbitron',monospace;font-size:.65rem;letter-spacing:.1em;color:var(--fire);text-transform:uppercase;display:flex;align-items:center;gap:8px}
.a-chd .sp{flex:1}
.a-sg{display:grid;grid-template-columns:repeat(auto-fill,minmax(90px,1fr));gap:8px;padding:12px}
.a-s{text-align:center}
.a-sv{font-family:'Orbitron',monospace;font-size:1.3rem;color:var(--fire);font-weight:700}
.a-sl{font-size:.6rem;color:var(--mut);text-transform:uppercase;letter-spacing:.08em;margin-top:3px}
.adm-back{padding:7px 14px;background:rgba(255,69,0,.07);border:1px solid rgba(255,69,0,.22);color:var(--fire);font-family:'Orbitron',monospace;font-size:.56rem;cursor:pointer;border-radius:5px;transition:all .2s}
.adm-back:active{background:rgba(255,69,0,.15)}
.adm-ref{padding:6px 12px;background:transparent;border:1px solid rgba(255,69,0,.22);color:var(--fire);font-family:'Orbitron',monospace;font-size:.56rem;cursor:pointer;border-radius:4px;transition:all .18s}
.adm-ref:active{background:rgba(255,69,0,.08)}
.tbl{width:100%;border-collapse:collapse;font-size:.78rem}
.tbl th{padding:8px 12px;font-family:'Orbitron',monospace;font-size:.54rem;letter-spacing:.09em;color:var(--mut);text-transform:uppercase;border-bottom:1px solid var(--border);text-align:left}
.tbl td{padding:9px 12px;border-bottom:1px solid #06080f;vertical-align:top;font-family:'Share Tech Mono',monospace}
.tbl tr:last-child td{border-bottom:none}
.odot{width:6px;height:6px;border-radius:50%;display:inline-block;margin-right:5px;vertical-align:middle}
.odot.on{background:var(--ok);box-shadow:0 0 5px var(--ok);animation:bl 2s infinite}.odot.off{background:#1e2235}
.file-chip{display:inline-flex;align-items:center;gap:5px;background:#060912;border:1px solid var(--border);padding:3px 8px;border-radius:4px;font-size:.68rem;color:var(--mut);margin:2px;white-space:nowrap;cursor:pointer;transition:all .18s}
.file-chip:hover{border-color:var(--ok);color:var(--ok)}
.kick-btn{padding:4px 9px;background:rgba(255,23,68,.06);border:1px solid rgba(255,23,68,.18);color:var(--bad);font-family:'Orbitron',monospace;font-size:.5rem;cursor:pointer;border-radius:3px;transition:all .18s}
.kick-btn:hover{background:rgba(255,23,68,.14)}
.susp-btn{padding:4px 9px;background:rgba(255,171,0,.06);border:1px solid rgba(255,171,0,.18);color:var(--warn);font-family:'Orbitron',monospace;font-size:.5rem;cursor:pointer;border-radius:3px;transition:all .18s;margin-left:3px}
.susp-btn:hover{background:rgba(255,171,0,.14)}
.unsusp-btn{padding:4px 9px;background:rgba(0,230,118,.06);border:1px solid rgba(0,230,118,.18);color:var(--ok);font-family:'Orbitron',monospace;font-size:.5rem;cursor:pointer;border-radius:3px;transition:all .18s;margin-left:3px}
.unsusp-btn:hover{background:rgba(0,230,118,.14)}
.del-acc-btn{padding:4px 9px;background:rgba(255,23,68,.06);border:1px solid rgba(255,23,68,.18);color:var(--bad);font-family:'Orbitron',monospace;font-size:.5rem;cursor:pointer;border-radius:3px;transition:all .18s;margin-left:3px}
.del-acc-btn:hover{background:rgba(255,23,68,.18)}
/* CODE VIEWER MODAL */
#mCodeView .mdl{max-height:92vh}
.code-view-area{width:100%;min-height:260px;max-height:55vh;background:#020308;border:1px solid var(--border);color:#dde4ff;font-family:'Share Tech Mono',monospace;font-size:.78rem;padding:12px;border-radius:6px;resize:none;outline:none;overflow:auto;white-space:pre;word-break:break-all}
/* EXPIRED KEY SCREEN */
#expiredOverlay{position:fixed;inset:0;z-index:8500;background:rgba(0,0,8,.97);display:none;flex-direction:column;align-items:center;justify-content:center;gap:14px;padding:20px;text-align:center}
#expiredOverlay.on{display:flex}
.exp-icon{font-size:3.5rem;animation:blw .6s ease-in-out infinite}
.exp-title{font-family:'Orbitron',monospace;font-size:clamp(1.2rem,6vw,2rem);color:var(--bad);letter-spacing:.15em;font-weight:900}
.exp-sub{font-family:'Share Tech Mono',monospace;font-size:.78rem;color:var(--mut);max-width:340px;line-height:1.6}
.exp-contact{display:flex;flex-direction:column;gap:8px;margin:8px 0;width:min(340px,100%)}
.exp-contact-row{display:flex;align-items:center;gap:10px;background:rgba(255,255,255,.03);border:1px solid var(--border);border-radius:7px;padding:10px 14px;font-family:'Share Tech Mono',monospace;font-size:.8rem}
.exp-contact-row .ec-logo{font-size:1.4rem;flex-shrink:0}
.exp-contact-row .ec-info{display:flex;flex-direction:column;gap:1px;text-align:left}
.exp-contact-row .ec-name{font-family:'Orbitron',monospace;font-size:.52rem;color:var(--mut);letter-spacing:.08em}
.exp-contact-row .ec-val{color:var(--p);font-size:.82rem}
.exp-btn-row{display:flex;gap:9px;flex-wrap:wrap;justify-content:center;width:min(340px,100%)}
.exp-btn{flex:1;min-width:130px;padding:13px;border-radius:7px;cursor:pointer;font-family:'Orbitron',monospace;font-size:.65rem;font-weight:700;letter-spacing:.1em;text-transform:uppercase;transition:all .25s;border:none}
.exp-btn.newkey{background:linear-gradient(135deg,#0099bb,#00e5ff);color:#000;box-shadow:0 0 14px rgba(0,229,255,.28)}
.exp-btn.logout{background:rgba(255,23,68,.12);color:var(--bad);border:1px solid rgba(255,23,68,.3)}
.exp-btn.delacc{background:rgba(60,0,0,.4);color:var(--bad);border:1px solid rgba(255,23,68,.22);font-size:.58rem}
/* SUSPENDED SCREEN */
#suspendedOverlay{position:fixed;inset:0;z-index:8400;background:rgba(0,0,8,.97);display:none;flex-direction:column;align-items:center;justify-content:center;gap:12px;padding:20px;text-align:center}
#suspendedOverlay.on{display:flex}
.key-form{display:flex;flex-wrap:wrap;gap:8px;padding:12px;border-bottom:1px solid var(--border)}
.kf{display:flex;flex-direction:column;gap:4px;min-width:100px;flex:1}
.kf-lbl{font-family:'Orbitron',monospace;font-size:.52rem;color:var(--mut);letter-spacing:.08em}
.ks{background:#04060f;border:1px solid var(--border);color:var(--txt);padding:8px;font-family:'Share Tech Mono',monospace;font-size:.78rem;border-radius:4px}
.ki2{background:#04060f;border:1px solid var(--border);color:var(--txt);padding:8px;font-family:'Share Tech Mono',monospace;font-size:.78rem;border-radius:4px;outline:none}
.ki2:focus{border-color:var(--p)}
.kgen{padding:9px 16px;background:rgba(255,69,0,.1);border:1px solid rgba(255,69,0,.25);color:var(--fire);font-family:'Orbitron',monospace;font-size:.58rem;cursor:pointer;border-radius:5px;transition:all .2s;white-space:nowrap}
.kgen:active{background:rgba(255,69,0,.2)}
.keylist{padding:10px 12px;display:flex;flex-direction:column;gap:7px;max-height:320px;overflow-y:auto}
.key-row{display:flex;align-items:center;gap:7px;flex-wrap:wrap;background:#04060f;border:1px solid var(--border);border-radius:6px;padding:9px 12px}
.key-code{font-family:'Share Tech Mono',monospace;font-size:.78rem;color:var(--p);cursor:pointer;flex:1;min-width:0;word-break:break-all}
.ks-ok{font-size:.6rem;color:var(--ok);font-family:'Orbitron',monospace}.ks-used{font-size:.6rem;color:var(--mut);font-family:'Orbitron',monospace}.ks-exp{font-size:.6rem;color:var(--bad);font-family:'Orbitron',monospace}
.key-meta{font-size:.6rem;color:var(--mut);font-family:'Share Tech Mono',monospace}
/* KEY COUNTDOWN (admin) */
.kcd{font-family:'Share Tech Mono',monospace;font-size:.65rem;padding:2px 7px;border-radius:3px;flex-shrink:0;font-weight:700;white-space:nowrap}
.kcd.plenty{color:#00ff88;background:rgba(0,255,136,.06);border:1px solid rgba(0,255,136,.18)}
.kcd.warning{color:var(--warn);background:rgba(255,171,0,.07);border:1px solid rgba(255,171,0,.22);animation:blw .9s ease-in-out infinite}
.kcd.critical{color:var(--bad);background:rgba(255,23,68,.07);border:1px solid rgba(255,23,68,.22);animation:blw .45s ease-in-out infinite}
.kcd.perm{color:var(--mut);background:transparent;border:1px solid var(--border)}
.kcd.used{color:#222540;background:transparent;border:1px solid #12142a}
.del-k{padding:4px 8px;background:transparent;border:1px solid var(--border);color:var(--mut);font-size:.75rem;cursor:pointer;border-radius:3px;transition:all .18s;flex-shrink:0}
.del-k:hover{border-color:var(--bad);color:var(--bad)}
/* RESOURCE BARS */
.res-wrap{padding:10px 14px;display:flex;flex-direction:column;gap:9px}
.res-row{display:flex;align-items:center;gap:9px;font-family:'Share Tech Mono',monospace;font-size:.7rem}
.res-lbl{color:var(--mut);width:40px;flex-shrink:0;font-family:'Orbitron',monospace;font-size:.52rem;letter-spacing:.07em}
.res-bar{flex:1;height:6px;background:#0a0c18;border-radius:3px;overflow:hidden}
.res-fill{height:100%;border-radius:3px;transition:width .8s ease}
.res-fill.ram{background:linear-gradient(90deg,var(--ok),var(--p))}
.res-fill.disk{background:linear-gradient(90deg,var(--warn),var(--fire))}
.res-val{color:var(--txt);width:55px;text-align:right;flex-shrink:0}
/* MODAL */
.mov{position:fixed;inset:0;background:rgba(0,0,0,.8);z-index:2000;display:none;align-items:flex-end;justify-content:center;padding:0}
.mov.on{display:flex}
.mdl{background:var(--card);border:1px solid var(--border);border-radius:12px 12px 0 0;width:min(500px,100%);max-height:88vh;overflow-y:auto;box-shadow:0 -16px 60px rgba(0,0,0,.9);animation:mslide .25s ease}
@keyframes mslide{from{transform:translateY(40px);opacity:.5}to{transform:none;opacity:1}}
.m-hd{padding:14px 18px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between}
.m-title{font-family:'Orbitron',monospace;font-size:.75rem;letter-spacing:.11em;color:var(--p)}
.m-x{background:transparent;border:none;color:var(--mut);font-size:1.2rem;cursor:pointer;line-height:1;padding:2px 6px}
.m-x:hover{color:var(--bad)}
.m-b{padding:16px 18px}.m-f{padding:10px 18px;border-top:1px solid var(--border);display:flex;justify-content:flex-end;gap:8px}
.s-grp{margin-bottom:16px}
.s-lbl{font-family:'Orbitron',monospace;font-size:.58rem;letter-spacing:.1em;color:var(--mut);text-transform:uppercase;margin-bottom:8px;display:block}
.cg{display:flex;flex-wrap:wrap;gap:6px}
.cp{width:30px;height:30px;border-radius:4px;cursor:pointer;border:2px solid transparent;transition:all .2s}
.cp.on,.cp:hover{border-color:#fff;transform:scale(1.1)}
.sr{display:flex;align-items:center;gap:10px}
.sr input[type=range]{flex:1;accent-color:var(--p)}
.sv{font-family:'Share Tech Mono',monospace;font-size:.72rem;color:var(--p);min-width:32px;text-align:right}
.si{width:100%;background:#04060f;border:1px solid var(--border);color:#fff;padding:9px 12px;font-family:'Share Tech Mono',monospace;font-size:.82rem;border-radius:5px;outline:none;margin-bottom:7px}
.si:focus{border-color:var(--p)}
.sm-btn{padding:8px 16px;border-radius:5px;border:1px solid var(--p);color:var(--p);background:transparent;font-family:'Orbitron',monospace;font-size:.58rem;cursor:pointer;transition:all .2s;text-transform:uppercase}
.sm-btn:active{background:rgba(0,229,255,.09)}
.nm-inp{width:100%;background:#04060f;border:1px solid var(--border);color:#fff;padding:12px 14px;font-family:'Share Tech Mono',monospace;font-size:.9rem;border-radius:6px;outline:none;letter-spacing:.06em}
.nm-inp:focus{border-color:var(--p);box-shadow:0 0 0 2px rgba(0,229,255,.1)}
.ki-row{display:flex;align-items:flex-start;gap:10px;padding:10px 0;border-bottom:1px solid var(--border);font-family:'Share Tech Mono',monospace;font-size:.78rem}
.ki-row:last-child{border-bottom:none}
.ki-lbl{color:var(--mut);font-family:'Orbitron',monospace;font-size:.54rem;width:80px;flex-shrink:0;padding-top:2px}
.ki-val{color:var(--txt);flex:1;word-break:break-all}
.sc-row{display:flex;align-items:center;gap:10px;padding:8px 0;border-bottom:1px solid var(--border);font-size:.76rem}
.sc-row:last-child{border-bottom:none}
.sc-key{font-family:'Share Tech Mono',monospace;color:var(--p);background:rgba(0,229,255,.07);border:1px solid rgba(0,229,255,.18);padding:2px 8px;border-radius:3px;flex-shrink:0;white-space:nowrap;min-width:90px;text-align:center}
.sc-desc{color:var(--mut)}
/* TOAST */
#toasts{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);z-index:5000;display:flex;flex-direction:column;align-items:center;gap:6px;pointer-events:none;width:min(320px,90vw)}
.toast{background:rgba(8,10,20,.97);border:1px solid var(--border);padding:10px 16px;border-radius:20px;font-family:'Share Tech Mono',monospace;font-size:.75rem;box-shadow:0 4px 20px rgba(0,0,0,.8);animation:tsin .22s ease;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%}
@keyframes tsin{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
@keyframes tsout{to{opacity:0;transform:translateY(10px)}}
.toast.ok{border-color:rgba(0,230,118,.3);color:var(--ok)}.toast.err{border-color:rgba(255,23,68,.3);color:var(--bad)}.toast.info{border-color:rgba(0,229,255,.3);color:var(--p)}.toast.warn{border-color:rgba(255,171,0,.3);color:var(--warn)}
</style>
</head>
<body>
<canvas id="bgc"></canvas>
<div id="toasts"></div>
<!-- LOCK -->
<div id="lock">
  <div class="l-ring">⚡</div>
  <div class="l-title" id="lTitle" onclick="secretAdminTap()" style="cursor:default;user-select:none">XNS</div>
  <div class="l-sub">God Tier Hoster · v2</div>
  <div class="l-card">
    <div class="ltabs">
      <button class="ltab on" onclick="setTab('login')">Login</button>
      <button class="ltab"    onclick="setTab('reg')">Register</button>
      <button class="ltab adm" id="admTabBtn" onclick="setTab('admin')" style="display:none">Admin</button>
    </div>
    <input id="lU" class="inp" type="text" placeholder="USERNAME" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false">
    <input id="lP" class="inp" type="password" placeholder="PASSWORD" autocomplete="off">
    <input id="lC" class="inp w" type="password" placeholder="CONFIRM PASSWORD" style="display:none">
    <input id="lK" class="inp w" type="text" placeholder="INVITE KEY" style="display:none" autocomplete="off" autocapitalize="characters" spellcheck="false">
    <button class="lbtn cy" id="lBtn" onclick="doLock()">ENTER ⚡</button>
    <div class="lerr" id="lErr"></div>
  </div>
  <div class="lver">""" + VERSION + r""" · 24/7 · PYDROID 3 READY</div>
</div>
<!-- SETTINGS MODAL -->
<div class="mov" id="mSet">
  <div class="mdl">
    <div class="m-hd"><span class="m-title">⚙ Settings</span><button class="m-x" onclick="cm('mSet')">✕</button></div>
    <div class="m-b">
      <div class="s-grp"><span class="s-lbl">🎨 Theme</span><div class="cg" id="cGrid"></div></div>
      <div class="s-grp"><span class="s-lbl">💡 Brightness</span><div class="sr"><input type="range" min="40" max="160" value="100" id="sB" oninput="applyB(this.value)"><span class="sv" id="sBV">100%</span></div></div>
      <div class="s-grp"><span class="s-lbl">🌈 Hue</span><div class="sr"><input type="range" min="0" max="360" value="0" id="sH" oninput="applyH(this.value)"><span class="sv" id="sHV">0°</span></div></div>
      <div class="s-grp"><span class="s-lbl">📝 Font Size</span><div class="sr"><input type="range" min="11" max="18" value="14" id="sF" oninput="applyF(this.value)"><span class="sv" id="sFV">14px</span></div></div>
      <div class="s-grp"><span class="s-lbl">🔑 Change Password</span>
        <input class="si" type="password" id="spO" placeholder="Current password">
        <input class="si" type="password" id="spN" placeholder="New password" style="margin:0">
        <br><br><button class="sm-btn" onclick="chPw()">Update Password</button></div>
      <div class="s-grp"><span class="s-lbl">⌨ Shortcuts</span><button class="sm-btn" onclick="cm('mSet');om('mKeys')">View Shortcuts</button></div>
      <div class="s-grp" id="delAccSetting"><span class="s-lbl" style="color:var(--bad)">⚠ Danger Zone</span><button class="sm-btn" style="border-color:var(--bad);color:var(--bad)" onclick="cm('mSet');om('mDelAcc')">🗑 Delete My Account</button></div>
      <div class="s-grp" id="delAccSetting" style="border-top:1px solid var(--border);padding-top:14px;margin-top:4px">
        <span class="s-lbl" style="color:var(--bad)">⚠ Danger Zone</span>
        <button class="sm-btn" style="border-color:var(--bad);color:var(--bad)" onclick="cm('mSet');om('mDelAcc')">🗑 Delete My Account</button>
      </div>
    </div>
    <div class="m-f"><button class="sm-btn" onclick="cm('mSet')">Close</button></div>
  </div>
</div>
<!-- NEW FILE -->
<div class="mov" id="mNew">
  <div class="mdl">
    <div class="m-hd"><span class="m-title" id="mNewTitle">📄 New File</span><button class="m-x" onclick="cm('mNew')">✕</button></div>
    <div class="m-b"><input class="nm-inp" id="nfN" type="text" placeholder="script.py" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="done"></div>
    <div class="m-f"><button class="sm-btn" onclick="cm('mNew')">Cancel</button><button class="lbtn cy" style="width:auto;padding:10px 22px;font-size:.68rem" onclick="doNewFile()">Create ✓</button></div>
  </div>
</div>
<!-- RENAME -->
<div class="mov" id="mRen">
  <div class="mdl">
    <div class="m-hd"><span class="m-title">✏ Rename</span><button class="m-x" onclick="cm('mRen')">✕</button></div>
    <div class="m-b"><input class="nm-inp" id="rnN" type="text" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="done"></div>
    <div class="m-f"><button class="sm-btn" onclick="cm('mRen')">Cancel</button><button class="lbtn cy" style="width:auto;padding:10px 22px;font-size:.68rem" onclick="doRename()">Rename ✓</button></div>
  </div>
</div>
<!-- KEY INFO MODAL -->
<div class="mov" id="mKeyInfo">
  <div class="mdl">
    <div class="m-hd"><span class="m-title">🔑 Your Invite Key</span><button class="m-x" onclick="cm('mKeyInfo')">✕</button></div>
    <div class="m-b" id="keyInfoBody">Loading…</div>
    <div class="m-f"><button class="sm-btn" onclick="cm('mKeyInfo')">Close</button></div>
  </div>
</div>
<!-- SHORTCUTS MODAL -->
<div class="mov" id="mKeys">
  <div class="mdl">
    <div class="m-hd"><span class="m-title">⌨ Shortcuts</span><button class="m-x" onclick="cm('mKeys')">✕</button></div>
    <div class="m-b">
      <div class="sc-row"><span class="sc-key">Ctrl+S</span><span class="sc-desc">Save file in editor</span></div>
      <div class="sc-row"><span class="sc-key">Ctrl+Enter</span><span class="sc-desc">Save &amp; Run from editor</span></div>
      <div class="sc-row"><span class="sc-key">Tab</span><span class="sc-desc">Indent 4 spaces in editor</span></div>
      <div class="sc-row"><span class="sc-key">Esc</span><span class="sc-desc">Close terminal / editor</span></div>
      <div class="sc-row"><span class="sc-key">↑ / ↓</span><span class="sc-desc">Command history in terminal</span></div>
      <div class="sc-row"><span class="sc-key">Ctrl+L</span><span class="sc-desc">Clear terminal output</span></div>
      <div class="sc-row"><span class="sc-key">Enter</span><span class="sc-desc">Send in terminal / pip input</span></div>
    </div>
    <div class="m-f"><button class="sm-btn" onclick="cm('mKeys')">Close</button></div>
  </div>
</div>
<!-- EXPIRED KEY OVERLAY -->
<div id="expiredOverlay">
  <div class="exp-icon">🔑</div>
  <div class="exp-title">KEY EXPIRED</div>
  <div class="exp-sub">Your invite key has expired. All your hosting has been stopped. Contact admin to get a new key:</div>
  <div class="exp-contact">
    <div class="exp-contact-row">
      <span class="ec-logo">💬</span>
      <div class="ec-info"><span class="ec-name">WhatsApp</span><span class="ec-val">+201112591416</span></div>
    </div>
    <div class="exp-contact-row">
      <span class="ec-logo">✈️</span>
      <div class="ec-info"><span class="ec-name">Telegram</span><span class="ec-val">@gawdXNS</span></div>
    </div>
    <div class="exp-contact-row">
      <span class="ec-logo">📸</span>
      <div class="ec-info"><span class="ec-name">Instagram</span><span class="ec-val">Not Available</span></div>
    </div>
  </div>
  <div class="exp-btn-row">
    <button class="exp-btn newkey" onclick="showEnterNewKey()">🔑 Enter New Key</button>
    <button class="exp-btn logout" onclick="expLogout()">⏻ Log Out</button>
  </div>
  <button class="exp-btn delacc" style="min-width:200px;margin-top:4px" onclick="expDeleteAcc()">🗑 Delete My Account</button>
</div>
<!-- SUSPENDED OVERLAY -->
<div id="suspendedOverlay">
  <div class="exp-icon">🚫</div>
  <div class="exp-title" style="color:var(--warn)">ACCOUNT SUSPENDED</div>
  <div class="exp-sub" id="suspendReason">Your account has been suspended by admin.</div>
  <div class="exp-contact">
    <div class="exp-contact-row">
      <span class="ec-logo">💬</span>
      <div class="ec-info"><span class="ec-name">WhatsApp</span><span class="ec-val">+201112591416</span></div>
    </div>
    <div class="exp-contact-row">
      <span class="ec-logo">✈️</span>
      <div class="ec-info"><span class="ec-name">Telegram</span><span class="ec-val">@gawdXNS</span></div>
    </div>
  </div>
  <button class="exp-btn logout" onclick="doLogout()">⏻ Log Out</button>
</div>
<!-- ENTER NEW KEY MODAL -->
<div class="mov" id="mNewKey">
  <div class="mdl">
    <div class="m-hd"><span class="m-title">🔑 Enter New Invite Key</span><button class="m-x" onclick="cm('mNewKey')">✕</button></div>
    <div class="m-b">
      <input class="nm-inp" id="newKeyInp" type="text" placeholder="XXXXX-XXXXX-XXXXX-XXXXX" autocapitalize="characters" autocorrect="off" spellcheck="false" enterkeyhint="done">
      <div class="lerr" id="newKeyErr" style="margin-top:8px"></div>
    </div>
    <div class="m-f">
      <button class="sm-btn" onclick="cm('mNewKey')">Cancel</button>
      <button class="lbtn cy" style="width:auto;padding:10px 22px;font-size:.68rem" onclick="submitNewKey()">Activate ✓</button>
    </div>
  </div>
</div>
<!-- DELETE ACCOUNT MODAL (user self-delete) -->
<div class="mov" id="mDelAcc">
  <div class="mdl">
    <div class="m-hd"><span class="m-title" style="color:var(--bad)">🗑 Delete Account</span><button class="m-x" onclick="cm('mDelAcc')">✕</button></div>
    <div class="m-b">
      <div style="font-family:'Share Tech Mono',monospace;font-size:.78rem;color:var(--warn);margin-bottom:12px;line-height:1.6">⚠ This will permanently delete your account and all files. This cannot be undone.</div>
      <input class="nm-inp" id="delAccPw" type="password" placeholder="Confirm your password" autocomplete="off">
      <div class="lerr" id="delAccErr" style="margin-top:8px"></div>
    </div>
    <div class="m-f">
      <button class="sm-btn" onclick="cm('mDelAcc')">Cancel</button>
      <button class="lbtn" style="width:auto;padding:10px 22px;font-size:.68rem;background:linear-gradient(135deg,#880000,#ff1744);color:#fff;border:none" onclick="confirmDeleteAcc()">DELETE ✓</button>
    </div>
  </div>
</div>
<!-- ADMIN CODE VIEWER MODAL -->
<div class="mov" id="mCodeView">
  <div class="mdl">
    <div class="m-hd"><span class="m-title">👁 View Code</span><span style="font-family:'Share Tech Mono',monospace;font-size:.7rem;color:var(--ok);margin-left:8px" id="codeViewLabel"></span><button class="m-x" onclick="cm('mCodeView')">✕</button></div>
    <div class="m-b" style="padding:10px 12px">
      <textarea class="code-view-area" id="codeViewArea" readonly></textarea>
    </div>
    <div class="m-f"><button class="sm-btn" onclick="cm('mCodeView')">Close</button></div>
  </div>
</div>
<!-- ADMIN SUSPEND MODAL -->
<div class="mov" id="mSuspend">
  <div class="mdl">
    <div class="m-hd"><span class="m-title" style="color:var(--warn)">🚫 Suspend User</span><button class="m-x" onclick="cm('mSuspend')">✕</button></div>
    <div class="m-b">
      <div style="font-family:'Share Tech Mono',monospace;font-size:.78rem;color:var(--mut);margin-bottom:10px">Reason (shown to user):</div>
      <input class="nm-inp" id="suspReasonInp" type="text" placeholder="e.g. Payment overdue" autocorrect="off">
      <input type="hidden" id="suspTargetUser">
    </div>
    <div class="m-f">
      <button class="sm-btn" onclick="cm('mSuspend')">Cancel</button>
      <button class="lbtn" style="width:auto;padding:10px 22px;font-size:.68rem;background:linear-gradient(135deg,#663300,#ffab00);color:#000;border:none" onclick="confirmSuspend()">Suspend ✓</button>
    </div>
  </div>
</div>
<!-- TOPBAR -->
<div id="topbar">
  <span class="tb-logo">⚡XNS</span>
  <span class="tb-user" id="tbUser">—</span>
  <div id="keyExpBadge" onclick="showKeyInfo()" title="Your invite key expiry — tap for details">
    <span>⏱</span><span id="keyExpText">—</span>
  </div>
  <div class="tbsp"></div>
  <div id="connDot" class="ok" title="Connection"></div>
  <button class="tb-btn adm" id="admBtn" onclick="openAdmin()" style="display:none">👑 Admin</button>
  <button class="tb-btn" onclick="om('mSet')">⚙</button>
  <button class="tb-btn dng" onclick="doLogout()">⏻</button>
</div>
<!-- SEC TABS -->
<div id="secBar">
  <button class="sec-tab py on" id="tabPy" onclick="swSec('py')">🐍 Python <span class="sec-cnt py" id="cntPy">0</span></button>
  <button class="sec-tab js" id="tabJs" onclick="swSec('js')">⚡ JS <span class="sec-cnt js" id="cntJs">0</span></button>
</div>
<!-- FILE BAR -->
<div id="fileBar">
  <button class="fb-btn" onclick="doNewBtn()">＋ New</button>
  <button class="fb-btn" onclick="doUpload()">📂 Upload</button>
  <input type="file" id="upInp" multiple accept=".py,.js,.ts,.jsx,.mjs,.cjs,.yjs,.svelte,.vue,.esm,.txt,.json,.html,.css,.sh,.md,.rb,.go,.rs,.cpp,.c,.java" style="display:none" onchange="uploadFiles(this.files)">
  <div class="fb-sp"></div>
  <input id="fileSearch" type="search" placeholder="🔍 filter…" oninput="filterFiles(this.value)" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false">
  <select id="sortSel" onchange="refreshFiles()">
    <option value="name">A–Z</option>
    <option value="size">Size</option>
    <option value="mtime">Recent</option>
  </select>
  <button class="fb-btn" onclick="refreshFiles()" style="font-size:.58rem">↻</button>
</div>
<!-- APP -->
<div id="app">
  <div id="viewFiles"><div class="flist" id="fList"><div class="no-files"><div class="no-files-icon">📭</div>Tap <strong style="color:var(--p)">Upload</strong> or <strong style="color:var(--p)">＋ New</strong></div></div></div>
  <!-- EDITOR -->
  <div id="editOverlay">
    <div class="eo-hdr">
      <button class="eo-back" onclick="closeEd()">← Back</button>
      <span class="eo-fname" id="eoFname">—</span>
      <span class="eo-stats" id="eoStats"></span>
      <button class="ab run" onclick="saveEd()" style="padding:7px 10px;font-size:.56rem">💾 Save</button>
      <button class="ab run" onclick="runEdFile()" style="padding:7px 10px;font-size:.56rem">▶ Run</button>
      <button class="ab stop" onclick="stopEdFile()" style="padding:7px 10px;font-size:.56rem">■ Stop</button>
    </div>
    <div class="eo-toolbar">
      <button class="eo-tbtn" id="wrapBtn" onclick="toggleWrap()">⟺ Wrap</button>
      <button class="eo-tbtn" onclick="document.execCommand('undo')">↺</button>
      <button class="eo-tbtn" onclick="document.execCommand('redo')">↻</button>
      <div style="flex:1"></div>
      <span style="font-family:'Share Tech Mono',monospace;font-size:.56rem;color:var(--mut)">Ctrl+S · Ctrl+↵</span>
    </div>
    <textarea id="editArea" spellcheck="false" autocorrect="off" autocapitalize="off" oninput="markDirty();updEdStats()" onkeydown="edKey(event)"></textarea>
  </div>
  <!-- ADMIN PANEL -->
  <div id="admPanel">
    <div class="adm-hdr">
      <button class="adm-back" onclick="closeAdmin()">← Back</button>
      <span class="adm-title">👑 Admin Panel</span>
      <span class="adm-badge">v2</span>
      <div class="adm-sp"></div>
      <button class="adm-ref" onclick="loadAdmin()">↻ Refresh</button>
    </div>
    <div class="adm-body">
      <div class="a-card"><div class="a-chd">📊 Server Stats</div><div class="a-sg" id="admStats"></div></div>
      <div class="a-card"><div class="a-chd">🖥 Resources</div><div class="res-wrap" id="resMonitor">Loading…</div></div>
      <div class="a-card">
        <div class="a-chd">🔑 Invite Keys<div class="sp"></div>
          <span style="font-family:'Share Tech Mono',monospace;font-size:.65rem;color:var(--mut)" id="kCnt">0 keys</span>
          <button class="adm-ref" onclick="copyAllKeys()" style="margin-left:6px;font-size:.5rem">⎘ All</button>
        </div>
        <div class="key-form">
          <div class="kf"><span class="kf-lbl">Duration</span>
            <select class="ks" id="kDur">
              <option value="1">1 Hour</option><option value="6">6 Hours</option>
              <option value="24">24 Hours</option><option value="72">3 Days</option>
              <option value="168">7 Days</option><option value="720">30 Days</option>
              <option value="0">Permanent</option>
            </select></div>
          <div class="kf"><span class="kf-lbl">Label</span><input class="ki2" id="kLbl" type="text" placeholder="optional…"></div>
          <div class="kf" style="flex:0 0 auto;justify-content:flex-end"><span class="kf-lbl">&nbsp;</span><button class="kgen" onclick="genKey()">⚡ Generate</button></div>
        </div>
        <div class="keylist" id="keyList"></div>
      </div>
      <div class="a-card">
        <div class="a-chd">👥 Users<div class="sp"></div>
          <button class="adm-ref" onclick="admKickAll()" style="border-color:rgba(255,23,68,.3);color:var(--bad);font-size:.5rem">⚡ Kick All</button>
        </div>
        <div style="overflow-x:auto"><table class="tbl"><thead><tr><th>User</th><th>Files</th><th>Size</th><th>Joined</th><th>Status</th><th>Actions</th></tr></thead><tbody id="usrBody"></tbody></table></div>
      </div>
      <div class="a-card">
        <div class="a-chd">🔄 Sessions</div>
        <div style="overflow-x:auto"><table class="tbl"><thead><tr><th>User</th><th>Type</th><th>Since</th><th>Process</th></tr></thead><tbody id="sessBody"></tbody></table></div>
      </div>
    </div>
  </div>
</div>
<div id="termContainer"></div>
<script>
// ═══ CANVAS BG ═══
const cv=document.getElementById('bgc'),cx=cv.getContext('2d');let W,H,pts=[];
function initBg(){W=cv.width=window.innerWidth;H=cv.height=window.innerHeight;pts=Array.from({length:50},()=>({x:Math.random()*W,y:Math.random()*H,vx:(Math.random()-.5)*.3,vy:(Math.random()-.5)*.3,r:Math.random()*1.5+.3,ph:Math.random()*Math.PI*2,c:['#00e5ff','#7c4dff','#00ff88','#ff4500'][Math.floor(Math.random()*4)]}));}
function drawBg(){cx.clearRect(0,0,W,H);pts.forEach((p,i)=>{p.x+=p.vx;p.y+=p.vy;if(p.x<0||p.x>W)p.vx*=-1;if(p.y<0||p.y>H)p.vy*=-1;const a=.22+.22*Math.sin(Date.now()*.0007+p.ph);cx.save();cx.globalAlpha=a;cx.beginPath();cx.arc(p.x,p.y,p.r,0,Math.PI*2);cx.fillStyle=p.c;cx.shadowBlur=4;cx.shadowColor=p.c;cx.fill();cx.restore();for(let j=i+1;j<pts.length;j++){const q=pts[j],d=Math.hypot(p.x-q.x,p.y-q.y);if(d<110){cx.save();cx.globalAlpha=.06*(1-d/110)*a;cx.strokeStyle='#00e5ff';cx.lineWidth=.35;cx.beginPath();cx.moveTo(p.x,p.y);cx.lineTo(q.x,q.y);cx.stroke();cx.restore();}}});requestAnimationFrame(drawBg);}
window.addEventListener('resize',initBg);initBg();drawBg();
// ═══ STATE ═══
let tok='',un='',ut='',sec='py';
let exp={},edFile=null,edDirty=false,rnTgt='';
let terminals={};let openTermFile=null;
let pollInt,statInt,keyExpInt;
let allFilesCache=null;
let wrapEnabled=false;
let connOk=true;
const AU='""" + ADMIN_USER + r"""';
let userKeyExpires=null;
let themeIdx=0,brightness=100,hueRot=0,fontSize=14;
// ═══ THEMES ═══
const TH=[{n:'Cyan',p:'#00e5ff',s:'#00b4cc',a:'#7c4dff'},{n:'Inferno',p:'#ff4500',s:'#ff8c00',a:'#ffd700'},{n:'Matrix',p:'#00ff41',s:'#00cc33',a:'#88ffaa'},{n:'Neon',p:'#ff00ff',s:'#cc00cc',a:'#ff44ff'},{n:'Gold',p:'#ffd700',s:'#ffaa00',a:'#ffe066'},{n:'Violet',p:'#7c4dff',s:'#651fff',a:'#b388ff'},{n:'Ice',p:'#40c4ff',s:'#0091ea',a:'#80d8ff'},{n:'Solar',p:'#ff6d00',s:'#ff9100',a:'#ffcc02'},{n:'Mint',p:'#69f0ae',s:'#00e676',a:'#ccff90'},{n:'Sakura',p:'#ff80ab',s:'#f50057',a:'#ffd6e4'}];
function buildThemes(){const g=document.getElementById('cGrid');g.innerHTML='';TH.forEach((t,i)=>{const d=document.createElement('div');d.className='cp';d.title=t.n;d.style.background=`linear-gradient(135deg,${t.p},${t.a})`;if(i===themeIdx)d.classList.add('on');d.onclick=()=>{themeIdx=i;applyTh(t);g.querySelectorAll('.cp').forEach(x=>x.classList.remove('on'));d.classList.add('on');};g.appendChild(d);});}
function applyTh(t){const r=document.documentElement.style;r.setProperty('--p',t.p);r.setProperty('--s',t.s);r.setProperty('--a',t.a);toast('Theme: '+t.n,'info');}
function applyB(v){brightness=+v;document.getElementById('sBV').textContent=v+'%';document.getElementById('sB').value=v;document.body.style.filter=`brightness(${v/100}) hue-rotate(${hueRot}deg)`;}
function applyH(v){hueRot=+v;document.getElementById('sHV').textContent=v+'°';document.getElementById('sH').value=v;document.body.style.filter=`brightness(${brightness/100}) hue-rotate(${v}deg)`;}
function applyF(v){fontSize=+v;document.getElementById('sFV').textContent=v+'px';document.getElementById('sF').value=v;document.documentElement.style.fontSize=v+'px';}
// ═══ API ═══
async function api(path,body=null,isUp=false){
  const o={headers:{}};if(tok)o.headers['X-Token']=tok;
  if(body!==null&&!isUp){o.method='POST';o.headers['Content-Type']='application/json';o.body=JSON.stringify(body);}
  else if(isUp){o.method='POST';o.body=body;}else o.method='GET';
  try{
    const r=await fetch(path,o);setConn(true);
    if(r.status===401&&tok){
      // session was killed (kicked) — force logout immediately
      tok='';un='';ut='';
      stopPolling();closeAllTerms();clearInterval(keyExpInt);userKeyExpires=null;
      document.getElementById('keyExpBadge').style.display='none';
      document.getElementById('app').classList.remove('on');
      ['topbar','secBar','fileBar'].forEach(id=>document.getElementById(id).style.display='none');
      document.getElementById('admPanel').classList.remove('on');
      closeEdOverlay();
      const l=document.getElementById('lock');l.style.display='flex';l.style.opacity='1';l.style.pointerEvents='';
      toast('⚡ Session ended — you were kicked','err',4000);
      return{ok:false,error:'Session ended'};
    }
    return await r.json();
  }
  catch(e){setConn(false);return{ok:false,error:String(e)};}
}
function setConn(ok){if(ok===connOk)return;connOk=ok;const d=document.getElementById('connDot');if(d)d.className=ok?'ok':'err';if(!ok)toast('Connection lost…','err');else toast('Reconnected ✓','ok');}
// ═══ LOCK ═══
let ltab='login';
let _admTapCount=0,_admTapTimer=null;
function secretAdminTap(){
  _admTapCount++;
  clearTimeout(_admTapTimer);
  _admTapTimer=setTimeout(()=>{_admTapCount=0;},1200);
  if(_admTapCount>=5){
    _admTapCount=0;
    const btn=document.getElementById('admTabBtn');
    if(btn){btn.style.display='';setTab('admin');toast('Admin mode unlocked 👑','warn',2000);}
  }
}
function setTab(t){ltab=t;document.querySelectorAll('.ltab').forEach((b)=>{b.classList.remove('on');});
  if(t==='login')document.querySelectorAll('.ltab')[0].classList.add('on');
  else if(t==='reg')document.querySelectorAll('.ltab')[1].classList.add('on');
  else if(t==='admin'){const ab=document.getElementById('admTabBtn');if(ab)ab.classList.add('on');}
  document.getElementById('lC').style.display=t==='reg'?'':'none';document.getElementById('lK').style.display=t==='reg'?'':'none';document.getElementById('lBtn').textContent=t==='admin'?'ADMIN LOGIN 👑':t==='reg'?'REGISTER ⚡':'ENTER ⚡';document.getElementById('lBtn').className='lbtn '+(t==='admin'?'fr':'cy');document.getElementById('lErr').textContent='';}

async function doLock(){
  const u=document.getElementById('lU').value.trim(),p=document.getElementById('lP').value;
  const err=document.getElementById('lErr');if(!u||!p){err.textContent='Fill all fields';return;}
  if(ltab==='admin'){const r=await api('/api/login',{username:u,password:p,admin:true});if(r.ok){tok=r.token;un=r.username;ut='admin';enterApp();}else err.textContent=r.error||'Wrong admin credentials';return;}
  if(ltab==='reg'){const c=document.getElementById('lC').value,k=document.getElementById('lK').value.trim().toUpperCase();if(p!==c){err.textContent='Passwords do not match';return;}if(!k){err.textContent='Invite key required';return;}const r=await api('/api/register',{username:u,password:p,key:k});if(r.ok){tok=r.token;un=r.username;ut='user';enterApp();}else err.textContent=r.error||'Registration failed';}
  else{const r=await api('/api/login',{username:u,password:p});if(!r.ok){err.textContent=r.error||'Invalid credentials';return;}tok=r.token;un=r.username;ut=r.type||'user';
    if(r.key_expired){enterApp(true);}else enterApp(false);}
}
document.addEventListener('keydown',e=>{const l=document.getElementById('lock');if(l&&l.style.display!=='none'&&l.style.opacity!=='0'&&e.key==='Enter')doLock();});
function enterApp(keyExpired=false){
  const l=document.getElementById('lock');l.style.opacity='0';l.style.pointerEvents='none';setTimeout(()=>l.style.display='none',650);
  document.getElementById('topbar').style.display='flex';document.getElementById('secBar').style.display='flex';document.getElementById('fileBar').style.display='flex';
  document.getElementById('app').classList.add('on');document.getElementById('tbUser').textContent=un;
  const admBtn=document.getElementById('admBtn');
  if(ut==='admin'){
    admBtn.style.display='';
    document.getElementById('delAccSetting').style.display='none';
  } else {
    admBtn.style.display='none';
    document.getElementById('admPanel').classList.remove('on');
    fetchUserKeyInfo();
  }
  buildThemes();swSec('py');startPolling();toast('Welcome '+un+' ⚡','ok');
  if(ut==='admin')setTimeout(openAdmin,400);
  if(keyExpired&&ut!=='admin'){
    // stop all processes server-side by killing via stop endpoint isn't needed — just show overlay
    showExpiredOverlay();
  }
}
function showExpiredOverlay(){
  document.getElementById('expiredOverlay').classList.add('on');
}
function hideExpiredOverlay(){
  document.getElementById('expiredOverlay').classList.remove('on');
}
function showEnterNewKey(){
  hideExpiredOverlay();
  document.getElementById('newKeyInp').value='';
  document.getElementById('newKeyErr').textContent='';
  om('mNewKey');
  setTimeout(()=>document.getElementById('newKeyInp').focus(),120);
}
async function submitNewKey(){
  const k=document.getElementById('newKeyInp').value.trim().toUpperCase();
  const err=document.getElementById('newKeyErr');
  if(!k){err.textContent='Enter a key';return;}
  const r=await api('/api/update_key',{key:k});
  if(r.ok){
    cm('mNewKey');toast('Key activated! Hosting restored ✓','ok',4000);
    userKeyExpires=null;fetchUserKeyInfo();
  } else {
    err.textContent=r.error||'Invalid key';
  }
}
function expLogout(){hideExpiredOverlay();doLogout();}
function expDeleteAcc(){hideExpiredOverlay();document.getElementById('delAccPw').value='';document.getElementById('delAccErr').textContent='';om('mDelAcc');}
async function confirmDeleteAcc(){
  const pw=document.getElementById('delAccPw').value;
  const err=document.getElementById('delAccErr');
  if(!pw){err.textContent='Enter your password';return;}
  const r=await api('/api/delete_account',{password:pw});
  if(r.ok){cm('mDelAcc');tok='';un='';ut='';stopPolling();closeAllTerms();clearInterval(keyExpInt);document.getElementById('keyExpBadge').style.display='none';document.getElementById('app').classList.remove('on');['topbar','secBar','fileBar'].forEach(id=>document.getElementById(id).style.display='none');document.getElementById('admPanel').classList.remove('on');closeEdOverlay();const l=document.getElementById('lock');l.style.display='flex';l.style.opacity='1';l.style.pointerEvents='';toast('Account deleted','warn',4000);}
  else err.textContent=r.error||'Failed';
}
// Guard openAdmin — only admin can open it
function openAdmin(){if(ut!=='admin'){toast('Access denied','err');return;}document.getElementById('admPanel').classList.add('on');loadAdmin();}
async function doLogout(){
  await api('/api/logout',{});tok='';un='';ut='';_expiredShown=false;
  stopPolling();closeAllTerms();clearInterval(keyExpInt);userKeyExpires=null;
  document.getElementById('keyExpBadge').style.display='none';
  document.getElementById('expiredOverlay').classList.remove('on');
  document.getElementById('suspendedOverlay').classList.remove('on');
  document.getElementById('app').classList.remove('on');
  ['topbar','secBar','fileBar'].forEach(id=>document.getElementById(id).style.display='none');
  document.getElementById('admPanel').classList.remove('on');closeEdOverlay();
  const l=document.getElementById('lock');l.style.display='flex';l.style.opacity='1';l.style.pointerEvents='';
  toast('Logged out','info');
}
// ═══ KEY EXPIRY — USER TOPBAR ═══
async function fetchUserKeyInfo(){
  const r=await api('/api/key_info');if(!r.ok||!r.has_key)return;
  userKeyExpires=r.expires||null;
  updateKeyExpBadge();clearInterval(keyExpInt);keyExpInt=setInterval(updateKeyExpBadge,1000);
}
function fmtCountdown(sec){
  if(sec<=0)return'EXPIRED';
  const d=Math.floor(sec/86400),h=Math.floor((sec%86400)/3600),m=Math.floor((sec%3600)/60),s=sec%60;
  if(d>0)return`${d}d ${h}h ${m}m`;if(h>0)return`${h}h ${m}m ${s}s`;if(m>0)return`${m}m ${s}s`;return`${s}s`;
}
let _expiredShown=false;
function updateKeyExpBadge(){
  const badge=document.getElementById('keyExpBadge'),text=document.getElementById('keyExpText');
  if(!badge)return;
  badge.style.display='flex';
  if(userKeyExpires===null){badge.className='permanent';text.textContent='∞ Perm Key';_expiredShown=false;return;}
  const left=userKeyExpires-Math.floor(Date.now()/1000);
  text.textContent='Key: '+fmtCountdown(left);
  if(left<=0){
    badge.className='expired';
    if(!_expiredShown&&ut!=='admin'){
      _expiredShown=true;
      // kill all running processes for this user
      Object.keys(terminals).forEach(n=>api('/api/stop',{filename:n}));
      showExpiredOverlay();
    }
  }
  else if(left<3600)badge.className='critical';
  else if(left<86400)badge.className='warning';
  else{badge.className='plenty';_expiredShown=false;}
}
async function showKeyInfo(){
  om('mKeyInfo');const r=await api('/api/key_info');const body=document.getElementById('keyInfoBody');
  if(!r.ok||!r.has_key){body.innerHTML='<div style="color:var(--mut);font-family:\'Share Tech Mono\',monospace;font-size:.78rem">No key found.</div>';return;}
  const now=Math.floor(Date.now()/1000),left=r.expires?(r.expires-now):null;
  const exStr=r.expires?`${new Date(r.expires*1000).toLocaleString()} (${left>0?fmtCountdown(left):'EXPIRED'})`:'Never (Permanent)';
  const col=!r.expires?'var(--mut)':left<=0?'var(--bad)':left<3600?'var(--bad)':left<86400?'var(--warn)':'var(--ok)';
  body.innerHTML=`
    <div class="ki-row"><span class="ki-lbl">Key</span><span class="ki-val" style="color:var(--p);letter-spacing:.08em">${esc(r.key||'—')}</span></div>
    <div class="ki-row"><span class="ki-lbl">Label</span><span class="ki-val">${esc(r.label||'—')}</span></div>
    <div class="ki-row"><span class="ki-lbl">Expires</span><span class="ki-val" style="color:${col}">${exStr}</span></div>
    <div class="ki-row"><span class="ki-lbl">Used By</span><span class="ki-val" style="color:var(--ok)">${esc(r.used_by||'—')}</span></div>
    <div class="ki-row"><span class="ki-lbl">Used At</span><span class="ki-val">${esc(r.used_at||'—')}</span></div>`;
}
// ═══ SECTIONS ═══
function swSec(s){sec=s;document.getElementById('tabPy').classList.toggle('on',s==='py');document.getElementById('tabJs').classList.toggle('on',s==='js');document.getElementById('mNewTitle').textContent=s==='py'?'🐍 New Python File':'⚡ New JS File';document.getElementById('nfN').placeholder=s==='py'?'script.py':'app.js';refreshFiles();}
// ═══ FILES ═══
async function refreshFiles(){
  const r=await api('/api/files',{lang:sec});if(!r.ok)return;
  const rPy=await api('/api/files',{lang:'py'}),rJs=await api('/api/files',{lang:'js'});
  document.getElementById('cntPy').textContent=(rPy.files||[]).length;document.getElementById('cntJs').textContent=(rJs.files||[]).length;
  allFilesCache={files:r.files||[],running:r.running_files||{}};
  renderFileList(allFilesCache.files,allFilesCache.running,document.getElementById('fileSearch').value);
}
function filterFiles(q){if(allFilesCache)renderFileList(allFilesCache.files,allFilesCache.running,q);}
function getSorted(files){const s=document.getElementById('sortSel').value;return[...files].sort((a,b)=>s==='size'?b.size-a.size:s==='mtime'?b.mtime-a.mtime:a.name.localeCompare(b.name));}
function fmtUp(s){if(s<60)return s+'s';if(s<3600)return Math.floor(s/60)+'m';return Math.floor(s/3600)+'h'+Math.floor((s%3600)/60)+'m';}
function renderFileList(files,running,q){
  const sorted=getSorted(files);const filtered=q?sorted.filter(f=>f.name.toLowerCase().includes(q.toLowerCase())):sorted;
  if(!filtered.length){document.getElementById('fList').innerHTML=q?`<div class="no-files"><div class="no-files-icon">🔍</div>No match for "${esc(q)}"</div>`:`<div class="no-files"><div class="no-files-icon">${sec==='py'?'🐍':'⚡'}</div>No files yet<br>Tap <strong style="color:var(--p)">Upload</strong> or <strong style="color:var(--p)">＋ New</strong></div>`;return;}
  let h='';
  filtered.forEach(f=>{
    const n=f.name,isR=!!running[n],hasRS=running[n]?.restart||false,rc=running[n]?.restart_count||0,up=running[n]?.uptime||0,expanded=exp[n]||false,ico=fIco(f.ext);
    let sc='idle',st='IDLE';if(isR&&hasRS){sc='restart';st='ACTIVE 24/7';}else if(isR){sc='active';st='ACTIVE';}
    const rcB=isR&&rc>0?`<span class="restart-badge">↻${rc}</span>`:'';
    const upB=isR&&up>0?`<span class="uptime-badge">⏱${fmtUp(up)}</span>`:'';
    h+=`<div class="fcard${isR?' running':''}${hasRS?' restart-on':''}" id="fc_${esc(n)}">
      <div class="fcard-top" onclick="toggleCard('${esc(n)}')">
        <span style="font-size:1.3rem">${ico}</span>
        <div class="fcard-info"><div class="fcard-name">${esc(n)}</div><div class="fcard-meta">${fmtSz(f.size)} · ${f.modified} ${upB}</div></div>
        ${rcB}<div class="fstat ${sc}"><div class="fstat-dot"></div>${st}</div>
        <span class="fcard-chevron${expanded?' op':''}">›</span>
      </div>
      <div class="fcard-ap${expanded?' op':''}" id="fa_${esc(n)}">${buildAP(f,isR,hasRS)}</div>
    </div>`;
  });
  document.getElementById('fList').innerHTML=h;
}
function buildAP(f,isR,hasRS){
  const n=f.name,ext=f.ext,isPy=ext==='.py',isJs=['.js','.ts','.jsx','.mjs','.cjs','.yjs','.svelte','.vue','.esm'].includes(ext),isSh=ext==='.sh';let h='';
  h+=`<div class="ap-hd">▶ Run Controls</div><div class="ap-grid g3">`;
  if(isPy)h+=b('run','🐍 Run Py',`rFile('${esc(n)}',true)`);
  else if(isJs)h+=b('run','⚡ Run Node',`rFile('${esc(n)}',true)`);
  else if(isSh)h+=b('run','🔧 Run Shell',`rFile('${esc(n)}',true)`);
  else h+=b('run','▶ Run',`rFile('${esc(n)}',true)`);
  h+=b('info','↻ Restart',`restartFile('${esc(n)}')`);
  h+=b('stop','■ Stop',`stopFileProc('${esc(n)}')`)+`</div>`;
  h+=`<div class="ap-hd">📝 Edit & Manage</div><div class="ap-grid g4">`;
  h+=b('info','📝 Edit',`openEd('${esc(n)}')`)+b('warn','✏ Rename',`openRen('${esc(n)}')`)+b('gold','⬇ Down',`dlFile('${esc(n)}')`)+b('dng','🗑 Del',`delFile('${esc(n)}')`)+`</div>`;
  h+=`<div class="ap-hd">💻 Terminal</div><div class="ap-grid g2">`;
  h+=b('info','💻 Open Terminal',`openTerm('${esc(n)}')`)+'</div>';
  if(isPy){
    const pkgs=['flask','requests','numpy','pandas','pillow','scipy','matplotlib','fastapi','aiohttp','pygame','pydantic','sqlalchemy','cryptography','httpx','rich','typer','click','websockets','python-dotenv','pytz','playwright','greenlet','selenium','aiofiles','uvicorn','starlette','celery','redis','psycopg2','pymongo'];
    h+=`<div class="ap-hd">📦 pip install</div>`;
    h+=`<div class="pkg-wrap">${pkgs.map(p=>`<button class="pb" onclick="rCmd('pip install ${p}','${esc(n)}')">${p}</button>`).join('')}</div>`;
    h+=`<div class="ir"><input class="ii" id="pip_${esc(n)}" placeholder="pkg or pkg1,pkg2,pkg3…" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="send" inputmode="text" onkeydown="if(event.key==='Enter'){event.preventDefault();event.stopPropagation();pipC('${esc(n)}');return false;}"><button class="ii-btn pu" onmousedown="event.preventDefault()" onclick="pipC('${esc(n)}')">Install</button></div>`;
  }
  if(isJs){
    const pkgs=['express','axios','lodash','dotenv','socket.io','cors','chalk','uuid','mongoose','jsonwebtoken','dayjs','zod','fastify','ws','playwright','puppeteer','cheerio','node-fetch'];
    h+=`<div class="ap-hd">📦 npm install</div>`;
    h+=`<div class="pkg-wrap">${pkgs.map(p=>`<button class="pb" onclick="rCmd('npm install ${p}','${esc(n)}')">${p}</button>`).join('')}</div>`;
    h+=`<div class="ir"><input class="ii" id="npm_${esc(n)}" placeholder="pkg or pkg1 pkg2…" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="send" inputmode="text" onkeydown="if(event.key==='Enter'){event.preventDefault();event.stopPropagation();npmC('${esc(n)}');return false;}"><button class="ii-btn pu" onmousedown="event.preventDefault()" onclick="npmC('${esc(n)}')">Install</button></div>`;
  }
  h+=`<div class="ap-hd">💬 stdin</div><div class="ir"><input class="ii" id="sin_${esc(n)}" placeholder="stdin input…" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="send" inputmode="text" onkeydown="if(event.key==='Enter'){event.preventDefault();sendIn('${esc(n)}');}"><button class="ii-btn cy" onmousedown="event.preventDefault()" onclick="sendIn('${esc(n)}')">Send ⏎</button></div>`;
  h+=`<div class="ap-hd">🔧 System</div><div class="ap-grid g4">`;
  h+=b('info','ls',`rCmd('ls -la','${esc(n)}')`)+b('info','pwd',`rCmd('pwd','${esc(n)}')`);
  if(isPy)h+=b('info','pip list',`rCmd('pip list','${esc(n)}')`);
  if(isJs)h+=b('info','npm ls',`rCmd('npm list --depth=0 2>/dev/null','${esc(n)}')`);
  h+=b('info','df -h',`rCmd('df -h','${esc(n)}')`)+b('info','free',`rCmd('free -h 2>/dev/null||echo N/A','${esc(n)}')`)+b('info','env',`rCmd('env|sort','${esc(n)}')`)+b('info','ps',`rCmd('ps aux 2>/dev/null|head -20','${esc(n)}')`)+`</div>`;
  return h;
}
function b(cls,lbl,fn){return `<button class="ab ${cls}" onclick="${fn}">${lbl}</button>`;}
function fIco(e){return{'.py':'🐍','.js':'⚡','.ts':'⚡','.jsx':'⚛','.mjs':'⚡','.html':'🌐','.css':'🎨','.json':'{}','.sh':'🔧','.md':'📖','.txt':'📄','.rb':'💎','.go':'🐹','.rs':'⚙','.cpp':'⚙','.c':'⚙','.java':'☕'}[e]||'📄';}
function fmtSz(b){if(b<1024)return b+'B';if(b<1048576)return(b/1024).toFixed(1)+'KB';return(b/1048576).toFixed(2)+'MB';}
function toggleCard(n){exp[n]=!exp[n];document.getElementById('fa_'+n)?.classList.toggle('op',exp[n]);document.querySelector(`#fc_${n} .fcard-chevron`)?.classList.toggle('op',exp[n]);}
async function delFile(n){if(!confirm(`Delete "${n}"?`))return;const r=await api('/api/file/delete',{filename:n});if(r.ok){toast('Deleted','warn');delete exp[n];refreshFiles();}else toast(r.error,'err');}
async function dlFile(n){const r=await api('/api/file/read',{filename:n});if(!r.ok)return;const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([r.content],{type:'text/plain'}));a.download=n;a.click();}
function openRen(n){rnTgt=n;document.getElementById('rnN').value=n;om('mRen');setTimeout(()=>document.getElementById('rnN').focus(),120);}
async function doRename(){const nn=document.getElementById('rnN').value.trim();if(!nn||nn===rnTgt){cm('mRen');return;}const r=await api('/api/file/rename',{filename:rnTgt,newname:nn});if(r.ok){toast('Renamed','ok');cm('mRen');refreshFiles();}else toast(r.error,'err');}
function doNewBtn(){document.getElementById('nfN').value='';om('mNew');setTimeout(()=>document.getElementById('nfN').focus(),120);}
async function doNewFile(){
  let name=document.getElementById('nfN').value.trim();if(!name)return;
  if(!name.includes('.')){name+=sec==='py'?'.py':'.js';}
  const ext='.'+name.split('.').pop().toLowerCase();
  if(sec==='py'&&!PY_EXTS.has(ext)){toast('⚠ You are in Python section — please add only .py files','warn',4000);return;}
  if(sec==='js'&&!JS_EXTS.has(ext)){toast('⚠ You are in JS section — please add only .js / .mjs / .ts etc files','warn',4000);return;}
  const tpl={py:`# ${name}\nprint("Hello from ${name}")\n`,js:`// ${name}\nconsole.log("Hello from ${name}");\n`,mjs:`// ${name}\nconsole.log("Hello from ${name}");\n`,ts:`// ${name}\nconsole.log("Hello from ${name}");\n`,sh:`#!/bin/bash\necho "Hello from ${name}"\n`};
  const r=await api('/api/file/save',{filename:name,content:tpl[ext.replace('.','')]||''});
  if(r.ok){toast('Created '+name,'ok');cm('mNew');document.getElementById('nfN').value='';refreshFiles();}else toast(r.error,'err');
}
function doUpload(){document.getElementById('upInp').click();}
async function uploadFiles(files){if(!files||!files.length)return;const fd=new FormData();for(const f of files)fd.append('file',f);const r=await api('/api/file/upload',fd,true);if(r.ok){toast(`Uploaded ${r.saved} file(s)!`,'ok');refreshFiles();}else toast(r.error||'Upload failed','err');document.getElementById('upInp').value='';}
// ═══ EDITOR ═══
async function openEd(n){const r=await api('/api/file/read',{filename:n});if(!r.ok){toast(r.error,'err');return;}edFile=n;edDirty=false;document.getElementById('eoFname').textContent=n;document.getElementById('eoFname').classList.remove('d');document.getElementById('editArea').value=r.content;document.getElementById('editOverlay').classList.add('on');updEdStats();}
function closeEdOverlay(){document.getElementById('editOverlay').classList.remove('on');}
function closeEd(){if(edDirty&&!confirm('Unsaved changes — close anyway?'))return;closeEdOverlay();}
async function saveEd(){if(!edFile)return;const r=await api('/api/file/save',{filename:edFile,content:document.getElementById('editArea').value});if(r.ok){edDirty=false;document.getElementById('eoFname').classList.remove('d');toast('Saved ✓','ok');}else toast(r.error,'err');}
async function runEdFile(){if(!edFile)return;await saveEd();rFile(edFile,false);openTerm(edFile);}
function stopEdFile(){if(!edFile)return;stopFileProc(edFile);}
function markDirty(){if(!edDirty){edDirty=true;document.getElementById('eoFname').classList.add('d');}}
function updEdStats(){const t=document.getElementById('editArea').value;document.getElementById('eoStats').textContent=`${t.split('\n').length}L · ${t.length}C`;}
function edKey(e){const el=e.target;if(e.key==='Tab'){e.preventDefault();const s=el.selectionStart;el.value=el.value.substring(0,s)+'    '+el.value.substring(el.selectionEnd);el.selectionStart=el.selectionEnd=s+4;markDirty();updEdStats();}else if(e.key==='s'&&(e.ctrlKey||e.metaKey)){e.preventDefault();saveEd();}else if(e.key==='Enter'&&(e.ctrlKey||e.metaKey)){e.preventDefault();runEdFile();}else if(e.key==='Escape')closeEd();}
function toggleWrap(){wrapEnabled=!wrapEnabled;document.getElementById('editArea').style.whiteSpace=wrapEnabled?'pre-wrap':'pre';document.getElementById('wrapBtn').classList.toggle('on',wrapEnabled);}
// ═══ TERMINALS ═══
function termId(n){return 'term_'+btoa(encodeURIComponent(n)).replace(/[^a-z0-9]/gi,'');}
function ensureTerm(n){
  const id=termId(n);if(document.getElementById(id))return;
  const div=document.createElement('div');div.className='termOverlay';div.id=id;
  div.innerHTML=`<div class="to-hdr">
    <button class="to-back" onclick="closeTerm('${esc(n)}')">← Back</button>
    <span class="to-title">💻 TERM</span><span class="to-file">${esc(n)}</span>
    <div style="flex:1"></div>
    <span class="to-uptime" id="${id}_up" style="display:none">⏱ 0s</span>
    <span class="to-pid" id="${id}_pid">idle</span>
    <button class="ab stop" onclick="stopFileProc('${esc(n)}')" style="padding:5px 9px;font-size:.56rem;margin-left:6px">■ Kill</button>
    <button class="ab info" onclick="clearTerm('${esc(n)}')" style="padding:5px 9px;font-size:.56rem;margin-left:4px">🗑</button>
  </div>
  <div class="to-tools">
    <button class="tt-btn" onclick="termScrollBot('${esc(n)}')">⬇ Bot</button>
    <button class="tt-btn on" id="${id}_as" onclick="termTogAS('${esc(n)}')">📌 AutoScroll</button>
    <button class="tt-btn" id="${id}_lt" onclick="termTogLight('${esc(n)}')">☀ Light</button>
    <div class="tt-sep"></div>
    <div class="tt-fontwrap">Sz<input type="range" min="9" max="18" value="13" oninput="document.getElementById('${id}_out').style.fontSize=this.value+'px'"></div>
  </div>
  <div class="to-out" id="${id}_out"></div>
  <div class="to-inp-row">
    <span class="to-prompt">▶</span>
    <input id="${id}_inp" class="termInput" type="text" placeholder="command or stdin…"
      onkeydown="termKey(event,'${esc(n)}')"
      autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" enterkeyhint="send">
    <button class="to-send" onmousedown="event.preventDefault()" onclick="termSend('${esc(n)}')">⏎</button>
  </div>`;
  document.getElementById('termContainer').appendChild(div);
  if(!terminals[n])terminals[n]={lines:[],hist:[],hi:-1,autoScroll:true,light:false};
}
function openTerm(n){ensureTerm(n);openTermFile=n;document.getElementById(termId(n)).classList.add('on');document.getElementById(termId(n)+'_inp')?.focus();}
function closeTerm(n){document.getElementById(termId(n))?.classList.remove('on');openTermFile=null;}
function closeAllTerms(){document.querySelectorAll('.termOverlay').forEach(t=>t.classList.remove('on'));openTermFile=null;}
function clearTerm(n){const o=document.getElementById(termId(n)+'_out');if(o){o.innerHTML='';addTLine(n,'=== cleared ===','ts');}if(terminals[n])terminals[n].lines=[];}
function termScrollBot(n){const o=document.getElementById(termId(n)+'_out');if(o)o.scrollTop=o.scrollHeight;}
function termTogAS(n){if(!terminals[n])terminals[n]={lines:[],hist:[],hi:-1,autoScroll:true,light:false};terminals[n].autoScroll=!terminals[n].autoScroll;document.getElementById(termId(n)+'_as')?.classList.toggle('on',terminals[n].autoScroll);}
function termTogLight(n){const id=termId(n);const o=document.getElementById(id+'_out');if(!o)return;if(!terminals[n])terminals[n]={lines:[],hist:[],hi:-1,autoScroll:true,light:false};terminals[n].light=!terminals[n].light;o.classList.toggle('light',terminals[n].light);document.getElementById(id+'_lt')?.classList.toggle('on',terminals[n].light);}
function addTLine(n,text,cls){
  if(!terminals[n])terminals[n]={lines:[],hist:[],hi:-1,autoScroll:true,light:false};
  terminals[n].lines.push({text,cls});
  const o=document.getElementById(termId(n)+'_out');if(!o)return;
  const d=document.createElement('div');d.className='tl '+cls;d.textContent=text;o.appendChild(d);
  while(o.children.length>1200)o.removeChild(o.firstChild);
  if(terminals[n].autoScroll)o.scrollTop=o.scrollHeight;
}
function tOut(n,t){addTLine(n,t,'tc');}function tErr(n,t){addTLine(n,t,'te');}function tSys(n,t){addTLine(n,t,'ts');}
function termKey(e,n){
  if(e.key==='Enter'){e.preventDefault();termSend(n);}
  else if(e.key==='ArrowUp'){if(!terminals[n])return;terminals[n].hi=Math.min(terminals[n].hi+1,terminals[n].hist.length-1);const v=terminals[n].hist[terminals[n].hi];if(v!=null)document.getElementById(termId(n)+'_inp').value=v;e.preventDefault();}
  else if(e.key==='ArrowDown'){if(!terminals[n])return;terminals[n].hi=Math.max(terminals[n].hi-1,-1);document.getElementById(termId(n)+'_inp').value=terminals[n].hi>=0?terminals[n].hist[terminals[n].hi]:'';e.preventDefault();}
  else if(e.key==='Escape')closeTerm(n);
  else if(e.key==='l'&&e.ctrlKey){e.preventDefault();clearTerm(n);}
}
async function termSend(n){
  const el=document.getElementById(termId(n)+'_inp');if(!el)return;
  const txt=el.value;if(!txt.trim())return;
  if(!terminals[n])terminals[n]={lines:[],hist:[],hi:-1,autoScroll:true,light:false};
  terminals[n].hist.unshift(txt);terminals[n].hi=-1;el.value='';
  el.focus(); // keep keyboard open
  tOut(n,'> '+txt); // always show input immediately
  const r=await api('/api/input',{filename:n,text:txt});
  if(!r.ok){tSys(n,'$ [cmd] '+txt);await api('/api/run',{filename:n,command:txt,auto_restart:false});tSys(n,'[cmd sent]');}
}
function sendIn(n){const el=document.getElementById('sin_'+n);if(!el)return;const txt=el.value.trim();if(!txt)return;el.value='';el.focus();api('/api/input',{filename:n,text:txt}).then(r=>{if(r.ok){tOut(n,'> '+txt);toast('Sent ✓','info',1200);}else tErr(n,'Not running');});openTerm(n);}
// BATCH pip/npm — comma-separated → install all
function pipC(n){const el=document.getElementById('pip_'+n);if(!el||!el.value.trim())return;const pkgs=el.value.trim().replace(/,/g,' ').replace(/\s+/g,' ');el.value='';el.focus();rCmd('pip install '+pkgs,n);}
function npmC(n){const el=document.getElementById('npm_'+n);if(!el||!el.value.trim())return;const pkgs=el.value.trim().replace(/,/g,' ').replace(/\s+/g,' ');el.value='';el.focus();rCmd('npm install '+pkgs,n);}
// ═══ PROCESS ═══
async function rFile(n,ar){openTerm(n);const r=await api('/api/run',{filename:n,auto_restart:true});if(r.ok){tSys(n,`$ [running ${n} 24/7 pid:${r.pid}]`);toast('Running: '+n,'ok');refreshFiles();}else{tErr(n,'Error: '+r.error);toast(r.error,'err');}}
async function restartFile(n){openTerm(n);tSys(n,'[↻ Restarting '+n+'…]');await api('/api/stop',{filename:n});setTimeout(async()=>{const r=await api('/api/run',{filename:n,auto_restart:true});if(r.ok){tSys(n,`[↻ Restarted pid:${r.pid}]`);toast('Restarted: '+n,'ok');refreshFiles();}else{tErr(n,'Restart failed: '+r.error);}},600);}
async function rCmd(cmd,n){openTerm(n);const r=await api('/api/run',{filename:n,command:cmd,auto_restart:false});if(r.ok){tSys(n,'$ '+cmd);}else tErr(n,'Failed: '+r.error);}
async function stopFileProc(n){const r=await api('/api/stop',{filename:n});if(r.ok){tSys(n,'[process killed]');toast('Stopped','warn');refreshFiles();}}
async function restartFile(n){tSys(n,'[restarting…]');await api('/api/stop',{filename:n});await new Promise(res=>setTimeout(res,400));const r=await api('/api/run',{filename:n,auto_restart:false});if(r.ok){tSys(n,`[restarted pid:${r.pid}]`);toast('Restarted: '+n,'ok');refreshFiles();}else{tErr(n,'Restart failed: '+r.error);toast(r.error,'err');}}
// Upload with file type disclaimer
const PY_EXTS=new Set(['.py']);
const JS_EXTS=new Set(['.js','.ts','.jsx','.mjs','.cjs','.yjs','.svelte','.vue','.esm']);
async function uploadFiles(files){
  if(!files||!files.length)return;
  const badFiles=[];
  for(const f of files){
    const ext='.'+f.name.split('.').pop().toLowerCase();
    if(sec==='py'&&!PY_EXTS.has(ext)){badFiles.push(f.name);}
    else if(sec==='js'&&!JS_EXTS.has(ext)){badFiles.push(f.name);}
  }
  if(badFiles.length){
    const allowed=sec==='py'?'.py only':'.js / .ts / .jsx / .mjs / .cjs / .yjs etc';
    toast(`⚠ Wrong file type! In ${sec.toUpperCase()} section add ${allowed}. Rejected: ${badFiles.join(', ')}`,'warn',5000);
    document.getElementById('upInp').value='';return;
  }
  const fd=new FormData();for(const f of files)fd.append('file',f);
  const r=await api('/api/file/upload',fd,true);if(r.ok){toast(`Uploaded ${r.saved} file(s)!`,'ok');refreshFiles();}else toast(r.error||'Upload failed','err');document.getElementById('upInp').value='';
}
// ═══ POLLING ═══
function startPolling(){pollInt=setInterval(doPoll,400);statInt=setInterval(()=>refreshFiles(),3000);}
function stopPolling(){clearInterval(pollInt);clearInterval(statInt);}
async function doPoll(){
  for(const n of Object.keys(terminals)){
    const r=await api('/api/output',{filename:n});if(!r.ok)continue;
    (r.lines||[]).forEach(l=>l.startsWith('[ERR]')?tErr(n,l.replace('[ERR] ','')):tOut(n,l));
    const id=termId(n);
    const pid=document.getElementById(id+'_pid'),upt=document.getElementById(id+'_up');
    if(pid)pid.textContent=r.pid?'pid:'+r.pid:'idle';
    if(upt){if(r.uptime&&r.uptime>0){upt.style.display='';upt.textContent='⏱ '+fmtUp(r.uptime);}else upt.style.display='none';}
  }
}
// ═══ ADMIN ═══
function closeAdmin(){document.getElementById('admPanel').classList.remove('on');}
let _kcdData=[],_kcdInt=null;
async function loadAdmin(){
  const r=await api('/api/admin/stats');if(!r.ok){toast('Admin error: '+r.error,'err');return;}
  document.getElementById('admStats').innerHTML=`
    <div class="a-s"><div class="a-sv">${r.total_users}</div><div class="a-sl">Users</div></div>
    <div class="a-s"><div class="a-sv" style="color:var(--ok)">${r.active_sessions}</div><div class="a-sl">Sessions</div></div>
    <div class="a-s"><div class="a-sv" style="color:var(--warn)">${r.running_procs}</div><div class="a-sl">Running</div></div>
    <div class="a-s"><div class="a-sv" style="color:var(--p)">${r.total_files}</div><div class="a-sl">Files</div></div>
    <div class="a-s"><div class="a-sv" style="color:var(--gold);font-size:1rem">${r.total_size}</div><div class="a-sl">Storage</div></div>
    <div class="a-s"><div class="a-sv" style="color:var(--ok);font-size:1rem">${r.uptime}</div><div class="a-sl">Uptime</div></div>
    <div class="a-s"><div class="a-sv" style="color:var(--a);font-size:.85rem">${r.platform||'?'}</div><div class="a-sl">OS</div></div>
    <div class="a-s"><div class="a-sv" style="color:var(--mut);font-size:.85rem">${r.python||'?'}</div><div class="a-sl">Python</div></div>`;
  if(r.resources){const res=r.resources;document.getElementById('resMonitor').innerHTML=`
    <div class="res-row"><span class="res-lbl">RAM</span><div class="res-bar"><div class="res-fill ram" style="width:${res.ram_pct||0}%"></div></div><span class="res-val">${res.ram_used_mb||0}/${res.ram_total_mb||0}MB</span></div>
    <div class="res-row"><span class="res-lbl">DISK</span><div class="res-bar"><div class="res-fill disk" style="width:${res.disk_pct||0}%"></div></div><span class="res-val">${res.disk_used||'?'}/${res.disk_total||'?'}</span></div>`;}
  renderKeys(r.keys||[]);
  const online=new Set((r.sessions||[]).map(s=>s.username));
  document.getElementById('usrBody').innerHTML=(r.users||[]).map(u=>`<tr>
    <td style="color:${u.suspended?'var(--warn)':'var(--p)'}"><span class="odot ${online.has(u.username)?'on':'off'}"></span>${esc(u.username)}</td>
    <td><div style="display:flex;flex-wrap:wrap;gap:2px;max-width:180px">${(u.files||[]).map(f=>`<span class="file-chip" onclick="admViewCode('${esc(u.username)}','${esc(f.name)}')" title="Click to view code">${fIco(f.ext)} ${esc(f.name)}</span>`).join('')||'<span style="color:var(--mut)">—</span>'}</div></td>
    <td style="color:var(--a)">${u.total_size}</td><td style="color:var(--mut)">${u.joined}</td>
    <td>${u.suspended?`<span style="color:var(--warn);font-family:'Orbitron',monospace;font-size:.5rem">SUSPENDED</span>`:`<span style="color:var(--ok);font-family:'Orbitron',monospace;font-size:.5rem">ACTIVE</span>`}</td>
    <td style="white-space:nowrap">${u.username!==AU?`
      <button class="kick-btn" onclick="admKick('${esc(u.username)}','kick')" title="Kick (end sessions)">⚡ Kick</button>
      ${u.suspended
        ?`<button class="unsusp-btn" onclick="admKick('${esc(u.username)}','unsuspend')" title="Unsuspend">✓ Unban</button>`
        :`<button class="susp-btn" onclick="openSuspendModal('${esc(u.username)}')" title="Suspend">🚫 Suspend</button>`}
      <button class="del-acc-btn" onclick="admKick('${esc(u.username)}','delete')" title="Delete account permanently">🗑 Delete</button>
    `:'—'}</td>
  </tr>`).join('');
  document.getElementById('sessBody').innerHTML=(r.sessions||[]).map(s=>`<tr>
    <td style="color:var(--ok)">${esc(s.username)}</td>
    <td><span style="color:${s.type==='admin'?'var(--fire)':'var(--p)'}">${s.type}</span></td>
    <td style="color:var(--mut)">${s.since}</td>
    <td style="color:${s.process?'var(--ok)':'var(--mut)'}">${s.process||'idle'}</td>
  </tr>`).join('');
}
function renderKeys(keys){
  document.getElementById('kCnt').textContent=keys.length+' keys';
  if(!keys.length){document.getElementById('keyList').innerHTML=`<div style="padding:14px;text-align:center;font-family:'Share Tech Mono',monospace;font-size:.74rem;color:var(--mut)">No keys — generate one above</div>`;return;}
  document.getElementById('keyList').innerHTML=keys.map(k=>{
    let sc='ks-ok',st='Available';
    if(k.used){sc='ks-used';st='Used'+(k.used_by?' → '+esc(k.used_by):'');}
    else if(k.expired){sc='ks-exp';st='Expired';}
    const cdId='kcd_'+k.key.replace(/[^a-z0-9]/gi,'_');
    return `<div class="key-row">
      <span class="key-code" onclick="copyKey('${esc(k.key)}')" title="Tap to copy">${esc(k.key)}</span>
      <span class="${sc}">${st}</span>
      <span class="key-meta">${k.label?'· '+esc(k.label):''}</span>
      <span class="kcd perm" id="${cdId}">…</span>
      <button class="del-k" onclick="delKey('${esc(k.key)}')">🗑</button>
    </div>`;
  }).join('');
  // start live countdowns for admin panel keys
  _kcdData=keys;clearInterval(_kcdInt);_tickKcd();_kcdInt=setInterval(_tickKcd,1000);
}
function _tickKcd(){
  const now=Math.floor(Date.now()/1000);
  _kcdData.forEach(k=>{
    const id='kcd_'+k.key.replace(/[^a-z0-9]/gi,'_'),el=document.getElementById(id);if(!el)return;
    if(k.used){el.textContent='Used';el.className='kcd used';return;}
    if(!k.expires_ts){el.textContent='∞ Perm';el.className='kcd perm';return;}
    const left=k.expires_ts-now;
    el.textContent=fmtCountdown(left);
    if(left<=0)el.className='kcd critical';
    else if(left<3600)el.className='kcd critical';
    else if(left<86400)el.className='kcd warning';
    else el.className='kcd plenty';
  });
}
async function genKey(){const dur=document.getElementById('kDur').value,label=document.getElementById('kLbl').value.trim();const r=await api('/api/admin/gen_key',{duration_hours:dur==='0'?null:+dur,label});if(r.ok){toast('Key: '+r.key,'ok',5000);document.getElementById('kLbl').value='';loadAdmin();}else toast(r.error,'err');}
async function delKey(k){const r=await api('/api/admin/del_key',{key:k});if(r.ok){toast('Deleted','warn');loadAdmin();}else toast(r.error,'err');}
function copyKey(k){try{navigator.clipboard.writeText(k).then(()=>toast('Copied: '+k,'info',2000));}catch{const el=document.createElement('textarea');el.value=k;document.body.appendChild(el);el.select();document.execCommand('copy');el.remove();toast('Copied!','info',2000);}}
function copyAllKeys(){const codes=document.querySelectorAll('.key-code');const all=[...codes].map(c=>c.textContent).join('\n');if(!all){toast('No keys','warn');return;}try{navigator.clipboard.writeText(all).then(()=>toast('Copied '+codes.length+' keys','ok'));}catch{toast('Copy failed','err');}}
async function admKick(u,action='kick'){
  const labels={'kick':'Kick (end sessions)','delete':'PERMANENTLY DELETE account and all files','suspend':'Unsuspend'};
  const label=action==='delete'?`Permanently DELETE account "${u}" and all files?`:action==='unsuspend'?`Unsuspend "${u}"?`:`Kick "${u}" (end sessions)?`;
  if(!confirm(label))return;
  const r=await api('/api/admin/kick',{username:u,action});
  if(r.ok){toast(`${action}: ${u}`,'warn');loadAdmin();}else toast(r.error,'err');
}
function openSuspendModal(u){
  document.getElementById('suspTargetUser').value=u;
  document.getElementById('suspReasonInp').value='';
  om('mSuspend');
  setTimeout(()=>document.getElementById('suspReasonInp').focus(),120);
}
async function confirmSuspend(){
  const u=document.getElementById('suspTargetUser').value;
  const reason=document.getElementById('suspReasonInp').value.trim()||'Suspended by admin';
  const r=await api('/api/admin/kick',{username:u,action:'suspend',reason});
  if(r.ok){cm('mSuspend');toast('Suspended: '+u,'warn');loadAdmin();}else toast(r.error,'err');
}
async function admViewCode(username,filename){
  const r=await api('/api/admin/view_code',{username,filename});
  if(!r.ok){toast(r.error,'err');return;}
  document.getElementById('codeViewLabel').textContent=username+' / '+filename;
  document.getElementById('codeViewArea').value=r.content;
  om('mCodeView');
}
async function admKickAll(){if(!confirm('Kick ALL non-admin users?'))return;const r=await api('/api/admin/kick_all');if(r.ok){toast(`Kicked ${r.kicked} users`,'warn');loadAdmin();}else toast(r.error||'Failed','err');}
async function chPw(){const o=document.getElementById('spO').value,n=document.getElementById('spN').value;if(!o||!n){toast('Fill both fields','warn');return;}const r=await api('/api/change_password',{old_password:o,new_password:n});if(r.ok){toast('Password updated!','ok');document.getElementById('spO').value='';document.getElementById('spN').value='';}else toast(r.error,'err');}
// ═══ UTILS ═══
function om(id){document.getElementById(id).classList.add('on');}function cm(id){document.getElementById(id).classList.remove('on');}
document.querySelectorAll('.mov').forEach(ov=>ov.addEventListener('click',e=>{if(e.target===ov)ov.classList.remove('on');}));
function toast(msg,type='info',dur=3000){const c=document.getElementById('toasts'),t=document.createElement('div');t.className='toast '+type;t.textContent=msg;c.appendChild(t);setTimeout(()=>{t.style.animation='tsout .22s forwards';setTimeout(()=>t.remove(),220);},dur);}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
window.addEventListener('DOMContentLoaded',()=>buildThemes());
</script>
</body>
</html>"""



class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def js(self, data, code=200):
        body=json.dumps(data).encode()
        self.send_response(code);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(body)));self.send_header("Access-Control-Allow-Origin","*");self.end_headers();self.wfile.write(body)
    def t(self): return self.headers.get("X-Token","")
    def s(self): return get_session(self.t())
    def do_OPTIONS(self):
        self.send_response(200);self.send_header("Access-Control-Allow-Origin","*");self.send_header("Access-Control-Allow-Headers","Content-Type,X-Token");self.send_header("Access-Control-Allow-Methods","GET,POST,OPTIONS");self.end_headers()
    def do_GET(self):
        if self.path.split("?")[0] in ("/","/index.html"):
            b=HTML.encode();self.send_response(200);self.send_header("Content-Type","text/html;charset=utf-8");self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b);return
        self.route()
    def do_POST(self): self.route()
    def body(self):
        n=int(self.headers.get("Content-Length","0") or 0)
        if n>MAX_UPLOAD: raise ValueError("Upload too large")
        return self.rfile.read(n) if n>0 else b""
    def jb(self):
        try: return json.loads(self.body())
        except Exception: return {}
    def route(self):
        p=self.path.split("?")[0]; tok=self.t(); sess=self.s()
        if p=="/api/register": return self.r_register()
        if p=="/api/login":    return self.r_login()
        if p=="/api/check":    return self.js({"ok":True,"username":sess["username"],"type":sess.get("type","user")} if sess else {"ok":False})
        if not sess: return self.js({"ok":False,"error":"Not authenticated"},401)
        u=sess["username"]
        R={
            "/api/logout":         lambda:(kill_proc(tok),sessions.pop(tok,None),self.js({"ok":True})),
            "/api/files":          lambda:self.r_files(tok,u),
            "/api/file/read":      lambda:self.r_read(u),
            "/api/file/save":      lambda:self.r_save(u),
            "/api/file/delete":    lambda:self.r_delete(u),
            "/api/file/rename":    lambda:self.r_rename(u),
            "/api/file/upload":    lambda:self.r_upload(u),
            "/api/run":            lambda:self.r_run(tok,u),
            "/api/stop":           lambda:self.r_stop(tok,u),
            "/api/input":          lambda:self.r_input(tok,u),
            "/api/output":         lambda:self.r_output(tok,u),
            "/api/status":         lambda:self.r_status(tok,u),
            "/api/change_password":lambda:self.r_chpw(u),
            "/api/key_info":       lambda:self.r_key_info(u),
            "/api/delete_account": lambda:self.r_delete_account(u,tok),
            "/api/update_key":     lambda:self.r_update_key(u),
            "/api/admin/stats":    lambda:self.r_adm_stats(u),
            "/api/admin/gen_key":  lambda:self.r_gen_key(u),
            "/api/admin/del_key":  lambda:self.r_del_key(u),
            "/api/admin/kick":     lambda:self.r_kick(u),
            "/api/admin/kick_all": lambda:self.r_kick_all(u),
            "/api/admin/view_code":lambda:self.r_adm_view_code(u),
        }
        fn=R.get(p)
        if fn: fn()
        else: self.js({"ok":False,"error":"Not found"},404)

    def r_delete_account(self,u,tok):
        if u==ADMIN_USER: return self.js({"ok":False,"error":"Cannot delete admin account"})
        d=self.jb(); pw=d.get("password","")
        users=load_users()
        if not verify_pw(pw,users.get(u,{}).get("password","")): return self.js({"ok":False,"error":"Wrong password"})
        delete_account(u)
        self.js({"ok":True})

    def r_update_key(self,u):
        d=self.jb(); k=d.get("key","").strip().upper()
        if not k: return self.js({"ok":False,"error":"Key required"})
        valid,info=validate_key(k)
        if not valid: return self.js({"ok":False,"error":info})
        consume_key(k,u)
        with data_lock:
            users=load_users()
            if u in users: users[u]["invite_key"]=k; save_users(users)
        self.js({"ok":True})

    def r_register(self):
        d=self.jb(); u=d.get("username","").strip().lower(); p=d.get("password",""); k=d.get("key","").strip().upper()
        if not u or not p: return self.js({"ok":False,"error":"Username and password required"})
        if not k: return self.js({"ok":False,"error":"Invite key required"})
        if len(u)<3 or len(u)>30: return self.js({"ok":False,"error":"Username: 3–30 chars"})
        if not all(c.isalnum() or c in "_-" for c in u): return self.js({"ok":False,"error":"Username: letters/numbers/_ only"})
        if u==ADMIN_USER: return self.js({"ok":False,"error":"Username reserved"})
        valid,info=validate_key(k)
        if not valid: return self.js({"ok":False,"error":info})
        with data_lock:
            users=load_users()
            if u in users: return self.js({"ok":False,"error":"Username already taken"})
            users[u]={"password":hash_pw(p),"created":datetime.now().strftime("%Y-%m-%d"),"type":"user","invite_key":k}
            save_users(users)
        consume_key(k,u); user_dir(u); t=new_session(u,"user")
        log.info(f"Register: {u}")
        self.js({"ok":True,"token":t,"username":u,"type":"user"})

    def r_login(self):
        d=self.jb(); u=d.get("username","").strip().lower(); p=d.get("password","")
        if d.get("admin") or u==ADMIN_USER:
            if u==ADMIN_USER and p==ADMIN_PW:
                t=new_session(ADMIN_USER,"admin"); return self.js({"ok":True,"token":t,"username":u,"type":"admin"})
            return self.js({"ok":False,"error":"Invalid admin credentials"})
        users=load_users(); stored_pw=users.get(u,{}).get("password","")
        if not stored_pw or not verify_pw(p,stored_pw): return self.js({"ok":False,"error":"Invalid username or password"})
        # check suspension
        susp,reason=is_suspended(u)
        if susp: return self.js({"ok":False,"error":f"Account suspended: {reason}"})
        # upgrade hash if needed
        if ":" not in stored_pw:
            with data_lock:
                users2=load_users(); users2[u]["password"]=hash_pw(p); save_users(users2)
        # check key expiry — stop all processes if expired
        ki=get_user_key_info(u)
        key_expired=False
        if ki and ki.get("expires") and time.time()>ki["expires"]: key_expired=True
        t=new_session(u,"user")
        self.js({"ok":True,"token":t,"username":u,"type":users[u].get("type","user"),"key_expired":key_expired})

    def r_chpw(self,u):
        d=self.jb(); o=d.get("old_password",""); n=d.get("new_password","")
        if not o or not n: return self.js({"ok":False,"error":"Fill both fields"})
        if u==ADMIN_USER: return self.js({"ok":False,"error":"Cannot change admin password here"})
        with data_lock:
            users=load_users()
            if not verify_pw(o,users.get(u,{}).get("password","")): return self.js({"ok":False,"error":"Wrong current password"})
            users[u]["password"]=hash_pw(n); save_users(users)
        self.js({"ok":True})

    def r_key_info(self,u):
        info=get_user_key_info(u)
        if not info: return self.js({"ok":True,"has_key":False})
        self.js({"ok":True,"has_key":True,"key":info.get("key",""),
                 "expires":info.get("expires"),"label":info.get("label",""),
                 "used":info.get("used",False),"used_by":info.get("used_by"),"used_at":info.get("used_at")})

    def r_files(self,tok,u):
        d=self.jb(); lng=d.get("lang",None); files=list_files(u,lng)
        rf=all_running_files(); running={}
        for fn,stok in rf.items():
            with proc_lock: info=processes.get(stok,{})
            if info.get("file")==fn:
                up=int(time.time()-info.get("started_at",time.time())) if info.get("proc") and info["proc"].poll() is None else 0
                running[fn]={"restart":info.get("restart",False),"restart_count":info.get("restart_count",0),
                             "pid":info["proc"].pid if info.get("proc") and info["proc"].poll() is None else None,"uptime":up}
        self.js({"ok":True,"files":files,"running_files":running})

    def r_read(self,u):
        d=self.jb(); fn=d.get("filename",""); fp=safe_path(u,fn)
        if not fp or not fp.exists(): return self.js({"ok":False,"error":"File not found"})
        try: self.js({"ok":True,"content":fp.read_text(errors="replace")})
        except Exception as e: self.js({"ok":False,"error":str(e)})

    def r_save(self,u):
        d=self.jb(); fn=d.get("filename",""); ct=d.get("content","")
        if not fn: return self.js({"ok":False,"error":"No filename"})
        fp=safe_path(u,fn)
        if not fp: return self.js({"ok":False,"error":"Invalid path"})
        try: fp.write_text(ct); self.js({"ok":True})
        except Exception as e: self.js({"ok":False,"error":str(e)})

    def r_delete(self,u):
        d=self.jb(); fn=d.get("filename",""); fp=safe_path(u,fn)
        if not fp or not fp.exists(): return self.js({"ok":False,"error":"Not found"})
        fp.unlink(); self.js({"ok":True})

    def r_rename(self,u):
        d=self.jb(); fn=d.get("filename",""); nn=d.get("newname","").strip()
        fp=safe_path(u,fn); np=safe_path(u,nn)
        if not fp or not fp.exists(): return self.js({"ok":False,"error":"Not found"})
        if not np: return self.js({"ok":False,"error":"Invalid name"})
        if np.exists(): return self.js({"ok":False,"error":"Name already exists"})
        fp.rename(np); self.js({"ok":True})

    def r_upload(self,u):
        ct_hdr=self.headers.get("Content-Type","")
        if "multipart/form-data" not in ct_hdr: return self.js({"ok":False,"error":"Expected multipart/form-data"})
        boundary=None
        for part in ct_hdr.split(";"):
            part=part.strip()
            if part.lower().startswith("boundary="): boundary=part.split("=",1)[1].strip().encode(); break
        if not boundary: return self.js({"ok":False,"error":"No boundary"})
        try: raw=self.body()
        except ValueError: return self.js({"ok":False,"error":"File too large (max 50MB)"})
        delimiter=b"--"+boundary; parts=raw.split(delimiter); saved=0
        for chunk in parts[1:]:
            if chunk in (b"",b"--",b"--\r\n",b"\r\n--\r\n"): continue
            if chunk.startswith(b"--"): continue
            sep=chunk.find(b"\r\n\r\n")
            if sep<0:
                sep=chunk.find(b"\n\n")
                if sep<0: continue
                hdr_raw=chunk[:sep].decode("utf-8",errors="replace"); data=chunk[sep+2:]
            else:
                hdr_raw=chunk[:sep].decode("utf-8",errors="replace"); data=chunk[sep+4:]
            if data.endswith(b"\r\n"): data=data[:-2]
            if data.endswith(b"\n"):   data=data[:-1]
            fn=None
            for line in hdr_raw.splitlines():
                if "Content-Disposition" in line and "filename" in line:
                    for seg in line.split(";"):
                        seg=seg.strip()
                        if seg.lower().startswith("filename="):
                            fn=seg.split("=",1)[1].strip().strip('"').strip("'")
                            if fn.upper().startswith("UTF-8''"): from urllib.parse import unquote; fn=unquote(fn[7:])
                            break
                if fn: break
            if fn:
                fp=safe_path(u,fn)
                if fp:
                    try: fp.write_bytes(data); saved+=1
                    except Exception as e: log.warning(f"Upload write {fn}: {e}")
        if saved: self.js({"ok":True,"saved":saved})
        else:     self.js({"ok":False,"error":"No valid files in upload"})

    def _get_file_tok(self,u,fn):
        for t,s in list(sessions.items()):
            if s.get("username")==u and s.get("file")==fn: return t
        t=secrets.token_hex(32); sessions[t]={"username":u,"created":time.time(),"type":"file","file":fn}; return t

    def r_run(self,session_tok,u):
        d=self.jb(); fn=d.get("filename","").strip(); ar=bool(d.get("auto_restart",False)); cmd=d.get("command","").strip()
        if cmd and not fn:
            ok,result=run_cmd(session_tok,cmd,user_dir(u))
            if ok: return self.js({"ok":True,"pid":result})
            return self.js({"ok":False,"error":str(result)})
        if not fn: return self.js({"ok":False,"error":"No filename"})
        fp=safe_path(u,fn)
        if not fp or not fp.exists(): return self.js({"ok":False,"error":"File not found"})
        file_tok=self._get_file_tok(u,fn)
        ok,result=run_cmd(file_tok,cmd,user_dir(u)) if cmd else run_file(file_tok,fn,user_dir(u),ar)
        if ok: self.js({"ok":True,"pid":result})
        else:  self.js({"ok":False,"error":str(result)})

    def r_stop(self,session_tok,u):
        d=self.jb(); fn=d.get("filename","").strip()
        kill_proc(self._get_file_tok(u,fn) if fn else session_tok); self.js({"ok":True})

    def r_input(self,session_tok,u):
        d=self.jb(); fn=d.get("filename","").strip(); txt=d.get("text","")
        file_tok=self._get_file_tok(u,fn) if fn else session_tok
        ok=stdin_send(file_tok,txt)
        self.js({"ok":ok,"error":"" if ok else "No running process"})

    def r_output(self,session_tok,u):
        d=self.jb(); fn=d.get("filename","").strip()
        file_tok=self._get_file_tok(u,fn) if fn else session_tok
        lines=poll_out(file_tok); _,pid,restart,rc,uptime=proc_stat(file_tok)
        self.js({"ok":True,"lines":lines,"pid":pid,"restart":restart,"restart_count":rc,"uptime":uptime})

    def r_status(self,session_tok,u):
        d=self.jb(); fn=d.get("filename","").strip()
        tok=self._get_file_tok(u,fn) if fn else session_tok
        status,pid,restart,rc,uptime=proc_stat(tok)
        self.js({"ok":True,"status":status,"pid":pid,"restart":restart,"restart_count":rc,"uptime":uptime})

    def _adm(self,u): return u==ADMIN_USER

    def r_adm_stats(self,u):
        if not self._adm(u): return self.js({"ok":False,"error":"Unauthorized"})
        users=load_users(); ulist=[]; tf=0; ts=0
        for uname,info in users.items():
            ud=user_dir(uname); files=[]
            try:
                for f in sorted(ud.iterdir()):
                    if f.is_file(): files.append({"name":f.name,"ext":f.suffix.lower(),"size":f.stat().st_size})
            except Exception: pass
            sz=sum(f["size"] for f in files); tf+=len(files); ts+=sz
            ulist.append({"username":uname,"files":files,"total_size":fmt_sz(sz),"joined":info.get("created","?"),
                          "suspended":info.get("suspended",False),"suspend_reason":info.get("suspend_reason","")})
        sl=[]
        for t,s in list(sessions.items()):
            stat,pid,_,_,_=proc_stat(t)
            sl.append({"username":s["username"],"type":s.get("type","user"),"since":datetime.fromtimestamp(s["created"]).strftime("%H:%M:%S"),"process":f"pid:{pid}" if stat=="running" else None})
        raw_keys=load_keys(); kl=[]
        for k,info in raw_keys.items():
            exp_ts=info.get("expires"); expired=bool(exp_ts and time.time()>exp_ts)
            es=datetime.fromtimestamp(exp_ts).strftime("%m/%d %H:%M") if exp_ts else None
            kl.append({"key":k,"used":info["used"],"expired":expired,"expires_str":es,"expires_ts":exp_ts,"label":info.get("label",""),"used_by":info.get("used_by"),"used_at":info.get("used_at")})
        running=sum(1 for inf in processes.values() if inf["proc"].poll() is None)
        up=int(time.time()-SERVER_START); h,m,s2=up//3600,(up%3600)//60,up%60
        resources=get_sys_stats()
        self.js({"ok":True,"total_users":len(users),"active_sessions":len(sessions),"running_procs":running,
                 "total_files":tf,"total_size":fmt_sz(ts),"uptime":f"{h:02d}:{m:02d}:{s2:02d}",
                 "platform":resources.get("platform","?"),"python":resources.get("python","?"),
                 "resources":resources,"users":ulist,"sessions":sl,"keys":kl})

    def r_gen_key(self,u):
        if not self._adm(u): return self.js({"ok":False,"error":"Unauthorized"})
        d=self.jb(); dur=d.get("duration_hours"); label=d.get("label","")
        k=create_key(None if (dur is None or dur==0) else float(dur),label)
        log.info(f"Key generated: {k} dur={dur} lbl={label}")
        self.js({"ok":True,"key":k})

    def r_del_key(self,u):
        if not self._adm(u): return self.js({"ok":False,"error":"Unauthorized"})
        d=self.jb(); k=d.get("key","")
        with data_lock:
            keys=load_keys()
            if k not in keys: return self.js({"ok":False,"error":"Key not found"})
            del keys[k]; save_keys(keys)
        self.js({"ok":True})

    def r_kick(self,u):
        if not self._adm(u): return self.js({"ok":False,"error":"Unauthorized"})
        d=self.jb(); tgt=d.get("username",""); action=d.get("action","kick")
        if tgt==ADMIN_USER: return self.js({"ok":False,"error":"Cannot modify admin"})
        if action=="delete":
            delete_account(tgt)
            self.js({"ok":True,"action":"deleted"})
        elif action=="suspend":
            reason=d.get("reason","Suspended by admin")
            suspend_user(tgt,reason)
            self.js({"ok":True,"action":"suspended"})
        elif action=="unsuspend":
            unsuspend_user(tgt)
            self.js({"ok":True,"action":"unsuspended"})
        else:
            # just kick (end sessions, keep account)
            n=0
            for t,s in list(sessions.items()):
                if s["username"]==tgt: kill_proc(t); sessions.pop(t,None); n+=1
            self.js({"ok":True,"kicked":n,"action":"kicked"})

    def r_adm_view_code(self,u):
        if not self._adm(u): return self.js({"ok":False,"error":"Unauthorized"})
        d=self.jb(); tgt=d.get("username",""); fn=d.get("filename","")
        fp=safe_path(tgt,fn)
        if not fp or not fp.exists(): return self.js({"ok":False,"error":"File not found"})
        try: self.js({"ok":True,"content":fp.read_text(errors="replace"),"filename":fn,"username":tgt})
        except Exception as e: self.js({"ok":False,"error":str(e)})

    def r_kick_all(self,u):
        if not self._adm(u): return self.js({"ok":False,"error":"Unauthorized"})
        n=0
        for t,s in list(sessions.items()):
            if s["username"]!=ADMIN_USER: kill_proc(t); sessions.pop(t,None); n+=1
        log.info(f"kick_all: {n} sessions")
        self.js({"ok":True,"kicked":n})


class YServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads=True; allow_reuse_address=True; request_queue_size=512


def main():
    print(f"""
╔══════════════════════════════════════════════════════════════════╗
║        XNS HOSTER {VERSION} — ULTRA GOD TIER                  ║
╠══════════════════════════════════════════════════════════════════╣
║  🌐  http://localhost:{PORT}                                      ║
║  🌐  http://0.0.0.0:{PORT}  (LAN / Pydroid 3)                    ║
║  👑  Admin: {ADMIN_USER:<20}                               ║
║  🔑  Key expiry → stops hosting + contact screen                 ║
║  🚫  Suspend / Delete users from admin panel                     ║
║  👁   Admin can view any user's code files                       ║
║  ♾   Auto-restart watchdog · Restart button per file             ║
║  📦  pip/npm · playwright · greenlet · all JS types              ║
║  📁  Data: {str(DATA_DIR.resolve()):<51}║
╚══════════════════════════════════════════════════════════════════╝
  Press Ctrl+C to stop
""")
    srv=YServer((HOST,PORT),Handler)
    def stop(sig,frame):
        print("\n[!] Stopping…")
        for t in list(processes): kill_proc(t)
        srv.shutdown(); sys.exit(0)
    signal.signal(signal.SIGINT,stop); signal.signal(signal.SIGTERM,stop)
    try: srv.serve_forever()
    except KeyboardInterrupt: stop(None,None)

if __name__=="__main__":
    main()
