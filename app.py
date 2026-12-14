import os, json, time, subprocess, hashlib, secrets, functools, re, shlex, socket, urllib.request
from pathlib import Path
from flask import Flask, request, session, redirect, jsonify, render_template_string, send_file, abort
import psutil

BASE = Path('/opt/xeisaas')
CONF = BASE / 'config.json'
SHELL_TIMEOUT = 120

def load_conf():
    if CONF.exists():
        return json.loads(CONF.read_text())
    c = {
        'secret': secrets.token_hex(32),
        'user': 'admin',
        'password_sha': hashlib.sha256(os.environ.get('XEISAAS_ADMIN_PASSWORD', 'changeme').encode()).hexdigest(),
    }
    CONF.parent.mkdir(parents=True, exist_ok=True)
    CONF.write_text(json.dumps(c, indent=2))
    os.chmod(CONF, 0o600)
    return c

_orig_getaddrinfo = socket.getaddrinfo

def _ipv4_getaddrinfo(*args, **kwargs):
    infos = _orig_getaddrinfo(*args, **kwargs)
    ipv4 = [i for i in infos if i[0] == socket.AF_INET]
    return ipv4 or infos

socket.getaddrinfo = _ipv4_getaddrinfo

CFG = load_conf()
app = Flask(__name__)
app.secret_key = CFG['secret']
app.config['MAX_CONTENT_LENGTH'] = 1024 * 1024 * 512

def need_auth(f):
    @functools.wraps(f)
    def w(*a, **kw):
        if not session.get('auth'):
            return redirect('/login')
        return f(*a, **kw)
    return w

def need_csrf():
    tok = request.headers.get('X-CSRF')
    if not tok:
        try:
            tok = (request.get_json(silent=True) or {}).get('csrf')
        except Exception:
            tok = None
    if not tok:
        tok = request.form.get('csrf')
    if not session.get('csrf') or tok != session.get('csrf'):
        abort(403, 'bad csrf')

def run(cmd, timeout=30, cwd=None):
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout, cwd=cwd or '/root')
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, '', 'command timed out'
    except Exception as e:
        return 1, '', str(e)

UNIT_RE = re.compile(r'^[a-zA-Z0-9@._:\-]+$')

def abs_path(p, must_exist=False):
    q = Path(p or '/root')
    if not q.is_absolute():
        q = Path('/root') / q
    return q.resolve()

LOGIN = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" href="/logo"><link rel="apple-touch-icon" href="/logo">
<title>Sign in · XEISAAS</title><style>
@import url('https://fonts.googleapis.com/css2?family=Fira+Sans:wght@300;400;500;600;700&family=Fira+Code:wght@400;500&display=swap');
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:#070A12;color:#EDF2FA;font:400 15px/1.6 "Fira Sans",system-ui,sans-serif}
.auth{min-height:100vh;display:grid;grid-template-columns:1.02fr .98fr}
.brandpane{position:relative;overflow:hidden;display:flex;flex-direction:column;justify-content:center;gap:14px;padding:56px;
background:radial-gradient(75% 60% at 18% 12%,rgba(59,130,246,.20),transparent 62%),radial-gradient(70% 60% at 88% 88%,rgba(139,92,246,.18),transparent 62%),#080C15;
border-right:1px solid rgba(255,255,255,.06)}
.brandpane:before{content:"";position:absolute;inset:0;pointer-events:none;
background-image:linear-gradient(rgba(255,255,255,.04) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.04) 1px,transparent 1px);
background-size:46px 46px;-webkit-mask-image:radial-gradient(65% 65% at 42% 42%,#000,transparent);mask-image:radial-gradient(65% 65% at 42% 42%,#000,transparent)}
.brandart{position:relative;width:min(340px,60%);height:auto;mix-blend-mode:screen;-webkit-mask-image:radial-gradient(ellipse 68% 64% at 50% 50%,#000 55%,rgba(0,0,0,.55) 78%,transparent 96%);mask-image:radial-gradient(ellipse 68% 64% at 50% 50%,#000 55%,rgba(0,0,0,.55) 78%,transparent 96%);filter:drop-shadow(0 0 22px rgba(59,130,246,.30));margin-bottom:6px}
.brandpane h2{position:relative;margin:0;font-size:27px;font-weight:600;letter-spacing:-.02em}
.brandpane .tag{position:relative;margin:2px 0 0;max-width:390px;color:#8FA1BC;font-size:14px}
.brandpane .points{position:relative;margin:14px 0 0;padding:0;list-style:none;display:grid;gap:7px}
.brandpane .points li{font-size:12.5px;color:#7D8FA9;font-family:"Fira Code",monospace}
.brandpane .points li b{color:#B9C7DC;font-weight:500}
.meta{position:relative;margin-top:16px;font:11.5px "Fira Code",monospace;color:#5A6C86}
.formpane{display:grid;place-items:center;padding:48px 24px}
form{width:min(372px,100%)}
form h1{font-size:24px;font-weight:600;letter-spacing:-.02em;margin:0}
form .sub{color:#8FA1BC;font-size:13.5px;margin:6px 0 26px}
label{display:block;font-size:10.5px;letter-spacing:.11em;text-transform:uppercase;color:#8FA1BC;font-weight:500;margin:16px 0 8px}
input{width:100%;padding:12px 14px;border-radius:10px;border:1px solid #1D2637;background:#0C1220;color:#EDF2FA;font:inherit;outline:none;transition:border-color .16s,box-shadow .16s}
input:focus{border-color:#8B5CF6;box-shadow:0 0 0 3px rgba(139,92,246,.2)}
button{width:100%;margin-top:24px;padding:12.5px;border:0;border-radius:10px;background:linear-gradient(135deg,#8B5CF6,#6366F1);color:#fff;font-weight:600;font-size:14.5px;cursor:pointer;transition:transform .14s,filter .14s}
button:hover{filter:brightness(1.07)}button:active{transform:scale(.985)}
.err{margin-top:16px;padding:10px 12px;border-radius:10px;background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.3);color:#FCA5A5;font-size:13px}
.foot{margin-top:26px;display:flex;align-items:center;gap:8px;color:#5F718C;font-size:11.5px}
.dot{width:6px;height:6px;border-radius:50%;background:#22C55E;box-shadow:0 0 0 3px rgba(34,197,94,.15)}
@media(max-width:880px){.auth{grid-template-columns:1fr}.brandpane{display:none}.formpane{padding:36px 20px}}
</style></head><body><div class="auth">
<aside class="brandpane">
  <img class="brandart" src="/logo-icon" alt="XEISAAS">
  <h2>XEISAAS</h2>
  <p class="tag">One console for this server — terminal, files, apps, databases, cron and AI command help.</p>
  <ul class="points">
    <li><b>root</b> terminal · tmux persistent</li>
    <li><b>services</b> nginx · mariadb · redis · docker</li>
    <li><b>apps</b> systemd managed · <b>db</b> MariaDB · <b>cron</b></li>
  </ul>
  <div class="meta">__DOMAIN__ · __HOSTNAME__</div>
</aside>
<main class="formpane">
  <form method="post" action="/login">
    <h1>Sign in</h1>
    <p class="sub">Use your panel credentials to continue.</p>
    <label for="u">Username</label><input id="u" name="user" autocomplete="username" value="admin">
    <label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" autofocus>
    <button type="submit">Sign in</button>
    {{ msg|safe }}
    <div class="foot"><span class="dot"></span>Secure session · Cloudflare Tunnel</div>
  </form>
</main>
</div>
>

</body></html>"""

def _login_html(msg):
    host = (request.host or '').split(':')[0] or 'localhost'
    html = LOGIN.replace('__HOSTNAME__', socket.gethostname()).replace('__DOMAIN__', host)
    return render_template_string(html, msg=msg)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        u = request.form.get('user', '')
        p = request.form.get('password', '')
        ok = u == CFG.get('user', 'admin') and hashlib.sha256(p.encode()).hexdigest() == CFG['password_sha']
        if ok:
            session['auth'] = True
            session['csrf'] = secrets.token_hex(24)
            return redirect('/')
        return _login_html('<div class="err">Incorrect username or password.</div>'), 401
    return _login_html('')

@app.route('/logout')
def logout():
    session.clear()
    return redirect('/login')

ICON = {
 'overview': '<path d="M3 3h7v7H3zM14 3h7v4h-7zM14 11h7v10h-7zM3 14h7v7H3z"/>',
 'terminal': '<path d="m4 17 6-6-6-6"/><path d="M12 19h8"/>',
 'files': '<path d="M4 4h5l2 3h9v11a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2z"/>',
 'services': '<path d="M4 6h9M17 6h3M9 6a2 2 0 1 0 0-.01M4 12h4M12 12h8M8 12a2 2 0 1 0 0-.01M4 18h10M18 18h2M14 18a2 2 0 1 0 0-.01"/>',
 'docker': '<path d="M3 14h18a6 6 0 0 1-6 6H9a6 6 0 0 1-6-6z"/><path d="M7 10h3v4H7zM11 10h3v4h-3zM15 10h3v4h-3zM11 6h3v4h-3z"/>',
 'console': '<path d="m8 9 3 3-3 3"/><path d="M14 15h4"/><rect x="3" y="4" width="18" height="16" rx="2"/>',
 'apps': '<path d="M12 3 3 7.5v9L12 21l9-4.5v-9z"/><path d="m3 7.5 9 4.5 9-4.5"/><path d="M12 12v9"/>',
 'db': '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
 'cron': '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
 'code': '<path d="m16 18 6-6-6-6"/><path d="m8 6-6 6 6 6"/>',
 'settings': '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .34 1.87l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.7 1.7 0 0 0-1.87-.34 1.7 1.7 0 0 0-1 1.55V21a2 2 0 1 1-4 0v-.09A1.7 1.7 0 0 0 9 19.36a1.7 1.7 0 0 0-1.87.34l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.7 1.7 0 0 0 4.64 15a1.7 1.7 0 0 0-1.55-1H3a2 2 0 1 1 0-4h.09A1.7 1.7 0 0 0 4.64 9a1.7 1.7 0 0 0-.34-1.87l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.7 1.7 0 0 0 9 4.64a1.7 1.7 0 0 0 1-1.55V3a2 2 0 1 1 4 0v.09a1.7 1.7 0 0 0 1 1.55 1.7 1.7 0 0 0 1.87-.34l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.7 1.7 0 0 0 19.36 9c.14.34.4.62.72.8"/>',
}

def svg(name):
    return ('<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" '
            'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + ICON[name] + '</svg>')

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="/logo"><link rel="apple-touch-icon" href="/logo">
<meta name="theme-color" content="#020617">
<title>XEISAAS</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Fira+Sans:wght@300;400;500;600;700&family=Fira+Code:wght@400;500&display=swap');
:root{--bg:#0B1220;--bg2:#070d18;--sf:#111A2B;--sf2:#16223a;--sf3:#1E2A44;--line:#1E2A44;--line2:#31405f;
--tx:#EDF2FA;--mu:#9AA9C2;--mu2:#6B7C99;--ac:#3B82F6;--ac2:#22D3EE;--ok:#22C55E;--bad:#F87171;--warn:#FBBF24;
--hov:#152036;--bar:#0d1526;--topbg:rgba(11,18,32,.94);
--r:14px;--r2:10px;--t:.18s;--sh:0 24px 60px -45px #000}
html[data-theme="graphite"]{--bg:#0C0D10;--bg2:#0a0b0e;--sf:#14161B;--sf2:#1B1E25;--sf3:#22262F;--line:#22262F;--line2:#39404d;
--tx:#EDEFF3;--mu:#A0A7B4;--mu2:#6E7685;--ac:#8B5CF6;--ac2:#22D3EE;--hov:#1B1F27;--bar:#101216;--topbg:rgba(12,13,16,.94)}
html[data-theme="ocean"]{--bg:#04161B;--bg2:#031014;--sf:#0A2128;--sf2:#0F2C35;--sf3:#143843;--line:#143843;--line2:#1d4a58;
--tx:#E6F6F8;--mu:#93B7BF;--mu2:#648A93;--ac:#14B8A6;--ac2:#38BDF8;--hov:#0D2933;--bar:#061B21;--topbg:rgba(4,22,27,.94)}
html[data-theme="ember"]{--bg:#120E0B;--bg2:#0d0a08;--sf:#1A1410;--sf2:#231A14;--sf3:#2C211A;--line:#2C211A;--line2:#3f3025;
--tx:#F7EDE4;--mu:#BFA893;--mu2:#8A7461;--ac:#F97316;--ac2:#FBBF24;--hov:#241a13;--bar:#150F0B;--topbg:rgba(18,14,11,.94)}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--tx);font:400 14.5px/1.55 "Fira Sans",system-ui,-apple-system,sans-serif;
display:flex;background-image:radial-gradient(50vw 40vw at 0% 0%,rgba(34,197,94,.05),transparent 60%)}
a{color:inherit}
.ico{width:18px;height:18px;flex:0 0 18px}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-thumb{background:#1E293B;border-radius:8px;border:3px solid var(--bg)}
::-webkit-scrollbar-track{background:transparent}
:focus-visible{outline:2px solid var(--ac);outline-offset:2px;border-radius:6px}

/* sidebar */
body{display:flex;min-height:100vh}
aside.side{width:238px;flex:0 0 238px;background:var(--sf);border-right:1px solid var(--line);
display:flex;flex-direction:column;padding:14px 10px 12px;gap:4px;position:sticky;top:0;height:100vh;z-index:20}
.brand{display:flex;flex-direction:column;gap:9px;padding:6px 10px 14px;flex:0 0 auto}
.brandrow{display:flex;gap:10px;align-items:center;min-width:0}
.brandmark{width:34px;height:34px;flex:0 0 34px;object-fit:contain;filter:drop-shadow(0 0 7px rgba(59,130,246,.45))}
.brandlogo{width:100%;max-height:104px;object-fit:contain;border-radius:12px;background:#000;display:block}
.mark{width:32px;height:32px;border-radius:9px;background:linear-gradient(145deg,var(--ac),var(--ac2));display:grid;place-items:center;flex:0 0 32px}
.mark svg{width:17px;height:17px;stroke:#04121f;fill:none;stroke-width:2.2;stroke-linecap:round;stroke-linejoin:round}
.brand b{display:block;font-size:14px;font-weight:600;letter-spacing:-.01em;line-height:1.15}
.brand span{display:block;font-size:10.5px;color:var(--mu2);font-family:"Fira Code",monospace;line-height:1.2}
nav#nav{display:flex;flex-direction:column;gap:2px;flex:0 1 auto;min-height:0;overflow-y:auto}
nav#nav::-webkit-scrollbar{width:6px}
nav#nav button,nav#nav a.navlink{display:flex;align-items:center;gap:10px;width:100%;padding:9px 11px;border-radius:9px;border:1px solid transparent;text-decoration:none;
background:none;color:var(--mu);font:500 13px/1 "Fira Sans",sans-serif;cursor:pointer;text-align:left;
transition:background var(--t),color var(--t),border-color var(--t)}
nav#nav button:hover,nav#nav a.navlink:hover{background:var(--hov);color:var(--tx)}
nav#nav button.on{background:color-mix(in srgb, var(--ac) 15%, transparent);color:#fff;border-color:color-mix(in srgb, var(--ac) 45%, transparent)}
nav#nav button.on .ico{color:var(--ac)}
nav#nav button .ico,nav#nav a.navlink .ico{width:16px;height:16px;flex:0 0 16px}
.sp{flex:1}
.side-foot{border-top:1px solid var(--line);padding:12px 8px 0;display:flex;align-items:center;justify-content:space-between;gap:8px;flex:0 0 auto}
.who{font-size:11.5px;color:var(--mu);line-height:1.35}
.who b{color:var(--tx);font-weight:600}
.logout{display:inline-flex;align-items:center;gap:6px;font-size:11.5px;color:var(--mu);text-decoration:none;padding:6px 9px;border-radius:8px;border:1px solid var(--line);transition:color var(--t),border-color var(--t);white-space:nowrap}
.logout:hover{color:var(--tx);border-color:var(--line2)}

/* main */
main{flex:1;min-width:0;display:block}
.pagebar{position:sticky;top:0;z-index:9;display:flex;align-items:center;gap:12px;padding:14px 24px;
border-bottom:1px solid var(--line);background:var(--topbg);backdrop-filter:blur(12px)}
.pagebar h1{font-size:17px;font-weight:600;margin:0;letter-spacing:-.015em}
.pagebar p{margin:2px 0 0;font-size:12px;color:var(--mu2)}
.badge{display:inline-flex;align-items:center;gap:7px;padding:5px 11px;border-radius:99px;border:1px solid var(--line);font-size:11.5px;color:var(--mu);white-space:nowrap}
.badge .dot{width:6px;height:6px;border-radius:50%;background:var(--mu2)}
.badge.ok{color:#A7F3D0;border-color:rgba(34,197,94,.35);background:rgba(34,197,94,.08)}
.badge.ok .dot{background:var(--ac);box-shadow:0 0 0 3px rgba(34,197,94,.18)}
main>.pad{padding:20px 24px 44px;max-width:1180px;margin:0 auto;width:100%}
.page{max-width:1180px;margin:0 auto;width:100%}
@media(max-width:820px){
 aside.side{position:fixed;left:0;right:0;bottom:0;top:auto;height:60px;width:auto;flex-direction:row;align-items:center;
 padding:6px 8px;border-right:0;border-top:1px solid var(--line);gap:2px;overflow-x:auto;z-index:50}
 .brand,.side-foot,.sp{display:none}
 nav#nav{flex-direction:row;align-items:center;gap:2px;overflow-x:auto;overflow-y:hidden}
 nav#nav button{width:auto;padding:9px 10px}
 nav#nav button .lbl,nav#nav a.navlink .lbl{display:none}
 main{padding-bottom:66px}
 .pagebar{padding:12px 14px}
 .pagebar .badge{display:none}
 main>.pad{padding:14px 14px 28px}
}

/* cards */
.specs{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-top:12px}
.sp span{display:block;font-size:10px;letter-spacing:.09em;text-transform:uppercase;color:var(--mu);margin-bottom:3px}
.sp b{font-size:14px;font-weight:600;font-variant-numeric:tabular-nums;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;display:block}
@media(max-width:820px){.specs{grid-template-columns:repeat(2,minmax(0,1fr))}}
.grid{display:grid;gap:14px;grid-template-columns:repeat(auto-fit,minmax(215px,1fr))}
.card{background:var(--sf);border:1px solid var(--line);border-radius:var(--r);padding:18px;box-shadow:var(--sh);transition:border-color var(--t)}
.card:hover{border-color:#26344d}
.card h3{margin:0;display:flex;align-items:center;gap:8px;font-size:11.5px;letter-spacing:.09em;color:var(--mu2);font-weight:500;text-transform:uppercase}
.card h3 .ico{width:14px;height:14px;color:var(--mu2)}
.big{font-size:27px;font-weight:600;letter-spacing:-.02em;margin-top:12px;font-variant-numeric:tabular-nums}
.big small{font-size:13px;color:var(--mu2);font-weight:400;letter-spacing:0}
.bar{height:6px;border-radius:99px;background:var(--bar);margin-top:12px;overflow:hidden;border:1px solid #12203a}
.bar i{display:block;height:100%;background:linear-gradient(90deg,var(--ac),#38BDF8);border-radius:99px;transition:width .5s cubic-bezier(.16,1,.3,1)}
.sub{color:var(--mu2);font-size:12px;margin-top:10px;font-variant-numeric:tabular-nums}
.sect{margin-top:16px}

/* tables */
table{width:100%;border-collapse:separate;border-spacing:0;font-size:13px}
th{text-align:left;color:var(--mu2);font-weight:500;font-size:10.5px;letter-spacing:.09em;text-transform:uppercase;padding:10px 12px;border-bottom:1px solid var(--line)}
td{padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:middle}
tr:last-child td{border-bottom:0}
tbody tr{transition:background var(--t)}
tbody tr:hover{background:var(--hov)}
.num{font-family:"Fira Code",monospace;font-size:12px;color:var(--mu);font-variant-numeric:tabular-nums}
.mono{font-family:"Fira Code",monospace}

/* buttons + forms */
button.b{display:inline-flex;align-items:center;gap:7px;background:var(--sf3);color:var(--tx);border:1px solid var(--line2);border-radius:9px;
padding:8px 12px;cursor:pointer;font:500 12.5px/1 "Fira Sans",sans-serif;transition:border-color var(--t),background var(--t),transform var(--t)}
button.b:hover{border-color:#475569;background:#22304b}
button.b:active{transform:scale(.975)}
button.b.pri{background:var(--ac);border-color:var(--ac);color:#04121f}
button.b.pri:hover{filter:brightness(1.07);background:var(--ac)}
button.b.ghost{background:transparent}
button.b.d{min-width:64px;justify-content:center}
input,select,textarea{background:var(--bg2);border:1px solid var(--line);color:var(--tx);border-radius:9px;padding:9px 12px;font:inherit;outline:none;transition:border-color var(--t),box-shadow var(--t)}
input:focus,textarea:focus,select:focus{border-color:var(--ac);box-shadow:0 0 0 3px rgba(34,197,94,.14)}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.pill{display:inline-flex;align-items:center;gap:6px;font-size:11px;padding:3px 9px;border-radius:99px;border:1px solid var(--line);color:var(--mu);white-space:nowrap}
.pill.on{color:#A7F3D0;border-color:rgba(34,197,94,.35);background:rgba(34,197,94,.08)}
.pill.off{color:#FCA5A5;border-color:rgba(239,68,68,.35);background:rgba(239,68,68,.07)}
.pill i{width:5px;height:5px;border-radius:50%;background:currentColor}
pre{background:var(--bg2);border:1px solid var(--line);border-radius:var(--r2);padding:14px;overflow:auto;
font:12px/1.62 "Fira Code",monospace;color:#CBD5E1;max-height:420px;margin:0}

/* terminal */
.term{display:flex;flex-direction:column;gap:12px;min-height:calc(100vh - 230px)}
.term .bar2{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.term iframe{flex:1;border:1px solid var(--line);border-radius:var(--r);background:var(--bg2);min-height:460px;width:100%}

/* files */
.fs{display:grid;grid-template-columns:minmax(280px,42%) 1fr;gap:14px;align-items:stretch;min-height:420px}
@media(max-width:900px){.fs{grid-template-columns:1fr}}
.fl,.fe{background:var(--sf);border:1px solid var(--line);border-radius:var(--r);overflow:hidden;min-height:0;display:flex;flex-direction:column}
.fl{max-height:64vh;overflow:auto}
.fe textarea{flex:1;border:0;border-radius:0;background:var(--bg2);font:12.5px/1.65 "Fira Code",monospace;resize:none;padding:14px;min-height:300px}
.fe .hd,.fl .hd{display:flex;align-items:center;gap:8px;padding:11px 13px;border-bottom:1px solid var(--line);font-size:12px;color:var(--mu);background:var(--sf2)}
.ent{display:flex;justify-content:space-between;gap:10px;padding:9px 13px;border-bottom:1px solid #0f1c33;cursor:pointer;font-size:13px;transition:background var(--t)}
.ent:hover{background:var(--hov)}
.ent .sz{color:var(--mu2);font-size:11px;font-family:"Fira Code",monospace}
.ent .nm{display:flex;align-items:center;gap:9px;min-width:0}
.ent .nm span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ent .ico{width:15px;height:15px;color:var(--mu2)}
.crumbs{display:flex;flex-wrap:wrap;gap:2px;align-items:center;margin:-2px 0 12px;font-family:'Fira Code',monospace;font-size:12px}
.crumb{color:var(--mu);cursor:pointer;padding:3px 7px;border-radius:7px;border:1px solid transparent;transition:background var(--t),color var(--t)}
.crumb:hover{background:var(--hov);color:var(--tx)}
.crumb.cur{color:var(--tx);background:var(--sf2);border-color:var(--line2);cursor:default}
.crumb-sep{color:var(--mu2);font-size:11px}
.fl .hd input[type=checkbox]{accent-color:var(--ac);margin:0 6px 0 0;cursor:pointer}
.empty{padding:22px 14px;color:var(--mu2);font-size:12.5px;text-align:center}

/* misc */
.hide{display:none!important}
.hint{color:var(--mu2);font-size:11.5px}
.split{display:grid;grid-template-columns:1.2fr .8fr;gap:14px}
@media(max-width:900px){.split{grid-template-columns:1fr}}
.kv{display:grid;grid-template-columns:auto 1fr;gap:8px 18px;font-size:13px}
.kv dt{color:var(--mu2);font-size:12px}
.kv dd{margin:0;font-family:"Fira Code",monospace;font-size:12px;color:var(--tx);overflow-wrap:anywhere}
.toast{position:fixed;right:20px;bottom:20px;background:var(--sf3);border:1px solid var(--line2);color:var(--tx);padding:11px 15px;border-radius:11px;font-size:13px;box-shadow:var(--sh);opacity:0;transform:translateY(8px);transition:opacity .2s,transform .2s;z-index:50;pointer-events:none}
.toast.show{opacity:1;transform:none}
</style></head><body>
<aside class="side">
  <div class="brand">
    <div class="brandrow">
      <img class="brandmark" src="/logo-icon" alt="XEISAAS">
      <div><b>XEISAAS</b><span>__HOSTNAME__</span></div>
    </div>
  </div>
  <nav id="nav">
    <button data-t="ov" class="on">__ICON_overview__<span class="lbl">Overview</span></button>
    <button data-t="term">__ICON_terminal__<span class="lbl">Terminal</span></button>
    <button data-t="files">__ICON_files__<span class="lbl">Files</span></button>
    <button data-t="svc">__ICON_services__<span class="lbl">Services</span></button>
    <button data-t="dock">__ICON_docker__<span class="lbl">Docker</span></button>
    <button data-t="exec">__ICON_console__<span class="lbl">Console</span></button>
    <button data-t="apps">__ICON_apps__<span class="lbl">Apps</span></button>
    <button data-t="db">__ICON_db__<span class="lbl">Databases</span></button>
    <button data-t="cron">__ICON_cron__<span class="lbl">Cron</span></button>
    <button data-t="srv">__ICON_services__<span class="lbl">Servers</span></button>
    <button data-t="set">__ICON_settings__<span class="lbl">Settings</span></button>
  </nav>
  <div class="sp"></div>
  <div class="side-foot">
    <div class="who"><b>admin</b><br>root</div>
    <a class="logout" href="/logout">Sign out</a>
  </div>
</aside>
<main>
  <header class="pagebar">
    <div><h1 id="title">Overview</h1><p id="sub">Live server telemetry</p></div>
    <div class="sp"></div>
    <span class="badge ok"><i class="dot"></i>Online</span>
    <span class="badge">Ubuntu 22.04</span>
  </header>

  <div class="pad" id="t-ov"><div class="page">
    <div class="grid">
      <div class="card"><h3>__ICON_overview__CPU load</h3><div class="big" id="cpu">—</div><div class="bar"><i id="cpub" style="width:0"></i></div><div class="sub" id="load">—</div></div>
      <div class="card"><h3>__ICON_docker__Memory</h3><div class="big" id="mem">—</div><div class="bar"><i id="memb" style="width:0"></i></div><div class="sub" id="memt">—</div></div>
      <div class="card"><h3>__ICON_files__Disk usage</h3><div class="big" id="disk">—</div><div class="bar"><i id="diskb" style="width:0"></i></div><div class="sub" id="diskt">—</div></div>
      <div class="card"><h3>__ICON_terminal__Uptime</h3><div class="big" id="up">—</div><div class="sub" id="net">—</div></div>
    </div>
    <div class="card sect" style="margin-top:14px">
      <h3>__ICON_overview__Hardware</h3>
      <div class="specs">
        <div class="sp"><span>CPU</span><b id="specCpu">—</b></div>
        <div class="sp"><span>RAM</span><b id="specRam">—</b></div>
        <div class="sp"><span>Storage</span><b id="specDisk">—</b></div>
        <div class="sp"><span>Network</span><b id="specNet">—</b></div>
      </div>
    </div>
    <div class="card sect">
      <h3>__ICON_services__Top processes</h3>
      <div style="margin-top:6px"><table><thead><tr><th>PID</th><th>Process</th><th>CPU</th><th>Memory</th><th>User</th></tr></thead><tbody id="procs"></tbody></table></div>
    </div>
  </div></div>

  <div class="pad hide" id="t-term"><div class="page term">
    <div class="bar2">
      <button class="b pri" onclick="termOpen()">Open in new tab</button>
      <button class="b" onclick="termReload()">Reconnect</button>
      <span class="hint">Persistent tmux session · survives disconnects</span>
    </div>
    <details class="card" style="padding:14px">
      <summary style="cursor:pointer;font-size:12px;letter-spacing:.06em;color:var(--mu2);text-transform:uppercase">AI helper — describe the task</summary>
      <div class="row" style="margin-top:12px">
        <input id="ai-prompt-term" placeholder="e.g. show top 5 CPU processes" style="flex:1;min-width:240px">
        <button class="b pri" onclick="aiAsk('term')">Ask AI</button>
      </div>
      <div id="ai-res-term" class="hide" style="margin-top:12px">
        <pre id="ai-cmd-term"></pre>
        <div class="row" style="margin-top:10px">
          <button class="b" onclick="aiCopy('term')">Copy</button>
          <button class="b pri" onclick="aiRun('term')">Run now</button>
        </div>
        <pre id="ai-out-term" class="hide" style="margin-top:10px"></pre>
      </div>
    </details>
    <iframe id="termframe" data-src="/__TERMPATH__" src="about:blank" title="Server terminal"></iframe>
  </div></div>

  <div class="pad hide" id="t-files"><div class="page">
    <div class="row" style="margin-bottom:10px">
      <button class="b" onclick="fsUp()">Up</button>
      <input id="cwd" style="flex:1;min-width:240px;font-family:'Fira Code',monospace;font-size:12.5px" value="/root" aria-label="Current path">
      <button class="b" onclick="fsGo()">Open</button>
      <button class="b" onclick="fsMk()">New folder</button>
      <button class="b" onclick="document.getElementById('up').click()">Upload</button>
      <input type="file" id="up" style="display:none">
    </div>
    <div class="crumbs" id="crumbs"></div>
    <div class="row" style="margin-bottom:12px">
      <span class="hint" id="selinfo">No selection</span>
      <button class="b d" id="btnDown" onclick="fsDownload()" disabled>Download</button>
      <button class="b d" id="btnRen" onclick="fsRename()" disabled>Rename</button>
      <button class="b d" id="btnDel" onclick="fsDeleteSel()" disabled>Delete</button>
      <button class="b d" onclick="fsSelAll()">Select all</button>
      <button class="b d" onclick="fsSelNone()">Clear</button>
    </div>
    <div class="fs">
      <div class="fl"><div class="hd"><input type="checkbox" id="selall" onchange="fsToggleAll(this.checked)" aria-label="Select all items"><span id="fcount">Files</span></div><div id="flist"></div></div>
      <div class="fe">
        <div class="hd"><span id="fname">Select a file to edit</span><div class="sp" style="flex:1"></div>
          <button class="b d" onclick="fsSave()">Save</button></div>
        <textarea id="ftext" spellcheck="false" aria-label="File content"></textarea>
      </div>
    </div>
  </div></div>

  <div class="pad hide" id="t-svc"><div class="page">
    <div class="row" style="margin-bottom:14px">
      <input id="unit" placeholder="Unit name, e.g. nginx" style="flex:1;max-width:320px" aria-label="Unit name">
      <button class="b pri" onclick="svcCheck()">Check unit</button>
      <button class="b" onclick="svcList()">Refresh</button>
    </div>
    <div class="card" style="padding:6px 6px 0"><table><thead><tr><th>Unit</th><th>State</th><th>Boot</th><th style="text-align:right">Actions</th></tr></thead><tbody id="svcs"></tbody></table></div>
    <div class="card sect"><h3>__ICON_console__Service log</h3><pre id="svclog" style="margin-top:12px">Choose "Logs" on a unit to read its journal.</pre></div>
  </div></div>

  <div class="pad hide" id="t-dock"><div class="page">
    <div class="row" style="margin-bottom:14px"><button class="b" onclick="dockList()">Refresh</button><span class="hint">Docker engine status is shown per container below.</span></div>
    <div class="card" style="padding:6px 6px 0"><table><thead><tr><th>Name</th><th>Image</th><th>Status</th><th style="text-align:right">Actions</th></tr></thead><tbody id="docks"></tbody></table></div>
    <div class="card sect"><h3>__ICON_console__Container log</h3><pre id="docklog" style="margin-top:12px">Choose "Logs" on a container.</pre></div>
  </div></div>

  <div class="pad hide" id="t-exec"><div class="page">
    <div class="card" style="margin-bottom:14px">
      <h3>__ICON_console__AI helper</h3>
      <p class="hint" style="margin:10px 0 12px">Describe what you want; the AI suggests a single command you can run.</p>
      <div class="row">
        <input id="ai-prompt-console" placeholder="e.g. restart nginx and show last 20 log lines" style="flex:1;min-width:260px">
        <button class="b pri" onclick="aiAsk('console')">Ask AI</button>
      </div>
      <div id="ai-res-console" class="hide" style="margin-top:12px">
        <pre id="ai-cmd-console"></pre>
        <div class="row" style="margin-top:10px">
          <button class="b" onclick="aiUse('console')">Send to Console</button>
          <button class="b pri" onclick="aiRun('console')">Run now</button>
        </div>
      </div>
    </div>
    <div class="card">
      <h3>__ICON_console__Run command</h3>
      <p class="hint" style="margin:10px 0 12px">Executed as root in /root. Timeout 120 seconds.</p>
      <textarea id="cmd" style="width:100%;height:96px;font:12.5px/1.65 'Fira Code',monospace" placeholder="apt update &amp;&amp; apt -y upgrade" aria-label="Command"></textarea>
      <div class="row" style="margin-top:12px">
        <button class="b pri" onclick="execRun()">Run</button>
        <button class="b" onclick="document.getElementById('out').textContent='—'">Clear output</button>
      </div>
      <pre id="out" style="margin-top:14px">—</pre>
    </div>
  </div></div>

  <div class="pad hide" id="t-apps"><div class="page">
    <div class="card">
      <h3>__ICON_apps__Create application</h3>
      <p class="hint" style="margin:10px 0 12px">Each app gets its own folder under <span class="mono">/srv/apps</span> and a systemd service that restarts automatically.</p>
      <div class="row">
        <input id="app-name" placeholder="App name (my-bot)" style="flex:1;min-width:170px" aria-label="App name">
        <input id="app-cmd" placeholder="Start command (node index.js)" style="flex:2;min-width:220px" aria-label="Start command">
        <input id="app-port" placeholder="Port (optional)" style="width:130px" aria-label="Port">
        <button class="b pri" onclick="appCreate()">Create</button>
      </div>
    </div>
    <div class="card sect" style="padding:6px 6px 0">
      <table><thead><tr><th>App</th><th>Status</th><th>Port</th><th>Folder</th><th style="text-align:right">Actions</th></tr></thead><tbody id="apps"></tbody></table>
    </div>
    <div class="card sect"><h3>__ICON_console__App log</h3><pre id="applog" style="margin-top:12px">Choose "Logs" on an app.</pre></div>
  </div></div>

  <div class="pad hide" id="t-db"><div class="page">
    <div class="card">
      <h3>__ICON_db__Create database</h3>
      <div class="row" style="margin-top:12px">
        <input id="db-name" placeholder="Database name" style="flex:1;min-width:160px" aria-label="Database name">
        <input id="db-user" placeholder="User" style="flex:1;min-width:120px" aria-label="Database user">
        <input id="db-pass" placeholder="Password" type="password" style="flex:1;min-width:140px" aria-label="Database password">
        <button class="b pri" onclick="dbCreate()">Create</button>
      </div>
      <p class="hint" style="margin-top:10px">MariaDB 10.6 · host <span class="mono">127.0.0.1</span> · engine InnoDB</p>
    </div>
    <div class="card sect" style="padding:6px 6px 0">
      <table><thead><tr><th>Database</th><th>Size</th><th>Tables</th><th style="text-align:right">Actions</th></tr></thead><tbody id="dbs"></tbody></table>
    </div>
  </div></div>

  <div class="pad hide" id="t-cron"><div class="page">
    <div class="card">
      <h3>__ICON_cron__Add cron job</h3>
      <div class="row" style="margin-top:12px">
        <input id="cron-expr" value="0 * * * *" style="width:170px;font-family:'Fira Code',monospace" aria-label="Schedule">
        <input id="cron-cmd" placeholder="Command" style="flex:1;min-width:220px;font-family:'Fira Code',monospace" aria-label="Command">
        <button class="b pri" onclick="cronAdd()">Add</button>
      </div>
      <p class="hint" style="margin-top:10px">Format: minute hour day month weekday · runs as root</p>
    </div>
    <div class="card sect" style="padding:6px 6px 0">
      <table><thead><tr><th>Schedule</th><th>Command</th><th style="text-align:right">Action</th></tr></thead><tbody id="crons"></tbody></table>
    </div>
  </div></div>

  
  <div class="pad hide" id="t-srv"><div class="page">
    <div class="card sect">
      <h3>__ICON_services__Create server</h3>
      <div class="row" style="margin-top:10px;gap:8px;flex-wrap:wrap">
        <input id="tn-name" placeholder="name (t5)" style="width:150px">
        <input id="tn-cpu" value="1" placeholder="CPU" style="width:80px">
        <input id="tn-ram" value="2GiB" placeholder="RAM" style="width:100px">
        <input id="tn-disk" value="30GB" placeholder="Disk" style="width:100px">
        <button class="b pri" onclick="tnCreate()">Create</button>
        <button class="b" onclick="tnLoad()">Refresh</button>
      </div>
      <p class="hint" style="margin-top:8px">LXD container, full root, SSH inside container. Ports: host 2200+N / web /tN/.</p>
    </div>
    <div class="grid" id="tn-list"></div>
  </div></div>
<div class="pad hide" id="t-set"><div class="page">
    <div class="card sect" id="bkcard">
      <h3>__ICON_settings__Backups</h3>
      <div class="row" style="margin-top:10px;gap:10px;flex-wrap:wrap">
        <button class="b pri" onclick="bkRun('full')">Full system backup</button>
        <button class="b" onclick="bkRun('files')">Files only</button>
        <button class="b" onclick="bkLoad()">Refresh</button>
        <span id="bkstatus" class="hint"></span>
      </div>
      <div class="hint" style="margin-top:8px">Saved in /root/backups · full backup can be several GB · download to keep it safe</div>
      <div id="bklist" style="margin-top:10px"></div>
    </div>
    <script>
    async function bkLoad(){
      try{
        var r = await api('/api/backups');
        var box = document.getElementById('bklist'); if(!box) return;
        var st = document.getElementById('bkstatus');
        if(st) st.textContent = r.running ? 'Backup running...' : (r.error ? ('Last error: ' + r.error) : '');
        box.innerHTML = (r.items||[]).map(function(b){
          var dl = '/download?path=' + encodeURIComponent('/root/backups/' + b.name);
          return '<div class="ent" style="display:flex;align-items:center;gap:10px;justify-content:space-between"><span class="mono" style="font-size:12.5px">' + b.name + '</span><span class="hint">' + b.size + ' · ' + b.mtime + '</span><span style="display:flex;gap:6px"><a class="b" style="text-decoration:none" href="' + dl + '">Download</a><button class="b" onclick="bkDel(\'' + b.name + '\')">Delete</button></span></div>';
        }).join('') || '<div class="hint">No backups yet.</div>';
        if(r.running) setTimeout(bkLoad, 5000);
      }catch(e){}
    }
    async function bkRun(t){
      var r = await api('/api/backup', {method:'POST', body: JSON.stringify({type:t})});
      if(r.error) return toast(r.error);
      toast(t === 'full' ? 'Full backup started' : 'Files backup started');
      bkLoad();
    }
    async function bkDel(n){
      if(!confirm('Delete ' + n + '?')) return;
      await api('/api/backup/delete', {method:'POST', body: JSON.stringify({name:n})});
      bkLoad();
    }
    document.addEventListener('DOMContentLoaded', bkLoad);
    </script>
    
    <div class="split">
      <div class="card">
        <h3>__ICON_settings__Change password</h3>
        <div style="margin-top:14px;display:grid;gap:10px;max-width:360px">
          <input id="pw-cur" type="password" placeholder="Current password" autocomplete="current-password">
          <input id="pw-new" type="password" placeholder="New password (min 6 chars)" autocomplete="new-password">
          <input id="pw-rep" type="password" placeholder="Repeat new password" autocomplete="new-password">
          <button class="b pri" style="justify-content:center" onclick="savePass()">Update password</button>
        </div>
      </div>
      <div class="card">
        <h3>__ICON_overview__Server</h3>
        <dl class="kv" style="margin-top:14px">
          <dt>Host</dt><dd>__HOSTNAME__</dd>
          <dt>OS</dt><dd>Ubuntu 22.04 LTS</dd>
          <dt>Panel</dt><dd>/opt/xeisaas</dd>
          <dt>Service</dt><dd>xeisaas</dd>
          <dt>Domain</dt><dd>__DOMAIN__</dd>
          <dt>Terminal</dt><dd>tmux · main</dd>
        </dl>
      </div>
    </div>
    <div class="card sect">
      <h3>__ICON_settings__Appearance</h3>
      <p class="hint" style="margin:10px 0 12px">Theme is stored in this browser.</p>
      <div class="row" id="themes">
        <button class="b pri" data-t="graphite" onclick="setTheme('graphite')">Graphite</button>
        <button class="b" data-t="midnight" onclick="setTheme('midnight')">Midnight</button>
        <button class="b" data-t="ocean" onclick="setTheme('ocean')">Ocean</button>
        <button class="b" data-t="ember" onclick="setTheme('ember')">Ember</button>
      </div>
      <div class="row" style="margin-top:14px">
        <label class="b" style="cursor:pointer">Upload logo
          <input type="file" id="logo-up" accept="image/png,image/jpeg,image/webp" style="display:none">
        </label>
        <span class="hint">PNG / JPG / WEBP — full image shown, not cropped</span>
      </div>
    </div>
    
      
    </div></div>
  </div></div>
</main>
<div class="toast" id="toast"></div>
<script>
const CSRF = "{{ csrf }}";
try{const _u=new URL(location.href);if(_u.searchParams.has('v')){_u.searchParams.delete('v');history.replaceState(null,'',_u.pathname+(_u.search?'?'+_u.searchParams.toString():'')+_u.hash);}}catch(e){}

const $ = id => document.getElementById(id);
const api = (u, o) => fetch(u, Object.assign({headers:{'Content-Type':'application/json','X-CSRF':CSRF}}, o||{})).then(r=>r.json());
const fmt = n => n>=1073741824 ? (n/1073741824).toFixed(1)+' GB' : n>=1048576 ? (n/1048576).toFixed(0)+' MB' : (n/1024).toFixed(0)+' KB';

function toast(msg){ const t=$('toast'); t.textContent=msg; t.classList.add('show'); clearTimeout(window._tt); window._tt=setTimeout(()=>t.classList.remove('show'),2200); }

const TITLES = {ov:['Overview','Live server telemetry'],term:['Terminal','Persistent root shell'],files:['Files','Browse and edit the file system'],
svc:['Services','systemd units'],dock:['Docker','Container control'],exec:['Console','Run one-off commands'],
apps:['Apps','Deploy and manage applications'],db:['Databases','MariaDB databases'],cron:['Cron','Scheduled jobs'],srv:['Servers','Split VPS containers'],
set:['Settings','Account and server details']};

document.querySelectorAll('#nav button').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('#nav button').forEach(x=>x.classList.remove('on'));
  b.classList.add('on');
  const t=b.dataset.t;
  ['ov','term','files','svc','dock','exec','apps','db','cron','srv','set'].forEach(k=>$('t-'+k).classList.toggle('hide',k!==t));
  $('title').textContent = TITLES[t][0];
  $('sub').textContent = TITLES[t][1];
  if(t==='svc') svcList();
  if(t==='dock') dockList();
  if(t==='files'){ if(!$('flist').dataset.loaded){ $('flist').dataset.loaded='1'; fsGo('/root'); } }
  if(t==='apps') appList();
  if(t==='db') dbList();
  if(t==='cron') cronList();
  if(t==='srv') tnLoad();
  if(t==='set') renderThemes();
  if(t==='term') setTimeout(termBoot,450);
});


async function tnLoad(){
  const box=$('tn-list'); if(!box) return;
  const r=await api('/api/tenants');
  const list=r.tenants||[];
  if(!list.length){ box.innerHTML='<div class="card">No servers yet.</div>'; return; }
  box.innerHTML=list.map(t=>{
    const dot=t.status==='RUNNING'?'ok':'bad';
    return '<div class="card"><h3>__ICON_services__'+t.name+' <span class="badge '+dot+'" style="margin-left:8px"><i class="dot"></i>'+t.status+'</span></h3>'+
      '<div class="kv" style="margin-top:8px"><dt>IP</dt><dd>'+(t.ip||'-')+'</dd>'+
      '<dt>CPU</dt><dd>'+(t.cpu||'-')+'</dd><dt>RAM</dt><dd>'+(t.ram||'-')+'</dd>'+
      '<dt>Disk</dt><dd>'+(t.disk||'-')+'</dd></div>'+
      '<div class="row" style="margin-top:12px;gap:6px;flex-wrap:wrap">'+
      '<button class="b" onclick="tnAct(\''+t.name+'\',\'start\')">Start</button>'+
      '<button class="b" onclick="tnAct(\''+t.name+'\',\'stop\')">Stop</button>'+
      '<button class="b" onclick="tnAct(\''+t.name+'\',\'restart\')">Restart</button>'+
      '<button class="b pri" onclick="window.open(\'/'+t.name+'/\',\'_blank\')">Open</button>'+
      '<button class="b" onclick="tnAct(\''+t.name+'\',\'reinstall\')">Reinstall</button>'+
      '<button class="b" onclick="tnAct(\''+t.name+'\',\'delete\')">Delete</button>'+
      '</div></div>';
  }).join('');
}
async function tnAct(n,a){
  if(a==='delete' && !confirm('Delete '+n+' permanently?')) return;
  if(a==='reinstall'){
    if(!confirm('Reinstall '+n+'? ALL data will be wiped.')) return;
    if(prompt('Type REINSTALL to confirm')!=='REINSTALL') return;
  }
  const body={name:n,action:a};
  if(a==='delete') body.confirm=n;
  const r=await api('/api/tenants/act',{method:'POST',body:JSON.stringify(body)});
  if(r.error) toast(r.error); else toast(n+' '+a);
  tnLoad();
}
async function tnCreate(){
  const name=$('tn-name').value.trim(), cpu=$('tn-cpu').value.trim(), ram=$('tn-ram').value.trim(), disk=$('tn-disk').value.trim();
  if(!name){ toast('Name required'); return; }
  toast('Creating '+name+'...');
  const r=await api('/api/tenants/create',{method:'POST',body:JSON.stringify({name:name,cpu:cpu,ram:ram,disk:disk})});
  if(r.error){ toast(r.error); return; }
  $('tn-name').value='';
  toast('Created'); tnLoad();
}
function termBoot(){ const f=$('termframe'); if(!f.dataset.loaded){ f.src=f.dataset.src; f.dataset.loaded='1'; } }
function termReload(){ const f=$('termframe'); f.dataset.loaded='1'; f.src=f.dataset.src+'?r='+Date.now(); }

const THEMES=[['midnight','Midnight','#3B82F6'],['graphite','Graphite','#8B5CF6'],['ocean','Ocean','#14B8A6'],['ember','Ember','#F97316']];
function applyTheme(t){ document.documentElement.setAttribute('data-theme', t); localStorage.setItem('xeisaas-theme', t); renderThemes(); }
function renderThemes(){
  const cur = localStorage.getItem('xeisaas-theme') || 'midnight';
  const box = $('themes'); if(!box) return;
  box.innerHTML = THEMES.map(function(t){
    const on = t[0]===cur;
    return '<button class="b'+(on?' pri':'')+'" onclick="applyTheme(\'' + t[0] + '\')">' +
      '<span style="width:11px;height:11px;border-radius:50%;background:' + t[2] + ';display:inline-block"></span>' + t[1] + '</button>';
  }).join('');
}
(function(){ const t = localStorage.getItem('xeisaas-theme'); if(t) document.documentElement.setAttribute('data-theme', t); })();
renderThemes();
function termOpen(){ window.open($('termframe').dataset.src,'_blank','noopener'); }

function fmtRate(v){
  if(v >= 1048576) return (v / 1048576).toFixed(1) + ' MB/s';
  if(v >= 1024) return (v / 1024).toFixed(0) + ' KB/s';
  return Math.round(v) + ' B/s';
}

async function stats(){
  try{
    const s = await fetch('/api/stats').then(r=>r.json());
    $('cpu').textContent = s.cpu.toFixed(1)+'%';
    $('cpub').style.width = Math.min(100,s.cpu)+'%';
    $('load').textContent = 'Load '+s.load.join(' · ')+'  ·  '+s.cores+' vCPU';
    $('mem').textContent = s.mem.percent.toFixed(1)+'%';
    $('memb').style.width = s.mem.percent+'%';
    $('memt').textContent = fmt(s.mem.used)+' of '+fmt(s.mem.total);
    $('disk').textContent = s.disk.percent.toFixed(1)+'%';
    $('diskb').style.width = s.disk.percent+'%';
    $('diskt').textContent = fmt(s.disk.used)+' of '+fmt(s.disk.total);
    $('up').textContent = s.uptime;
        $('net').textContent = 'Down '+s.net.recv+'  \u00b7  Up '+s.net.sent;
    try{
      if($('specCpu')){ $('specCpu').textContent = s.cores + ' vCPU'; if(s.cpu_model) $('specCpu').title = s.cpu_model; }
      if($('specRam')) $('specRam').textContent = fmt(s.mem.total);
      if($('specDisk')) $('specDisk').textContent = fmt(s.disk.total);
      var nowT = Date.now();
      if(window.__np && s.net && s.net.rx != null){
        var dt = (nowT - window.__np.t) / 1000;
        if(dt > 0.5){
          var rx = Math.max(0, (s.net.rx - window.__np.rx) / dt);
          var tx = Math.max(0, (s.net.tx - window.__np.tx) / dt);
          if($('specNet')) $('specNet').textContent = '\u2193 ' + fmtRate(rx) + '  \u00b7  \u2191 ' + fmtRate(tx);
          if($('specNet')) $('specNet').title = 'Total down ' + s.net.recv + ' \u00b7 up ' + s.net.sent;
          window.__np = {t: nowT, rx: s.net.rx, tx: s.net.tx};
        }
      } else if(s.net && s.net.rx != null){
        window.__np = {t: nowT, rx: s.net.rx, tx: s.net.tx};
      }
    }catch(e){}
    $('procs').innerHTML = s.procs.map(p=>`<tr><td class="num">${p.pid}</td><td>${p.name}</td><td class="num">${p.cpu.toFixed(1)}%</td><td class="num">${fmt(p.mem)}</td><td class="hint">${p.user}</td></tr>`).join('');
  }catch(e){}
}
setInterval(()=>{ if(!$('t-ov').classList.contains('hide')) stats(); },3000);
stats();

let cwd='/root';
let sel=new Set();
let items=[];

function escapeHtml(s){ return String(s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];}); }

async function fsGo(p){
  cwd = p || $('cwd').value; $('cwd').value = cwd;
  const r = await api('/api/fs?path='+encodeURIComponent(cwd));
  if(r.error){ toast(r.error); return; }
  items = r.items || []; sel = new Set();
  $('fcount').textContent = items.length + ' item' + (items.length===1?'':'s') + ' · ' + cwd;
  fsRender(); fsCrumbs(); updateSel();
}

function fsCrumbs(){
  const parts = cwd.split('/').filter(Boolean);
  let acc = '';
  const html = ['<span class="crumb" onclick="fsGo(\'/\')">/</span>'];
  parts.forEach(function(seg, i){
    acc += '/' + seg;
    const isLast = i === parts.length - 1;
    html.push('<span class="crumb-sep">/</span>');
    html.push('<span class="crumb' + (isLast ? ' cur' : '') + '" data-p="' + encodeURIComponent(acc) + '"' +
      (isLast ? '' : ' onclick="fsGo(decodeURIComponent(this.dataset.p))"') + '>' + escapeHtml(seg) + '</span>');
  });
  $('crumbs').innerHTML = html.join('');
}

function fsToggleAll(on){
  sel = on ? new Set(items.map(function(it){ return it.path; })) : new Set();
  updateSel();
}

function fsRender(){
  const F='<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M4 6h5l2 3h9v10a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1z"/></svg>';
  const G='<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M7 3h7l4 4v14H7z"/><path d="M14 3v4h4"/></svg>';
  $('flist').innerHTML = items.length ? items.map(function(it){
    const enc = encodeURIComponent(it.path);
    const checked = sel.has(it.path) ? ' checked' : '';
    return '<div class="ent" data-path="'+enc+'" data-dir="'+(it.dir?'1':'0')+'">'+
      '<span class="nm"><input type="checkbox"'+checked+' aria-label="Select '+escapeHtml(it.name)+'">'+
      (it.dir?F:G)+'<span>'+escapeHtml(it.name)+'</span></span>'+
      '<span class="sz">'+(it.dir?'':fmt(it.size))+'</span></div>';
  }).join('') : '<div class="empty">This folder is empty.</div>';
}

$('flist').onclick = function(e){
  const row = e.target.closest('.ent'); if(!row) return;
  const p = decodeURIComponent(row.dataset.path);
  if(e.target.tagName === 'INPUT'){ fsToggle(p, e.target.checked); return; }
  if(row.dataset.dir === '1') return fsGo(p);
  fsOpen(p);
};

function fsToggle(p, on){
  if(on) sel.add(p); else sel.delete(p);
  updateSel();
}
function updateSel(){
  const n = sel.size;
  $('selinfo').textContent = n ? (n + ' selected') : 'No selection';
  if($('btnDown')) $('btnDown').disabled = n !== 1;
  if($('btnRen')) $('btnRen').disabled = n !== 1;
  if($('btnDel')) $('btnDel').disabled = n === 0;
  const all = $('selall');
  if(all){ all.checked = n > 0 && n === items.length; all.indeterminate = n > 0 && n < items.length; }
  document.querySelectorAll('#flist .ent').forEach(function(r){
    const on = sel.has(decodeURIComponent(r.dataset.path));
    r.classList.toggle('sel', on);
    const cb = r.querySelector('input'); if(cb) cb.checked = on;
  });
}
function fsSelAll(){ items.forEach(function(it){ sel.add(it.path); }); updateSel(); }
function fsSelNone(){ sel = new Set(); updateSel(); }

async function fsOpen(p){
  const r = await api('/api/file?path='+encodeURIComponent(p));
  $('fname').textContent = p.split('/').pop();
  $('fname').title = p;
  $('ftext').value = r.content != null ? r.content : (r.error || '');
  $('ftext').dataset.path = p;
  sel = new Set([p]); updateSel();
}

async function fsSave(){
  const p=$('ftext').dataset.path; if(!p) return toast('Select a file first');
  const r=await api('/api/file',{method:'POST',body:JSON.stringify({path:p,content:$('ftext').value})});
  toast(r.ok?'File saved':'Could not save the file');
}

function fsDownload(){
  const p = Array.from(sel)[0]; if(!p) return;
  window.open('/download?path='+encodeURIComponent(p),'_blank');
}

async function fsRename(){
  const p = Array.from(sel)[0]; if(!p) return;
  const cur = p.split('/').pop();
  const name = prompt('Rename to', cur);
  if(!name || name === cur) return;
  const r = await api('/api/fs/rename',{method:'POST',body:JSON.stringify({path:p,name:name})});
  if(r.error) return toast(r.error);
  toast('Renamed'); fsGo(cwd);
}

async function fsDeleteSel(){
  const list = Array.from(sel); if(!list.length) return;
  if(!confirm('Delete ' + list.length + ' item' + (list.length===1?'':'s') + '? This cannot be undone.')) return;
  const r = await api('/api/fs/delete',{method:'POST',body:JSON.stringify({paths:list})});
  if(r.error) return toast(r.error);
  const editing = $('ftext').dataset.path;
  if(editing && list.indexOf(editing) >= 0){
    $('ftext').value=''; $('ftext').dataset.path=''; $('fname').textContent='Select a file to edit';
  }
  toast('Deleted'); fsGo(cwd);
}

async function fsMk(){ const n=prompt('New folder name'); if(!n) return;
  await api('/api/fs/mkdir',{method:'POST',body:JSON.stringify({path:cwd+'/'+n})}); fsGo(cwd); }
$('up').onchange = async e => {
  const f=e.target.files[0]; if(!f) return;
  const fd=new FormData(); fd.append('file',f); fd.append('dir',cwd); fd.append('csrf',CSRF);
  const r = await fetch('/api/upload',{method:'POST',body:fd});
  toast(r.ok?'Uploaded':'Upload failed'); fsGo(cwd); e.target.value='';
};

async function svcList(){
  const r = await api('/api/services');
  $('svcs').innerHTML = r.units.map(u=>`<tr>
    <td class="mono">${u.name}</td>
    <td><span class="pill ${u.active?'on':'off'}"><i></i>${u.active?'Running':'Stopped'}</span></td>
    <td class="hint">${u.enabled}</td>
    <td style="text-align:right;white-space:nowrap">
      <button class="b d" onclick="svcAct('${u.name}','restart')">Restart</button>
      <button class="b d" onclick="svcAct('${u.name}','start')">Start</button>
      <button class="b d" onclick="svcAct('${u.name}','stop')">Stop</button>
      <button class="b d" onclick="svcLog('${u.name}')">Logs</button>
    </td></tr>`).join('');
}
async function svcCheck(){ const u=$('unit').value.trim(); if(!u) return; await svcAct(u,'status'); }
async function svcAct(unit,action){
  const r = await api('/api/service',{method:'POST',body:JSON.stringify({unit,action})});
  if(r.output) $('svclog').textContent = r.output;
  if(r.error) toast(r.error);
  svcList();
}
async function svcLog(unit){ const r=await api('/api/service/logs?unit='+encodeURIComponent(unit)); $('svclog').textContent = r.output || r.error || ''; }

async function dockList(){
  const r = await api('/api/docker');
  if(r.error){ $('docks').innerHTML = `<tr><td colspan="4" class="empty">${r.error}</td></tr>`; return; }
  $('docks').innerHTML = r.items.length ? r.items.map(c=>`<tr>
    <td class="mono">${c.name}</td><td class="hint">${c.image}</td><td class="hint">${c.status}</td>
    <td style="text-align:right;white-space:nowrap">
      <button class="b d" onclick="dockAct('${c.id}','start')">Start</button>
      <button class="b d" onclick="dockAct('${c.id}','restart')">Restart</button>
      <button class="b d" onclick="dockAct('${c.id}','stop')">Stop</button>
      <button class="b d" onclick="dockLogs('${c.id}')">Logs</button>
    </td></tr>`).join('') : '<tr><td colspan="4" class="empty">No containers yet.</td></tr>';
}
async function dockAct(id,action){ await api('/api/docker',{method:'POST',body:JSON.stringify({id,action})}); dockList(); }
async function dockLogs(id){ const r=await api('/api/docker/logs?id='+id); $('docklog').textContent = r.output || ''; }

let aiCmd = { term: '', console: '' };

async function aiAsk(target){
  const p = $('ai-prompt-' + target).value.trim();
  if(!p) return toast('Describe what you want to do');
  const r = await api('/api/ai', { method:'POST', body: JSON.stringify({ prompt: p }) });
  if(r.error) return toast(r.error);
  aiCmd[target] = r.cmd;
  $('ai-cmd-' + target).textContent = r.cmd;
  $('ai-res-' + target).classList.remove('hide');
}
function aiCopy(t){ navigator.clipboard && navigator.clipboard.writeText(aiCmd[t]); toast('Copied'); }
function resetAi(t){
  aiCmd[t] = '';
  const res = $('ai-res-' + t); if(res) res.classList.add('hide');
  const cmd = $('ai-cmd-' + t); if(cmd) cmd.textContent = '';
  const p = $('ai-prompt-' + t); if(p) p.value = '';
  const out = $('ai-out-' + t); if(out){ out.classList.add('hide'); out.textContent = ''; }
}
function aiUse(t){
  if(!aiCmd[t]) return;
  $('cmd').value = aiCmd[t];
  resetAi(t);
  toast('Sent to console');
}
async function aiRun(t){
  if(!aiCmd[t]) return;
  if(t === 'console'){ $('cmd').value = aiCmd[t]; return execRun(); }
  const r = await api('/api/term/run', { method:'POST', body: JSON.stringify({ cmd: aiCmd[t] }) });
  if(r.error) return toast(r.error);
  resetAi(t);
  const det = $('ai-res-' + t) && $('ai-res-' + t).closest('details');
  if(det) det.open = false;
  toast('Running in terminal');
}


async function aiLoad(){
  const r = await api('/api/ai');
  if(!$('ai-base')) return;
  $('ai-base').value = r.base || '';
  $('ai-model').value = r.model || '';
  if(r.hasKey) {
    $('ai-key').placeholder = '••••••••';
    $('ai-status').classList.remove('hide');
  }
}
aiLoad();



async function execRun(){
  const c=$('cmd').value; if(!c.trim()) return;
  $('out').textContent='Running…';
  const r=await api('/api/exec',{method:'POST',body:JSON.stringify({cmd:c})});
  $('out').textContent = (r.stdout||'') + (r.stderr?('\n'+r.stderr):'') + (r.code?('\n[exit '+r.code+']'):'');
}
/* apps */
async function appList(){
  const r = await api('/api/apps');
  const items = r.items || [];
  $('apps').innerHTML = items.length ? items.map(a=>`<tr>
    <td><b>${a.name}</b><br><span class="hint mono">${a.cmd}</span></td>
    <td><span class="pill ${a.active?'on':'off'}"><i></i>${a.active?'Running':'Stopped'}</span></td>
    <td class="num">${a.port||'—'}</td>
    <td class="mono hint">${a.dir}</td>
    <td style="text-align:right;white-space:nowrap">
      <button class="b d" onclick="appAct('${a.id}','restart')">Restart</button>
      <button class="b d" onclick="appAct('${a.id}','start')">Start</button>
      <button class="b d" onclick="appAct('${a.id}','stop')">Stop</button>
      <button class="b d" onclick="appLogs('${a.id}')">Logs</button>
      <button class="b d" onclick="appDel('${a.id}','${a.name}')">Delete</button>
    </td></tr>`).join('') : '<tr><td colspan="5" class="empty">No applications yet. Create one above.</td></tr>';
}
async function appCreate(){
  const name=$('app-name').value.trim(), cmd=$('app-cmd').value.trim(), port=$('app-port').value.trim();
  if(!name||!cmd) return toast('Name and start command are required');
  const r=await api('/api/apps',{method:'POST',body:JSON.stringify({name,cmd,port})});
  if(r.error) return toast(r.error);
  $('app-name').value=$('app-cmd').value=$('app-port').value='';
  toast('Application created'); appList();
}
async function appAct(id,action){ const r=await api('/api/apps/action',{method:'POST',body:JSON.stringify({id,action})}); if(r.error) toast(r.error); appList(); }
async function appLogs(id){ const r=await api('/api/apps/logs?id='+id); $('applog').textContent = r.output||''; }
async function appDel(id,name){ if(!confirm('Delete application '+name+'?')) return; await api('/api/apps/delete',{method:'POST',body:JSON.stringify({id})}); toast('Application removed'); appList(); }

/* databases */
async function dbList(){
  const r=await api('/api/databases');
  const items=r.items||[];
  $('dbs').innerHTML = items.length ? items.map(d=>`<tr>
    <td class="mono">${d.name}</td><td class="num">${d.size}</td><td class="num">${d.tables}</td>
    <td style="text-align:right"><button class="b d" onclick="dbDrop('${d.name}')">Drop</button></td></tr>`).join('')
    : '<tr><td colspan="4" class="empty">No databases yet.</td></tr>';
}
async function dbCreate(){
  const name=$('db-name').value.trim(), user=$('db-user').value.trim()||name, pass=$('db-pass').value;
  if(!name||!pass) return toast('Database name and password are required');
  const r=await api('/api/databases',{method:'POST',body:JSON.stringify({name,user,pass})});
  if(r.error) return toast(r.error);
  $('db-name').value=$('db-user').value=$('db-pass').value='';
  toast('Database created'); dbList();
}
async function dbDrop(n){ if(!confirm('Drop database '+n+'? This cannot be undone.')) return;
  const r=await api('/api/databases/drop',{method:'POST',body:JSON.stringify({name:n})});
  if(r.error) toast(r.error); dbList(); }

/* cron */
async function cronList(){
  const r=await api('/api/cron');
  const items=r.items||[];
  $('crons').innerHTML = items.length ? items.map((c,i)=>`<tr>
    <td class="mono">${c.schedule}</td><td class="mono hint">${c.cmd}</td>
    <td style="text-align:right"><button class="b d" onclick="cronDel(${i})">Remove</button></td></tr>`).join('')
    : '<tr><td colspan="3" class="empty">No cron jobs.</td></tr>';
}
async function cronAdd(){
  const expr=$('cron-expr').value.trim(), cmd=$('cron-cmd').value.trim();
  if(!expr||!cmd) return toast('Schedule and command are required');
  const r=await api('/api/cron',{method:'POST',body:JSON.stringify({expr,cmd})});
  if(r.error) return toast(r.error);
  $('cron-cmd').value=''; toast('Cron job added'); cronList();
}
async function cronDel(i){ const r=await api('/api/cron/delete',{method:'POST',body:JSON.stringify({index:i})}); if(r.error) toast(r.error); cronList(); }

$('logo-up').onchange = async (e) => {
  const f = e.target.files[0]; if(!f) return;
  const fd = new FormData(); fd.append('file', f); fd.append('csrf', CSRF);
  const r = await fetch('/api/logo', { method:'POST', body: fd });
  if (r.ok) { toast('Logo updated'); setTimeout(()=>location.reload(), 600); }
  else { const j = await r.json().catch(()=>({})); toast(j.error || 'Upload failed'); }
};

async function savePass(){  const cur=$('pw-cur').value, nw=$('pw-new').value, rp=$('pw-rep').value;
  if(!cur||!nw) return toast('Fill all fields');
  if(nw!==rp) return toast('Passwords do not match');
  const r=await api('/api/passwd',{method:'POST',body:JSON.stringify({current:cur,new:nw})});
  if(r.ok){ toast('Password updated'); $('pw-cur').value=$('pw-new').value=$('pw-rep').value=''; }
  else toast(r.error||'Could not update');
}
</script></body></html>"""

@app.route('/')
@need_auth
def index():
    if not session.get('csrf'):
        session['csrf'] = secrets.token_hex(24)
    page = PAGE
    for k in ICON:
        page = page.replace('__ICON_' + k + '__', svg(k))
    page = page.replace('__TERMPATH__', os.environ.get('XEISAAS_TERM_PATH', 'term/'))
    page = page.replace('__HOSTNAME__', socket.gethostname())
    page = page.replace('__DOMAIN__', (request.host or '').split(':')[0] or 'localhost')
    return render_template_string(page, csrf=session['csrf'])

@app.route('/api/check')
def api_check():
    if session.get('auth'):
        return ('', 204)
    return ('', 401)

ASSETS_DIR = BASE / 'assets'

@app.route('/logo-icon')
def logo_icon():
    p = ASSETS_DIR / 'logo-icon.png'
    if p.exists():
        return send_file(str(p), max_age=0)
    return redirect('/logo')

@app.route('/logo')
def logo():
    for ext in ('png', 'jpg', 'jpeg', 'webp'):
        p = ASSETS_DIR / ('logo.' + ext)
        if p.exists():
            return send_file(str(p), max_age=0)
    abort(404)

@app.route('/api/logo', methods=['POST'])
@need_auth
def api_logo():
    need_csrf()
    f = request.files.get('file')
    if not f:
        return jsonify({'error': 'No file'}), 400
    ext = (f.filename.rsplit('.', 1)[-1] or '').lower()
    if ext == 'jpeg':
        ext = 'jpg'
    if ext not in ('png', 'jpg', 'webp'):
        return jsonify({'error': 'Use PNG, JPG or WEBP'}), 400
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    for old in ASSETS_DIR.glob('logo.*'):
        old.unlink()
    f.save(str(ASSETS_DIR / ('logo.' + ext)))
    return jsonify({'ok': True})


import sqlite3 as _sq
_OCM_DB = "/var/lib/docker/volumes/opencode-manager_opencode-data/_data/opencode.db"
_OCM_CACHE = {"t": 0, "n": None}

@app.route("/api/ocm/count")
def api_ocm_count():
    if request.args.get("t") != "ocm_9f3a1c7b2e6d4a58c2e7":
        return jsonify({"error": "forbidden"}), 403
    now = time.time()
    if _OCM_CACHE["n"] is not None and now - _OCM_CACHE["t"] < 30:
        return jsonify({"projects": _OCM_CACHE["n"]})
    try:
        con = _sq.connect("file:" + _OCM_DB + "?mode=ro", uri=True)
        n = con.execute("select count(*) from repos").fetchone()[0]
        con.close()
    except Exception as e:
        return jsonify({"error": str(e)[:100]}), 500
    _OCM_CACHE["t"] = now
    _OCM_CACHE["n"] = n
    return jsonify({"projects": n})


_CPU_MODEL = {"v": None}


def _cpu_model():
    if _CPU_MODEL["v"] is None:
        v = ""
        try:
            with open("/proc/cpuinfo") as f:
                for ln in f:
                    if ln.startswith("model name"):
                        v = ln.split(":", 1)[1].strip()
                        break
        except Exception:
            pass
        _CPU_MODEL["v"] = v
    return _CPU_MODEL["v"]


@app.route('/api/stats')
@need_auth
def api_stats():
    vm = psutil.virtual_memory()
    du = psutil.disk_usage('/')
    net = psutil.net_io_counters()
    up = int(time.time() - psutil.boot_time())
    d, h, m = up // 86400, (up % 86400) // 3600, (up % 3600) // 60
    procs = []
    for p in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_info', 'username']):
        try:
            procs.append({'pid': p.info['pid'], 'name': (p.info['name'] or '')[:24],
                          'cpu': p.info['cpu_percent'] or 0,
                          'mem': p.info['memory_info'].rss if p.info['memory_info'] else 0,
                          'user': p.info['username'] or ''})
        except Exception:
            pass
    procs.sort(key=lambda x: (x['cpu'], x['mem']), reverse=True)
    return jsonify({
        'cpu': psutil.cpu_percent(interval=None),
        'cores': psutil.cpu_count(),
        'load': [round(x, 2) for x in os.getloadavg()],
        'mem': {'percent': vm.percent, 'used': vm.used, 'total': vm.total},
        'disk': {'percent': du.percent, 'used': du.used, 'total': du.total},
        'uptime': f'{d}d {h}h {m}m',
        'net': {'recv': f"{net.bytes_recv / 1e9:.1f} GB", 'sent': f"{net.bytes_sent / 1e9:.1f} GB",
                'rx': net.bytes_recv, 'tx': net.bytes_sent},
        'cpu_model': _cpu_model(),
        'procs': procs[:8],
    })

@app.route('/api/fs')
@need_auth
def api_fs():
    p = abs_path(request.args.get('path', '/root'))
    if not p.exists():
        return jsonify({'error': 'Path not found'}), 404
    if not p.is_dir():
        return jsonify({'error': 'Not a directory'}), 400
    items = []
    try:
        for e in sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
            try:
                items.append({'name': e.name, 'path': str(e), 'dir': e.is_dir(),
                              'size': 0 if e.is_dir() else e.stat().st_size})
            except Exception:
                continue
    except PermissionError:
        return jsonify({'error': 'Permission denied'}), 403
    return jsonify({'path': str(p), 'items': items})

@app.route('/api/file', methods=['GET', 'POST'])
@need_auth
def api_file():
    if request.method == 'GET':
        p = abs_path(request.args.get('path'))
        if not p.is_file():
            return jsonify({'error': 'Not a file'}), 400
        try:
            data = p.read_bytes()[:1024 * 1024]
            return jsonify({'content': data.decode('utf-8', 'replace')})
        except Exception as e:
            return jsonify({'error': str(e)}), 400
    need_csrf()
    d = request.get_json() or {}
    p = abs_path(d.get('path'))
    p.write_text(d.get('content', ''))
    return jsonify({'ok': True})

@app.route('/api/fs/mkdir', methods=['POST'])
@need_auth
def api_mkdir():
    need_csrf()
    d = request.get_json() or {}
    abs_path(d.get('path')).mkdir(parents=True, exist_ok=True)
    return jsonify({'ok': True})

@app.route('/api/fs/delete', methods=['POST'])
@need_auth
def api_delete():
    need_csrf()
    d = request.get_json() or {}
    p = abs_path(d.get('path'))
    if str(p) in ('/', '/root'):
        return jsonify({'error': 'Refused'}), 400
    subprocess.run(['rm', '-rf', str(p)])
    return jsonify({'ok': True})

@app.route('/api/upload', methods=['POST'])
@need_auth
def api_upload():
    need_csrf()
    f = request.files.get('file')
    d = abs_path(request.form.get('dir', '/root'))
    if not f:
        return jsonify({'error': 'No file'}), 400
    f.save(str(d / f.filename))
    return jsonify({'ok': True})

@app.route('/download')
@need_auth
def download():
    p = abs_path(request.args.get('path'))
    if not p.is_file():
        abort(404)
    return send_file(str(p), as_attachment=True)

@app.route('/api/services')
@need_auth
def api_services():
    units = ['nginx', 'mariadb', 'redis-server', 'php8.3-fpm', 'docker', 'xeisaas-ttyd', 'xeisaas', 'cloudflared']
    out = []
    for u in units:
        _, a, _ = run(f'systemctl is-active {u}')
        _, e, _ = run(f'systemctl is-enabled {u} 2>/dev/null')
        out.append({'name': u, 'active': a.strip() == 'active', 'enabled': e.strip() or 'n/a'})
    return jsonify({'units': out})

@app.route('/api/service', methods=['POST'])
@need_auth
def api_service():
    need_csrf()
    d = request.get_json() or {}
    unit = d.get('unit', '')
    action = d.get('action', 'status')
    if not UNIT_RE.match(unit):
        return jsonify({'error': 'Invalid unit name'}), 400
    if action not in ('start', 'stop', 'restart', 'status', 'enable', 'disable'):
        return jsonify({'error': 'Invalid action'}), 400
    _, o, e = run(f'systemctl {action} {unit} 2>&1', timeout=60)
    return jsonify({'output': (o + e).strip() or action + ' completed'})

@app.route('/api/service/logs')
@need_auth
def api_service_logs():
    unit = request.args.get('unit', '')
    if not UNIT_RE.match(unit):
        return jsonify({'error': 'Invalid unit name'}), 400
    _, o, e = run(f'journalctl -u {unit} -n 80 --no-pager 2>&1')
    return jsonify({'output': o or e})

@app.route('/api/docker')
@need_auth
def api_docker():
    code, o, e = run("docker ps -a --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}'")
    if code != 0:
        return jsonify({'error': (e or 'Docker is not available').strip().splitlines()[0]})
    items = []
    for line in o.strip().splitlines():
        parts = line.split('|')
        if len(parts) == 4:
            items.append({'id': parts[0], 'name': parts[1], 'image': parts[2], 'status': parts[3]})
    return jsonify({'items': items})

@app.route('/api/docker', methods=['POST'])
@need_auth
def api_docker_act():
    need_csrf()
    d = request.get_json() or {}
    cid = re.sub(r'[^a-zA-Z0-9_.-]', '', d.get('id', ''))
    action = d.get('action', '')
    if not cid or action not in ('start', 'stop', 'restart', 'rm'):
        return jsonify({'error': 'Invalid request'}), 400
    _, o, e = run(f'docker {action} {cid} 2>&1', timeout=60)
    return jsonify({'output': (o + e).strip()})

@app.route('/api/docker/logs')
@need_auth
def api_docker_logs():
    cid = re.sub(r'[^a-zA-Z0-9_.-]', '', request.args.get('id', ''))
    _, o, e = run(f'docker logs --tail 100 {cid} 2>&1')
    return jsonify({'output': o or e})

@app.route('/api/exec', methods=['POST'])
@need_auth
def api_exec():
    need_csrf()
    d = request.get_json() or {}
    cmd = d.get('cmd', '')
    if not cmd.strip():
        return jsonify({'error': 'Empty command'}), 400
    code, o, e = run(cmd, timeout=SHELL_TIMEOUT)
    return jsonify({'code': code, 'stdout': o[-40000:], 'stderr': e[-20000:]})

@app.route('/api/passwd', methods=['POST'])
@need_auth
def api_passwd():
    need_csrf()
    d = request.get_json() or {}
    cur = hashlib.sha256(d.get('current', '').encode()).hexdigest()
    if cur != CFG['password_sha']:
        return jsonify({'error': 'Current password is incorrect'}), 403
    new = d.get('new', '')
    if len(new) < 6:
        return jsonify({'error': 'Use at least 6 characters'}), 400
    CFG['password_sha'] = hashlib.sha256(new.encode()).hexdigest()
    CONF.write_text(json.dumps(CFG, indent=2))
    return jsonify({'ok': True})

APPS = BASE / 'apps.json'
DB_RE = re.compile(r'^[A-Za-z0-9_]{1,48}$')

def load_apps():
    try:
        return json.loads(APPS.read_text())
    except Exception:
        return []

def save_apps(items):
    APPS.write_text(json.dumps(items, indent=2))

def slugify(s):
    s = re.sub(r'[^a-zA-Z0-9]+', '-', s).strip('-').lower()
    return s or 'app'

@app.route('/api/apps')
@need_auth
def api_apps():
    items = []
    for a in load_apps():
        _, out, _ = run('systemctl is-active ' + shlex.quote(a['unit']))
        item = dict(a)
        item['active'] = out.strip() == 'active'
        items.append(item)
    return jsonify({'items': items})

@app.route('/api/apps', methods=['POST'])
@need_auth
def api_apps_create():
    need_csrf()
    d = request.get_json() or {}
    name = (d.get('name') or '').strip()[:40]
    cmd = (d.get('cmd') or '').strip()
    port = re.sub(r'[^0-9]', '', str(d.get('port') or ''))[:5]
    if not name or not cmd:
        return jsonify({'error': 'Name and start command are required'}), 400
    apps = load_apps()
    slug = base = slugify(name)
    i = 2
    ids = {a['id'] for a in apps}
    while slug in ids:
        slug = f'{base}-{i}'
        i += 1
    adir = Path('/srv/apps') / slug
    adir.mkdir(parents=True, exist_ok=True)
    start = adir / 'start.sh'
    start.write_text('#!/bin/bash\ncd ' + shlex.quote(str(adir)) + '\nexec ' + cmd + '\n')
    os.chmod(start, 0o755)
    unit = 'xeisaas-app-' + slug
    svc = (
        '[Unit]\nDescription=XEISAAS App ' + name + '\nAfter=network.target\n\n'
        '[Service]\nType=simple\nWorkingDirectory=' + str(adir) + '\n'
        'Environment=PORT=' + (port or '3000') + '\n'
        'ExecStart=/bin/bash ' + str(start) + '\n'
        'Restart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n'
    )
    Path(f'/etc/systemd/system/{unit}.service').write_text(svc)
    run('systemctl daemon-reload')
    run(f'systemctl enable --now {unit} >/dev/null 2>&1', timeout=60)
    apps.append({'id': slug, 'name': name, 'cmd': cmd, 'port': port, 'dir': str(adir), 'unit': unit})
    save_apps(apps)
    return jsonify({'ok': True})

@app.route('/api/apps/action', methods=['POST'])
@need_auth
def api_apps_action():
    need_csrf()
    d = request.get_json() or {}
    app = next((a for a in load_apps() if a['id'] == d.get('id')), None)
    if not app:
        return jsonify({'error': 'Unknown application'}), 404
    act = d.get('action')
    if act not in ('start', 'stop', 'restart'):
        return jsonify({'error': 'Invalid action'}), 400
    if act == 'start':
        run(f'systemctl enable {app["unit"]} >/dev/null 2>&1')
    if act == 'stop':
        run(f'systemctl disable {app["unit"]} >/dev/null 2>&1')
    _, o, e = run(f'systemctl {act} {app["unit"]} 2>&1', timeout=60)
    return jsonify({'output': (o + e).strip()})

@app.route('/api/apps/logs')
@need_auth
def api_apps_logs():
    app = next((a for a in load_apps() if a['id'] == request.args.get('id')), None)
    if not app:
        return jsonify({'error': 'Unknown application'}), 404
    _, o, e = run(f'journalctl -u {app["unit"]} -n 120 --no-pager 2>&1')
    return jsonify({'output': o or e})

@app.route('/api/apps/delete', methods=['POST'])
@need_auth
def api_apps_delete():
    need_csrf()
    d = request.get_json() or {}
    apps = load_apps()
    app = next((a for a in apps if a['id'] == d.get('id')), None)
    if not app:
        return jsonify({'error': 'Unknown application'}), 404
    run(f'systemctl disable --now {app["unit"]} >/dev/null 2>&1', timeout=60)
    Path(f'/etc/systemd/system/{app["unit"]}.service').unlink(missing_ok=True)
    run('systemctl daemon-reload')
    save_apps([a for a in apps if a['id'] != app['id']])
    return jsonify({'ok': True})

@app.route('/api/databases')
@need_auth
def api_databases():
    code, out, err = run("mysql -N -B -e \"SELECT s.schema_name, IFNULL(ROUND(SUM(t.data_length+t.index_length)/1048576,1),0), COUNT(t.table_name) FROM information_schema.schemata s LEFT JOIN information_schema.tables t ON t.table_schema = s.schema_name WHERE s.schema_name NOT IN ('information_schema','performance_schema','mysql','sys') GROUP BY s.schema_name ORDER BY s.schema_name;\"")
    if code != 0:
        return jsonify({'error': (err or 'MySQL is not available').strip().splitlines()[0]})
    items = []
    for line in out.strip().splitlines():
        p = line.split('\t')
        if len(p) == 3:
            items.append({'name': p[0], 'size': p[1] + ' MB', 'tables': p[2]})
    return jsonify({'items': items})

@app.route('/api/databases', methods=['POST'])
@need_auth
def api_databases_create():
    need_csrf()
    d = request.get_json() or {}
    name = (d.get('name') or '').strip()
    user = (d.get('user') or name).strip()
    pwd = d.get('pass') or ''
    if not DB_RE.match(name) or not DB_RE.match(user):
        return jsonify({'error': 'Use letters, numbers and underscore only'}), 400
    if len(pwd) < 4:
        return jsonify({'error': 'Password is too short'}), 400
    safe = pwd.replace('\\', '\\\\').replace("'", "\\'")
    sql = (
        f"CREATE DATABASE IF NOT EXISTS `{name}`;"
        f"CREATE USER IF NOT EXISTS '{user}'@'localhost' IDENTIFIED BY '{safe}';"
        f"GRANT ALL PRIVILEGES ON `{name}`.* TO '{user}'@'localhost';FLUSH PRIVILEGES;"
    )
    code, o, e = run('mysql -e ' + shlex.quote(sql))
    if code != 0:
        return jsonify({'error': (e or o).strip().splitlines()[-1]}), 400
    return jsonify({'ok': True})

@app.route('/api/databases/drop', methods=['POST'])
@need_auth
def api_databases_drop():
    need_csrf()
    name = ((request.get_json() or {}).get('name') or '').strip()
    if not DB_RE.match(name):
        return jsonify({'error': 'Invalid database name'}), 400
    code, o, e = run('mysql -e ' + shlex.quote(f'DROP DATABASE IF EXISTS `{name}`;'))
    if code != 0:
        return jsonify({'error': (e or o).strip()}), 400
    return jsonify({'ok': True})

def cron_items():
    _, out, _ = run('crontab -l 2>/dev/null')
    items = []
    for line in out.splitlines():
        s = line.strip()
        if not s or s.startswith('#'):
            continue
        p = s.split(None, 5)
        if len(p) == 6:
            items.append({'schedule': ' '.join(p[:5]), 'cmd': p[5], 'raw': s})
    return items

@app.route('/api/cron')
@need_auth
def api_cron():
    return jsonify({'items': [{'schedule': i['schedule'], 'cmd': i['cmd']} for i in cron_items()]})

@app.route('/api/cron', methods=['POST'])
@need_auth
def api_cron_add():
    need_csrf()
    d = request.get_json() or {}
    expr = ' '.join((d.get('expr') or '').split())
    cmd = (d.get('cmd') or '').strip()
    if len(expr.split()) != 5:
        return jsonify({'error': 'Schedule needs 5 fields (min hour day month weekday)'}), 400
    if not cmd:
        return jsonify({'error': 'Command is required'}), 400
    _, cur, _ = run('crontab -l 2>/dev/null')
    body = (cur.rstrip('\n') + '\n' if cur.strip() else '') + f'{expr} {cmd}\n'
    tmp = Path('/tmp/xeisaas-cron.txt')
    tmp.write_text(body)
    code, o, e = run(f'crontab {tmp}; rm -f {tmp}')
    if code != 0:
        return jsonify({'error': (e or o).strip()}), 400
    return jsonify({'ok': True})

@app.route('/api/cron/delete', methods=['POST'])
@need_auth
def api_cron_delete():
    need_csrf()
    idx = (request.get_json() or {}).get('index')
    items = cron_items()
    if not isinstance(idx, int) or idx < 0 or idx >= len(items):
        return jsonify({'error': 'Invalid index'}), 400
    keep = [i['raw'] for n, i in enumerate(items) if n != idx]
    tmp = Path('/tmp/xeisaas-cron.txt')
    tmp.write_text('\n'.join(keep) + ('\n' if keep else ''))
    code, o, e = run(f'crontab {tmp}; rm -f {tmp}')
    if code != 0:
        return jsonify({'error': (e or o).strip()}), 400
    return jsonify({'ok': True})

def ai_conf():
    return CFG.get('ai') or {}

@app.route('/api/ai/save', methods=['POST'])
@need_auth
def api_ai_save():
    need_csrf()
    d = request.get_json() or {}
    CFG['ai'] = {
        'base': (d.get('base') or '').strip(),
        'model': (d.get('model') or '').strip(),
        'key': (d.get('key') or '').strip() or (ai_conf().get('key') or ''),
    }
    CONF.write_text(json.dumps(CFG, indent=2))
    return jsonify({'ok': True, 'base': CFG['ai']['base'], 'model': CFG['ai']['model'], 'hasKey': bool(CFG['ai']['key'])})

@app.route('/api/ai')
@need_auth
def api_ai_info():
    c = ai_conf()
    return jsonify({'base': c.get('base', ''), 'model': c.get('model', ''), 'hasKey': bool(c.get('key'))})

@app.route('/api/ai', methods=['POST'])
@need_auth
def api_ai():
    need_csrf()
    d = request.get_json() or {}
    prompt = (d.get('prompt') or '').strip()
    if not prompt:
        return jsonify({'error': 'Describe what you want to do'}), 400
    c = ai_conf()
    if not c.get('base') or not c.get('model'):
        return jsonify({'error': 'Configure the AI helper first (Settings -> AI helper)'}), 400
    payload = json.dumps({
        'model': c['model'],
        'temperature': 0.2,
        'messages': [
            {'role': 'system', 'content': 'You are a Linux shell assistant. Reply with ONLY one shell command. No markdown fences, no explanations.'},
            {'role': 'user', 'content': prompt},
        ],
    }).encode()
    headers = {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'User-Agent': 'xeisaas/1.0',
    }
    if c.get('key'):
        headers['Authorization'] = 'Bearer ' + c['key']
    req = urllib.request.Request(c['base'].rstrip('/') + '/chat/completions', data=payload, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            j = json.loads(resp.read().decode('utf-8'))
        cmd = j['choices'][0]['message']['content'].strip()
        cmd = re.sub(r'^```[a-zA-Z]*\s*', '', cmd)
        cmd = re.sub(r'```$', '', cmd).strip()
        return jsonify({'cmd': cmd})
    except Exception as e:
        return jsonify({'error': str(e)[:300]}), 502

@app.route('/api/term/run', methods=['POST'])
@need_auth
def api_term_run():
    need_csrf()
    d = request.get_json() or {}
    cmd = (d.get('cmd') or '').strip()
    if not cmd:
        return jsonify({'error': 'Empty command'}), 400
    try:
        subprocess.run(['tmux', 'send-keys', '-t', 'main', '-l', '--', cmd], timeout=10, check=False)
        subprocess.run(['tmux', 'send-keys', '-t', 'main', 'Enter'], timeout=10, check=False)
        return jsonify({'ok': True})
    except Exception as e:
        return jsonify({'error': str(e)[:200]}), 500



TENANT_RE = re.compile(r'^[a-z][a-z0-9-]{0,20}$')

@app.route('/api/tenants')
@need_auth
def api_tenants():
    code, out, err = run("lxc list --format json", timeout=25)
    try:
        items = json.loads(out or '[]')
    except Exception:
        items = []
    res = []
    for it in items:
        name = it.get('name', '')
        status = (it.get('status', '') or '').upper()
        ip = ''
        try:
            for a in it['state']['network']['eth0']['addresses']:
                if a.get('family') == 'inet':
                    ip = a.get('address', '')
                    break
        except Exception:
            pass
        _, cfg, _ = run("lxc config show --expanded %s 2>/dev/null" % name, timeout=10)
        cpu = ram = ''
        for line in cfg.splitlines():
            if 'limits.cpu:' in line:
                cpu = line.split(':', 1)[1].strip().strip('"')
            if 'limits.memory:' in line:
                ram = line.split(':', 1)[1].strip().strip('"')
        _, df, _ = run("lxc exec %s -- df -B1 / 2>/dev/null | tail -1" % name, timeout=10)
        disk = ''
        parts = df.split()
        if len(parts) >= 4:
            try:
                disk = '%dG / %dG used' % (int(parts[1]) // (1024**3), int(parts[2]) // (1024**3))
            except Exception:
                disk = ''
        res.append({'name': name, 'status': status, 'ip': ip, 'cpu': cpu, 'ram': ram, 'disk': disk})
    return jsonify({'tenants': res})

@app.route('/api/tenants/act', methods=['POST'])
@need_auth
def api_tenants_act():
    need_csrf()
    d = request.get_json() or {}
    name = (d.get('name') or '').strip()
    action = d.get('action') or ''
    if not TENANT_RE.match(name):
        return jsonify({'error': 'Invalid name'}), 400
    if action not in ('start', 'stop', 'restart', 'delete', 'reinstall'):
        return jsonify({'error': 'Invalid action'}), 400
    if action == 'delete' and d.get('confirm') != name:
        return jsonify({'error': 'Type the name to confirm'}), 400
    if action == 'reinstall':
        code, out, err = run('systemd-run --unit=rein-%s-%d --collect /usr/local/bin/xeisaas-reinstall.sh %s' % (name, int(time.time()), name), timeout=15)
        return jsonify({'ok': code == 0, 'error': (err or out).strip()[:300]})
    cmd = 'lxc %s %s' % (action, name)
    if action == 'delete':
        cmd += ' --force'
    code, out, err = run(cmd, timeout=90)
    return jsonify({'ok': code == 0, 'error': (err or out).strip()[:300]})

@app.route('/api/tenants/create', methods=['POST'])
@need_auth
def api_tenants_create():
    need_csrf()
    d = request.get_json() or {}
    name = (d.get('name') or '').strip()
    cpu = str(d.get('cpu') or '1')
    ram = str(d.get('ram') or '2GiB')
    disk = str(d.get('disk') or '30GB')
    if not TENANT_RE.match(name):
        return jsonify({'error': 'Invalid name (lowercase, a-z0-9-)'}), 400
    code, out, err = run("lxc launch ubuntu:22.04 %s -p default -p t2g -d root,size=%s" % (name, disk), timeout=110)
    if code != 0:
        return jsonify({'error': (err or out).strip()[:300]}), 500
    run("lxc config set %s limits.cpu %s" % (name, cpu), timeout=10)
    run("lxc config set %s limits.memory %s" % (name, ram), timeout=10)
    return jsonify({'ok': True})


import threading as _bk_thread

_BK_DIR = Path('/root/backups')
_BK = {'running': False, 'kind': '', 'error': '', 'file': ''}


def _bk_worker(kind, path):
    err = ''
    try:
        if kind == 'full':
            cmd = ['tar', '-czf', path, '--ignore-failed-read',
                   '--exclude=/proc', '--exclude=/sys', '--exclude=/dev', '--exclude=/run',
                   '--exclude=/tmp', '--exclude=/var/cache', '--exclude=/var/lib/docker/overlay2',
                   '--exclude=/root/backups', '--exclude=/swapfile', '--one-file-system',
                   '-C', '/', '.']
        else:
            cmd = ['tar', '-czf', path, '--ignore-failed-read',
                   '--exclude=/root/backups', '-C', '/',
                   'etc', 'root', 'srv', 'var/www', 'home', 'opt']
        r = subprocess.run(cmd, timeout=6 * 3600, capture_output=True)
        if r.returncode not in (0, 1):
            err = (r.stderr or b'').decode('utf-8', 'ignore')[-200:]
    except Exception as e:
        err = str(e)[:200]
    _BK['running'] = False
    _BK['error'] = err
    _BK['file'] = path if not err else ''


@app.route('/api/backup', methods=['POST'])
@need_auth
def api_backup():
    need_csrf()
    d = request.get_json() or {}
    kind = 'full' if d.get('type') == 'full' else 'files'
    if _BK['running']:
        return jsonify({'error': 'A backup is already running'}), 400
    _BK_DIR.mkdir(parents=True, exist_ok=True)
    ts = time.strftime('%Y%m%d-%H%M%S')
    path = str(_BK_DIR / (kind + '-' + ts + '.tar.gz'))
    _BK.update({'running': True, 'kind': kind, 'error': '', 'file': ''})
    _bk_thread.Thread(target=_bk_worker, args=(kind, path), daemon=True).start()
    return jsonify({'ok': True, 'path': path})


@app.route('/api/backups')
@need_auth
def api_backups():
    _BK_DIR.mkdir(parents=True, exist_ok=True)
    items = []
    try:
        files = sorted(_BK_DIR.glob('*.tar.gz'), key=lambda x: x.stat().st_mtime, reverse=True)[:40]
    except Exception:
        files = []
    for f in files:
        try:
            st = f.stat()
            items.append({'name': f.name,
                          'size': ('%.1f GB' % (st.st_size / 1073741824.0)) if st.st_size >= 1073741824 else ('%d MB' % max(1, st.st_size // 1048576)),
                          'mtime': time.strftime('%Y-%m-%d %H:%M', time.localtime(st.st_mtime))})
        except Exception:
            pass
    return jsonify({'items': items, 'running': bool(_BK['running']), 'error': _BK.get('error', '')})


@app.route('/api/backup/delete', methods=['POST'])
@need_auth
def api_backup_delete():
    need_csrf()
    d = request.get_json() or {}
    n = (d.get('name') or '')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+\.tar\.gz', n):
        return jsonify({'error': 'Bad name'}), 400
    f = _BK_DIR / n
    try:
        if f.exists():
            f.unlink()
    except Exception as e:
        return jsonify({'error': str(e)[:120]}), 400
    return jsonify({'ok': True})


if __name__ == '__main__':
    from waitress import serve
    serve(app, host='127.0.0.1', port=int(os.environ.get('PORT', '8080')), threads=8)
