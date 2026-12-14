import os, json, time, subprocess, hashlib, secrets, functools, socket, shutil, urllib.request
from pathlib import Path
from flask import Flask, request, session, redirect, jsonify, render_template_string, send_file, abort
import psutil

BASE = os.environ.get('BASE', '')
NAME = os.environ.get('TNAME', 'tenant')
CONF = Path('/etc/tenant-panel.json')
cfg = json.loads(CONF.read_text())
BK = Path('/var/backups/tenant'); BK.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.secret_key = cfg['secret']
app.config.update(SESSION_COOKIE_PATH=(BASE or '/'), SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax')
app.config['MAX_CONTENT_LENGTH'] = 512 * 1024 * 1024

def need_auth(f):
    @functools.wraps(f)
    def w(*a, **k):
        if not session.get('auth'):
            if request.path.startswith(BASE + '/api/') or request.path == BASE + '/api/check':
                return jsonify({'error': 'auth'}), 401
            return redirect(BASE + '/login')
        return f(*a, **k)
    return w

def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, '', 'timeout'
    except Exception as e:
        return 1, '', str(e)

LOGIN = '''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>__NAME__ · sign in</title>
<style>
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;display:grid;place-items:center;font:400 15px/1.55 "Segoe UI",system-ui,sans-serif;color:#f6f3ff;background:#08071a;overflow:hidden}
body:before{content:"";position:fixed;inset:-30%;background:
 radial-gradient(38% 40% at 18% 22%,rgba(139,92,246,.55),transparent 62%),
 radial-gradient(34% 38% at 82% 18%,rgba(244,63,94,.40),transparent 60%),
 radial-gradient(40% 44% at 55% 92%,rgba(34,211,238,.30),transparent 62%);
 filter:blur(18px);animation:drift 16s ease-in-out infinite alternate}
@keyframes drift{from{transform:translate3d(-2%,-1%,0) scale(1)}to{transform:translate3d(2%,2%,0) scale(1.06)}}
.card{position:relative;width:min(390px,92vw);padding:34px 30px 26px;border-radius:24px;
 background:linear-gradient(180deg,rgba(255,255,255,.09),rgba(255,255,255,.02)),rgba(17,15,38,.62);
 border:1px solid rgba(255,255,255,.12);backdrop-filter:blur(22px) saturate(140%);
 box-shadow:0 40px 100px -40px rgba(0,0,0,.9),0 0 0 1px rgba(255,255,255,.03) inset}
.card:before{content:"";position:absolute;inset:-1px;border-radius:24px;padding:1px;background:linear-gradient(135deg,rgba(139,92,246,.7),rgba(244,63,94,.35),transparent 60%);
 -webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask-composite:exclude;pointer-events:none}
.mono{width:52px;height:52px;border-radius:16px;display:grid;place-items:center;font-weight:700;font-size:22px;
 background:linear-gradient(135deg,#8b5cf6,#f43f5e);color:#fff;box-shadow:0 12px 30px -12px rgba(139,92,246,.9);margin-bottom:16px}
h1{margin:0;font-size:24px;letter-spacing:-.02em}
h1 span{background:linear-gradient(90deg,#c4b5fd,#fda4af);-webkit-background-clip:text;background-clip:text;color:transparent}
.pill{display:inline-flex;align-items:center;gap:6px;margin-top:8px;padding:4px 10px;border-radius:99px;font-size:11px;color:#bdb6dd;border:1px solid rgba(255,255,255,.12);background:rgba(255,255,255,.05)}
.pill i{width:6px;height:6px;border-radius:50%;background:#34d399;box-shadow:0 0 0 3px rgba(52,211,153,.15)}
label{display:block;font-size:10.5px;letter-spacing:.12em;text-transform:uppercase;color:#a9a2ce;margin:18px 0 7px}
input{width:100%;padding:12px 13px;border-radius:11px;border:1px solid rgba(255,255,255,.12);background:rgba(8,7,20,.66);color:#fff;outline:none;font:inherit}
input:focus{border-color:#8b5cf6;box-shadow:0 0 0 3px rgba(139,92,246,.22)}
button{width:100%;margin-top:22px;padding:13px;border:0;border-radius:11px;font:inherit;font-weight:600;color:#fff;cursor:pointer;
 background:linear-gradient(135deg,#8b5cf6,#f43f5e);box-shadow:0 16px 40px -18px rgba(139,92,246,.95)}
button:hover{filter:brightness(1.08)}
.err{margin-top:14px;padding:10px 12px;border-radius:9px;background:rgba(239,68,68,.12);border:1px solid rgba(239,68,68,.35);color:#fca5a5;font-size:13px}
.foot{margin-top:20px;font-size:11.5px;color:#6f6896;text-align:center;letter-spacing:.04em}
</style></head><body>
<form class="card" method="post">
<div class="mono">__INITIAL__</div>
<h1><span>__NAME__</span></h1>
<div class="pill"><i></i>mini server · secure session</div>
<label>Username</label><input name="user" autocomplete="username" autofocus>
<label>Password</label><input name="password" type="password" autocomplete="current-password">
<button type="submit">Sign in</button>
__MSG__
<div class="foot">isolated container · 30 GB · encrypted</div>
</form></body></html>'''

PAGE = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>__NAME__ · control</title>
<style>
*{box-sizing:border-box}body{margin:0;display:flex;min-height:100vh;font:400 14.5px/1.55 "Segoe UI",system-ui,sans-serif;color:#f3f0ff;
background:radial-gradient(50vw 40vw at 0% 0%,rgba(139,92,246,.22),transparent 60%),radial-gradient(40vw 35vw at 100% 0%,rgba(244,63,94,.16),transparent 55%),#0b0a1f}
aside{width:210px;flex:0 0 210px;background:rgba(16,14,36,.7);border-right:1px solid rgba(255,255,255,.07);padding:14px 10px;display:flex;flex-direction:column;gap:4px}
.brand{font-weight:700;font-size:15px;padding:6px 10px 14px;color:#fff}.brand span{display:block;font-size:11px;color:#8a84ae;font-weight:400}
nav button{display:flex;gap:8px;align-items:center;width:100%;padding:9px 10px;border:0;border-radius:10px;background:transparent;color:#c9c3e6;font:inherit;text-align:left;cursor:pointer}
nav button:hover{background:rgba(139,92,246,.14)}nav button.on{background:linear-gradient(135deg,rgba(139,92,246,.35),rgba(244,63,94,.2));border:1px solid rgba(167,139,250,.35);color:#fff}
main{flex:1;min-width:0;padding:22px 26px}.head{display:flex;align-items:center;gap:12px;margin-bottom:16px}
h1{font-size:21px;margin:0}.sub{color:#9a93c4;font-size:12.5px}
.card{background:linear-gradient(180deg,rgba(255,255,255,.05),rgba(255,255,255,.015)),rgba(22,20,44,.5);border:1px solid rgba(255,255,255,.08);border-radius:16px;padding:16px;backdrop-filter:blur(14px)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.big{font-size:26px;font-weight:700;margin:6px 0}
.bar{height:6px;border-radius:99px;background:rgba(255,255,255,.08);overflow:hidden}.bar i{display:block;height:100%;background:linear-gradient(90deg,#8b5cf6,#f43f5e)}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 6px;border-bottom:1px solid rgba(255,255,255,.06);font-size:13px}th{color:#9a93c4;font-weight:500}
button.b{background:rgba(255,255,255,.07);border:1px solid rgba(255,255,255,.12);color:#fff;border-radius:9px;padding:7px 11px;cursor:pointer;font:inherit}
button.b:hover{background:rgba(139,92,246,.2)}button.pri{background:linear-gradient(135deg,#8b5cf6,#f43f5e);border:0}
input,select{padding:9px 11px;border-radius:9px;border:1px solid rgba(255,255,255,.12);background:rgba(8,7,20,.7);color:#fff;font:inherit}
.tab{display:none}.tab.on{display:block}iframe{width:100%;height:calc(100vh - 130px);border:1px solid rgba(255,255,255,.09);border-radius:14px;background:#0c0d10}
.hint{color:#8a84ae;font-size:12px}.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}

#flist tr:hover{background:rgba(139,92,246,.08)}
#flist td{padding:9px 6px;vertical-align:middle}
.fname{display:flex;align-items:center;gap:8px;font-family:ui-monospace,monospace;font-size:13px}
.fname svg{width:16px;height:16px;color:#b9b0e8;flex:0 0 16px}
.ft-size{color:#cfc9ea;font-variant-numeric:tabular-nums;white-space:nowrap;font-size:12.5px}
.ft-date{color:#8a84ae;font-size:12px;white-space:nowrap}
.fact button,.fact a{padding:4px 9px;font-size:12px;margin-left:4px}
.crumbs{display:flex;flex-wrap:wrap;gap:4px;margin-top:10px;min-height:22px}
.crumbs a{padding:2px 8px;border-radius:7px;border:1px solid rgba(255,255,255,.09);color:#c9c3e6;font-size:12px;cursor:pointer}
.crumbs a:hover{background:rgba(139,92,246,.2);border-color:rgba(167,139,250,.4)}
.empty{color:#8a84ae;text-align:center;padding:26px 0!important}
tr.parent .fname{color:#a9a2ce}

.frow{cursor:pointer}
.menuwrap{position:relative;display:inline-block}
.mbtn{width:30px;padding:4px 0!important;text-align:center;font-size:16px;line-height:1}
.menu{position:absolute;right:0;top:28px;z-index:30;display:none;min-width:130px;padding:4px;border-radius:10px;background:#171530;border:1px solid rgba(255,255,255,.14);box-shadow:0 24px 50px -24px #000}
.menu.open{display:block}
.menu button,.menu a{display:block;width:100%;text-align:left;padding:7px 10px;border:0;border-radius:7px;background:transparent;color:#e8e3ff;font:inherit;font-size:12.5px;cursor:pointer;text-decoration:none}
.menu button:hover,.menu a:hover{background:rgba(139,92,246,.2)}
</style></head><body>
<aside>
  <div class="brand">__NAME__<span>mini server</span></div>
  <nav>
    <button data-t="ov" class="on">Overview</button>
    <button data-t="term">Terminal</button>
    <button data-t="files">Files</button>
    <button data-t="bk">Backups</button>
    <button data-t="set">Settings</button>
  </nav>
</aside>
<main>
  <div class="head"><h1 id="title">Overview</h1><div class="sub" id="sub">Live telemetry</div></div>

  <div class="tab on" id="t-ov">
    <div class="grid">
      <div class="card"><div class="hint">CPU</div><div class="big" id="cpu">-</div><div class="bar"><i id="cpub" style="width:0"></i></div><div class="hint" id="load">-</div></div>
      <div class="card"><div class="hint">Memory</div><div class="big" id="mem">-</div><div class="bar"><i id="memb" style="width:0"></i></div><div class="hint" id="memt">-</div></div>
      <div class="card"><div class="hint">Disk</div><div class="big" id="disk">-</div><div class="bar"><i id="diskb" style="width:0"></i></div><div class="hint" id="diskt">-</div></div>
      <div class="card"><div class="hint">Uptime</div><div class="big" id="up">-</div><div class="hint" id="host">-</div></div>
    </div>
  </div>

  <div class="tab" id="t-term"><iframe id="termframe" data-src="__BASE__/term/"></iframe></div>

  <div class="tab" id="t-files">
    <div class="card" style="margin-bottom:12px">
      <div class="row">
        <input id="cwd" value="/root" style="flex:1;font-family:ui-monospace,monospace">
        <button class="b" onclick="fsGo($('cwd').value)">Open</button>
        <button class="b" onclick="fsUp()">Up</button>
        <button class="b" onclick="fsMk()">New folder</button>
        <label class="b" style="cursor:pointer">Upload<input id="fsup" type="file" style="display:none"></label>
        <input id="fsq" placeholder="Filter files..." style="width:150px">
      </div>
      <div class="crumbs" id="crumbs"></div>
    </div>
    <div class="card" style="padding:6px 12px"><table><thead><tr><th>Name</th><th style="width:90px">Size</th><th style="width:140px">Modified</th><th style="width:250px"></th></tr></thead><tbody id="flist"></tbody></table></div>
    <div class="card" id="fedit" hidden style="margin-top:12px">
      <div class="row" style="justify-content:space-between">
        <b id="fname" style="font-family:ui-monospace,monospace">file</b>
        <div class="row"><button class="b pri" onclick="fsSave()">Save</button><button class="b" onclick="$('fedit').hidden=true">Close</button></div>
      </div>
      <textarea id="ftext" style="width:100%;height:320px;margin-top:10px;background:rgba(8,7,20,.7);color:#fff;border:1px solid rgba(255,255,255,.12);border-radius:10px;padding:12px;font:12.5px ui-monospace,monospace;resize:vertical"></textarea>
    </div>
  </div>

  <div class="tab" id="t-bk">
    <div class="card" style="margin-bottom:12px"><div class="row">
      <button class="b pri" onclick="bkNew()">Create backup</button>
      <button class="b" onclick="bkList()">Refresh</button>
      <span class="hint">Backups: /root /home /etc /var/www /srv</span>
    </div></div>
    <div class="card" style="padding:6px 12px"><table><thead><tr><th>Name</th><th>Size</th><th>Date</th><th></th></tr></thead><tbody id="bks"></tbody></table></div>
  </div>

  <div class="tab" id="t-set">
    <div class="grid">
      <div class="card">
        <div class="hint" style="margin-bottom:8px">Root password</div>
        <div class="row"><input id="newpw" type="password" placeholder="New password (min 8)" style="flex:1"><button class="b pri" onclick="setPw()">Update</button></div>
      </div>
      <div class="card">
        <div class="hint" style="margin-bottom:8px">Hostname</div>
        <div class="row"><input id="hname" style="flex:1"><button class="b" onclick="setHost()">Save</button></div>
      </div>
      <div class="card">
        <div class="hint" style="margin-bottom:8px">Timezone</div>
        <div class="row"><input id="tz" placeholder="Asia/Dhaka" style="flex:1"><button class="b" onclick="setTz()">Save</button></div>
      </div>
      <div class="card">
        <div class="hint" style="margin-bottom:8px">Session</div>
        <div class="row">
          <button class="b pri" onclick="location.href=BASE+'/logout'">Sign out</button>
          <span class="hint">End this panel session</span>
        </div>
      </div>
      <div class="card">
        <div class="hint" style="margin-bottom:8px">Power</div>
        <div class="row">
          <button class="b" onclick="powerAction('restart')">Restart</button>
          <button class="b" onclick="powerAction('stop')">Power off</button>
          <button class="b" onclick="powerAction('reinstall')">Reinstall</button>
        </div>
        <div class="hint" style="margin-top:8px">Restart = reboot · Power off = admin must start · Reinstall = wipe &amp; fresh OS</div>
      </div>
    </div>
  </div>
</main>
<script>
const BASE="__BASE__";
const $=id=>document.getElementById(id);
const api=(u,o)=>fetch(u,Object.assign({headers:{'Content-Type':'application/json'}},o||{})).then(r=>r.json());
const T={ov:['Overview','Live telemetry'],term:['Terminal','Root shell'],files:['Files','Browse, edit, upload'],bk:['Backups','Create and download'],set:['Settings','Server configuration']};
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('nav button').forEach(x=>x.classList.remove('on')); b.classList.add('on');
  const t=b.dataset.t;
  ['ov','term','files','bk','set'].forEach(k=>$('t-'+k).classList.toggle('on',k===t));
  $('title').textContent=T[t][0]; $('sub').textContent=T[t][1];
  if(t==='ov') stats();
  if(t==='term'){ const f=$('termframe'); if(!f.dataset.loaded){ f.src=f.dataset.src; f.dataset.loaded='1'; } }
  if(t==='files') fsGo($('cwd').value||'/root');
  if(t==='bk') bkList();
  if(t==='set') loadSet();
});
async function stats(){
  const r=await api(BASE+'/api/stats'); if(r.error) return;
  $('cpu').textContent=r.cpu.toFixed(0)+'%'; $('cpub').style.width=r.cpu+'%';
  $('load').textContent='Load '+r.load.map(x=>x.toFixed(2)).join(' · ');
  $('mem').textContent=r.mem.percent.toFixed(0)+'%'; $('memb').style.width=r.mem.percent+'%';
  $('memt').textContent=r.mem.used+' / '+r.mem.total;
  $('disk').textContent=r.disk.percent.toFixed(0)+'%'; $('diskb').style.width=r.disk.percent+'%';
  $('diskt').textContent=r.disk.used+' / '+r.disk.total;
  $('up').textContent=r.uptime; $('host').textContent=r.hostname;
}
async function bkList(){
  const r=await api(BASE+'/api/backups'); const tb=$('bks'); tb.innerHTML='';
  (r.items||[]).forEach(b=>{
    const tr=document.createElement('tr');
    tr.innerHTML='<td>'+b.name+'</td><td>'+b.size+'</td><td>'+b.date+'</td>'+
      '<td style="text-align:right"><a class="b" style="text-decoration:none;color:#fff;padding:5px 9px;border:1px solid rgba(255,255,255,.12);border-radius:8px;margin-right:6px" href="'+BASE+'/download/'+b.name+'">Download</a>'+
      '<button class="b" onclick="bkDel(\\''+b.name+'\\')">Delete</button></td>';
    tb.appendChild(tr);
  });
  if(!tb.children.length) tb.innerHTML='<tr><td colspan="4" class="hint">No backups yet.</td></tr>';
}
async function bkNew(){ const r=await api(BASE+'/api/backup',{method:'POST'}); if(r.error) alert(r.error); bkList(); }
async function bkDel(n){ if(!confirm('Delete '+n+'?')) return; await api(BASE+'/api/backup/delete',{method:'POST',body:JSON.stringify({name:n})}); bkList(); }
async function loadSet(){ const r=await api(BASE+'/api/settings'); $('hname').value=r.hostname||''; $('tz').value=r.timezone||''; }
async function setPw(){ const v=$('newpw').value; if(v.length<8) return alert('Min 8 chars'); const r=await api(BASE+'/api/passwd',{method:'POST',body:JSON.stringify({password:v})}); alert(r.ok?'Password updated':'Failed'); $('newpw').value=''; }
async function setHost(){ const r=await api(BASE+'/api/settings',{method:'POST',body:JSON.stringify({hostname:$('hname').value})}); alert(r.ok?'Hostname updated':'Failed'); }
async function setTz(){ const r=await api(BASE+'/api/settings',{method:'POST',body:JSON.stringify({timezone:$('tz').value})}); alert(r.ok?'Timezone updated':'Failed'); }
async function setKey(){ const r=await api(BASE+'/api/sshkey',{method:'POST',body:JSON.stringify({key:$('sshkey').value})}); alert(r.ok?'Key added':'Failed'); $('sshkey').value=''; }
let FSCUR='/root';
function fmtn(n){ return n>=1073741824?(n/1073741824).toFixed(1)+' GB':n>=1048576?(n/1048576).toFixed(0)+' MB':(n/1024).toFixed(0)+' KB'; }
async function fsGo(p){
  if(!p) p='/root';
  const r=await api(BASE+'/api/fs?path='+encodeURIComponent(p));
  if(r.error){ alert(r.error); return; }
  FSCUR=r.path; $('cwd').value=r.path;
  const cb=$('crumbs');
  if(cb){
    cb.innerHTML='';
    const mk=(label,target)=>{ const el=document.createElement('a'); el.textContent=label; el.onclick=()=>fsGo(target); return el; };
    cb.appendChild(mk('/', '/'));
    let acc='';
    r.path.split('/').filter(Boolean).forEach(part=>{ acc+='/'+part; cb.appendChild(mk(part, acc)); });
  }
  const tb=$('flist'); tb.innerHTML='';
  const rows=[];
  if(r.path!=='/') rows.push({name:'..',dir:true,path:r.parent,size:0,mtime:'',parent:true});
  (r.items||[]).forEach(i=>rows.push(i));
  const icon=(dir)=> dir
    ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 7a2 2 0 0 1 2-2h4l2 3h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>'
    : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/></svg>';
  rows.forEach(i=>{
    const tr=document.createElement('tr'); tr.className='frow';
    const c1=document.createElement('td');
    const wrap=document.createElement('div'); wrap.className='fname'; wrap.innerHTML=icon(i.dir);
    const nm=document.createElement('span'); nm.textContent = i.parent ? 'Parent folder' : i.name;
    wrap.appendChild(nm); c1.appendChild(wrap);
    const c2=document.createElement('td'); c2.className='ft-size'; c2.textContent = i.dir ? '\u2014' : fmtn(i.size);
    const c3=document.createElement('td'); c3.className='ft-date'; c3.textContent = i.mtime || '\u2014';
    const c4=document.createElement('td'); c4.className='fact'; c4.style.textAlign='right';
    const mw=document.createElement('div'); mw.className='menuwrap';
    const mb=document.createElement('button'); mb.className='b mbtn'; mb.innerHTML='&#8943;'; mb.title='Actions';
    const menu=document.createElement('div'); menu.className='menu';
    const item=(label,fn)=>{ const el=document.createElement('button'); el.textContent=label; el.onclick=(e)=>{ e.stopPropagation(); menu.classList.remove('open'); fn(); }; return el; };
    if(i.dir){ menu.appendChild(item('Open',()=>fsGo(i.path))); menu.appendChild(item('Delete',()=>fsDel(i.path))); }
    else {
      menu.appendChild(item('Edit',()=>fsEdit(i.path)));
      const link=document.createElement('a'); link.textContent='Download'; link.href=BASE+'/download?path='+encodeURIComponent(i.path); link.onclick=(e)=>e.stopPropagation(); menu.appendChild(link);
      menu.appendChild(item('Delete',()=>fsDel(i.path)));
    }
    mb.onclick=(e)=>{ e.stopPropagation(); document.querySelectorAll('.menu.open').forEach(m=>{ if(m!==menu) m.classList.remove('open'); }); menu.classList.toggle('open'); };
    mw.appendChild(mb); mw.appendChild(menu); c4.appendChild(mw);
    tr.append(c1,c2,c3,c4);
    tr.onclick=()=>{ if(i.dir) fsGo(i.path); else fsEdit(i.path); };
    tb.appendChild(tr);
  });
  if(!rows.length) tb.innerHTML='<tr><td colspan="4" class="empty">This folder is empty</td></tr>';
  fsFilter();
}
function fsUp(){ const p=FSCUR.split('/').filter(Boolean); p.pop(); fsGo('/'+p.join('/')); }
async function fsMk(){ const n=prompt('Folder name'); if(!n) return; const r=await api(BASE+'/api/fs/mkdir',{method:'POST',body:JSON.stringify({path:FSCUR+'/'+n})}); if(r.error) alert(r.error); fsGo(FSCUR); }
async function fsDel(p){ if(!confirm('Delete '+p+'?')) return; const r=await api(BASE+'/api/fs/delete',{method:'POST',body:JSON.stringify({path:p})}); if(r.error) alert(r.error); fsGo(FSCUR); }
async function fsEdit(p){ const r=await api(BASE+'/api/file?path='+encodeURIComponent(p)); if(r.error){ alert(r.error); return; } $('fname').textContent=p; $('ftext').value=r.content; $('fedit').hidden=false; $('fedit').dataset.path=p; }
async function fsSave(){ const p=$('fedit').dataset.path; const r=await api(BASE+'/api/file',{method:'POST',body:JSON.stringify({path:p,content:$('ftext').value})}); alert(r.ok?'Saved':'Failed'); }
document.addEventListener('DOMContentLoaded', ()=>{ const q=$('fsq'); if(q) q.addEventListener('input', fsFilter);
  const up=$('fsup'); if(up) up.addEventListener('change', async (e)=>{
  const f=e.target.files[0]; if(!f) return;
  const fd=new FormData(); fd.append('file',f); fd.append('path',FSCUR);
  const r=await fetch(BASE+'/api/upload',{method:'POST',body:fd}); const j=await r.json(); if(j.error) alert(j.error);
  e.target.value=''; fsGo(FSCUR);
}); });
async function powerAction(a){
  if(a==='reinstall'){
    if(!confirm('Reinstall wipes ALL data and reinstalls the OS. Continue?')) return;
    const t=prompt('Type REINSTALL to confirm'); if(t!=='REINSTALL') return;
  } else {
    if(!confirm(a==='restart'?'Restart this server?':'Power off this server? Panel will disconnect.')) return;
  }
  try { await api(BASE+'/api/'+a,{method:'POST',body:JSON.stringify({action:a})}); } catch(e) {}
  document.body.innerHTML='<div style="display:grid;place-items:center;height:100vh;background:#08071a;color:#c9c3e6;font-family:Segoe UI,sans-serif;margin:0"><div style="text-align:center"><div style="font-size:20px;margin-bottom:8px">'+(a==='reinstall'?'Reinstalling...':'Restarting...')+'</div><div style="opacity:.7">This page will reconnect when ready.</div></div></div>';
}
document.addEventListener('click',()=>document.querySelectorAll('.menu.open').forEach(m=>m.classList.remove('open')));
stats(); setInterval(()=>{ if($('t-ov').classList.contains('on')) stats(); }, 5000);
</script></body></html>"""

@app.route(BASE + '/login', methods=['GET','POST'])
@app.route(BASE + '/login/', methods=['GET','POST'])
def login():
    msg = ''
    if request.method == 'POST':
        u = request.form.get('user',''); p = request.form.get('password','')
        if u == cfg['user'] and hashlib.sha256(p.encode()).hexdigest() == cfg['pass_sha']:
            session['auth'] = True
            session.permanent = True
            return redirect(BASE + '/')
        msg = '<div class="err">Incorrect username or password.</div>'
    return render_template_string(LOGIN.replace('__NAME__', NAME).replace('__INITIAL__', NAME[0].upper()).replace('__MSG__', msg))

@app.route(BASE + '/logout')
def logout():
    session.clear(); return redirect(BASE + '/login')

@app.route(BASE + '/api/check')
def api_check():
    return ('', 204) if session.get('auth') else ('', 401)

@app.route(BASE + '/api/stats')
@need_auth
def api_stats():
    vm = psutil.virtual_memory()
    du = psutil.disk_usage('/')
    up = int(time.time() - psutil.boot_time())
    d, rem = divmod(up, 86400)
    hh, rem = divmod(rem, 3600)
    mm = rem // 60
    load = list(os.getloadavg()) if hasattr(os, 'getloadavg') else [0, 0, 0]
    return jsonify({
        'cpu': psutil.cpu_percent(interval=0.3),
        'load': load,
        'mem': {'percent': vm.percent, 'used': f'{vm.used // (1024**2)} MB', 'total': f'{vm.total // (1024**2)} MB'},
        'disk': {'percent': du.percent, 'used': f'{du.used // (1024**3)}G', 'total': f'{du.total // (1024**3)}G'},
        'uptime': f'{d}d {hh}h {mm}m',
        'hostname': socket.gethostname()
    })

@app.route(BASE + '/api/backups')
@need_auth
def api_backups():
    items = []
    for f in sorted(BK.glob('*.tar.gz'), key=lambda p: p.stat().st_mtime, reverse=True):
        st = f.stat()
        items.append({'name': f.name, 'size': f'{st.st_size/1048576:.1f} MB', 'date': time.strftime('%Y-%m-%d %H:%M', time.localtime(st.st_mtime))})
    return jsonify({'items': items[:20]})

@app.route(BASE + '/api/backup', methods=['POST'])
@need_auth
def api_backup_new():
    name = 'backup-' + time.strftime('%Y%m%d-%H%M%S') + '.tar.gz'
    out = BK / name
    cmd = f"tar czf {out} -C / root home etc/www var/www srv 2>/dev/null || true"
    code, o, e = run(cmd, timeout=300)
    for old in sorted(BK.glob('*.tar.gz'), key=lambda p: p.stat().st_mtime, reverse=True)[5:]:
        old.unlink(missing_ok=True)
    return jsonify({'ok': True, 'name': name})

@app.route(BASE + '/api/backup/delete', methods=['POST'])
@need_auth
def api_backup_del():
    n = (request.get_json() or {}).get('name','')
    if '/' in n or n.startswith('.'): return jsonify({'error': 'invalid'}), 400
    f = BK / n
    if f.exists(): f.unlink()
    return jsonify({'ok': True})

@app.route(BASE + '/download/<name>')
@need_auth
def download(name):
    if '/' in name or not name.endswith('.tar.gz'): abort(400)
    f = BK / name
    if not f.exists(): abort(404)
    return send_file(f, as_attachment=True)

@app.route(BASE + '/api/passwd', methods=['POST'])
@need_auth
def api_passwd():
    p = (request.get_json() or {}).get('password','')
    if len(p) < 8: return jsonify({'error': 'too short'}), 400
    code, o, e = run("echo 'root:%s' | chpasswd" % p.replace("'", ""), timeout=10)
    return jsonify({'ok': code == 0, 'error': e[:200]})

@app.route(BASE + '/api/settings', methods=['GET','POST'])
@need_auth
def api_settings():
    if request.method == 'POST':
        d = request.get_json() or {}
        if d.get('hostname'):
            run('hostnamectl set-hostname %s' % str(d['hostname']).replace(' ', '')[:63], timeout=10)
        if d.get('timezone'):
            run('timedatectl set-timezone %s' % str(d['timezone'])[:64], timeout=10)
        return jsonify({'ok': True})
    _, h, _ = run('hostname', timeout=5)
    _, tz, _ = run('cat /etc/timezone 2>/dev/null || timedatectl show -p Timezone --value', timeout=5)
    return jsonify({'hostname': h.strip(), 'timezone': tz.strip()})

@app.route(BASE + '/api/sshkey', methods=['POST'])
@need_auth
def api_sshkey():
    k = (request.get_json() or {}).get('key','').strip()
    if not k.startswith('ssh-'): return jsonify({'error': 'invalid key'}), 400
    Path('/root/.ssh').mkdir(mode=0o700, exist_ok=True)
    with open('/root/.ssh/authorized_keys','a') as f: f.write('\n'+k+'\n')
    os.chmod('/root/.ssh/authorized_keys', 0o600)
    return jsonify({'ok': True})

@app.route(BASE + '/')
@app.route(BASE)
@need_auth
def home():
    return render_template_string(PAGE.replace('__NAME__', NAME).replace('__BASE__', BASE))


def spath(p):
    p = os.path.normpath(p or '/')
    if not p.startswith('/'):
        p = '/' + p
    return p

@app.route(BASE + '/api/fs')
@need_auth
def api_fs():
    p = spath(request.args.get('path', '/root'))
    try:
        entries = list(os.scandir(p))
    except Exception as e:
        return jsonify({'error': str(e)[:120]}), 400
    items = []
    for e in entries:
        try:
            st = e.stat()
        except Exception:
            continue
        is_dir = e.is_dir()
        items.append({'name': e.name, 'dir': is_dir, 'path': os.path.join(p, e.name),
                      'size': 0 if is_dir else st.st_size,
                      'mtime': time.strftime('%Y-%m-%d %H:%M', time.localtime(st.st_mtime))})
    items.sort(key=lambda x: (not x['dir'], x['name'].lower()))
    return jsonify({'path': p, 'parent': os.path.dirname(p) or '/', 'items': items})

@app.route(BASE + '/api/file', methods=['GET', 'POST'])
@need_auth
def api_file():
    if request.method == 'POST':
        d = request.get_json() or {}
        path = spath(d.get('path'))
        try:
            with open(path, 'w', encoding='utf-8', errors='replace') as f:
                f.write(d.get('content', ''))
            return jsonify({'ok': True})
        except Exception as e:
            return jsonify({'error': str(e)[:120]}), 400
    path = spath(request.args.get('path'))
    try:
        st = os.stat(path)
        if st.st_size > 2 * 1024 * 1024:
            return jsonify({'error': 'File too large (2MB)'}), 400
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            return jsonify({'content': f.read()})
    except Exception as e:
        return jsonify({'error': str(e)[:120]}), 400

@app.route(BASE + '/api/fs/mkdir', methods=['POST'])
@need_auth
def api_fs_mkdir():
    path = spath((request.get_json() or {}).get('path'))
    try:
        os.makedirs(path, exist_ok=True)
        return jsonify({'ok': True})
    except Exception as e:
        return jsonify({'error': str(e)[:120]}), 400

@app.route(BASE + '/api/fs/delete', methods=['POST'])
@need_auth
def api_fs_delete():
    path = spath((request.get_json() or {}).get('path'))
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.unlink(path)
        return jsonify({'ok': True})
    except Exception as e:
        return jsonify({'error': str(e)[:120]}), 400

@app.route(BASE + '/api/upload', methods=['POST'])
@need_auth
def api_upload():
    f = request.files.get('file')
    if not f:
        return jsonify({'error': 'no file'}), 400
    dest = os.path.join(spath(request.form.get('path', '/root')), os.path.basename(f.filename))
    try:
        f.save(dest)
        return jsonify({'ok': True})
    except Exception as e:
        return jsonify({'error': str(e)[:120]}), 400

@app.route(BASE + '/download')
@need_auth
def api_download():
    path = spath(request.args.get('path'))
    if not os.path.isfile(path):
        abort(404)
    return send_file(path, as_attachment=True)


def agent_call(path, payload=None):
    tok = cfg.get('agent_token', '')
    data = json.dumps(payload or {}).encode()
    req = urllib.request.Request('http://' + os.environ.get('XEOS_AGENT_HOST', '10.121.112.1:8081') + path, data=data,
                                 headers={'Content-Type': 'application/json', 'X-Tenant-Token': tok})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read().decode() or '{}')
    except Exception as e:
        return {'error': str(e)[:160]}

@app.route(BASE + '/api/restart', methods=['POST'])
@need_auth
def api_restart():
    return jsonify(agent_call('/v1/power', {'action': 'restart'}))

@app.route(BASE + '/api/stop', methods=['POST'])
@need_auth
def api_stop():
    return jsonify(agent_call('/v1/power', {'action': 'stop'}))

@app.route(BASE + '/api/reinstall', methods=['POST'])
@need_auth
def api_reinstall():
    return jsonify(agent_call('/v1/reinstall', {}))

if __name__ == '__main__':
    from waitress import serve
    serve(app, host='0.0.0.0', port=int(os.environ.get('PORT','7780')), threads=4)
