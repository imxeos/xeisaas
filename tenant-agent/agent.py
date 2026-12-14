import json, subprocess, threading, time
from pathlib import Path
from flask import Flask, request, jsonify

CFG = Path('/etc/tenant-agent.json')
app = Flask(__name__)

def load():
    try:
        return json.loads(CFG.read_text())
    except Exception:
        return {'tokens': {}}

def run(cmd):
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=600)
        return p.returncode, p.stdout, p.stderr
    except Exception as e:
        return 1, '', str(e)

def tenant():
    tok = request.headers.get('X-Tenant-Token', '')
    return load().get('tokens', {}).get(tok)

def bg(fn):
    threading.Thread(target=fn, daemon=True).start()

@app.post('/v1/power')
def power():
    name = tenant()
    if not name:
        return jsonify({'error': 'unauthorized'}), 401
    action = (request.get_json(silent=True) or {}).get('action')
    if action not in ('restart', 'stop'):
        return jsonify({'error': 'invalid action'}), 400
    def work():
        time.sleep(1)
        run('lxc %s %s' % ('restart' if action == 'restart' else 'stop', name))
    bg(work)
    return jsonify({'ok': True, 'action': action, 'name': name})

@app.post('/v1/reinstall')
def reinstall():
    name = tenant()
    if not name:
        return jsonify({'error': 'unauthorized'}), 401
    def work():
        time.sleep(1)
        run('/usr/local/bin/xeos-reinstall.sh %s' % name)
    bg(work)
    return jsonify({'ok': True, 'name': name})

@app.get('/v1/health')
def health():
    return jsonify({'ok': True})

if __name__ == '__main__':
    from waitress import serve
    serve(app, host='0.0.0.0', port=8081, threads=4)
