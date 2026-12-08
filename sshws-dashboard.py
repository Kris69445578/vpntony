#!/usr/bin/env python3
"""Modern SSH-WS terminal dashboard. Kept as .sh for installer compatibility."""
from __future__ import annotations
import json, os, shutil, sqlite3, subprocess, sys, time
from pathlib import Path

CONFIG=Path(os.environ.get('SSHWS_CONFIG','/etc/ssh-ws/config.env'))
DB=Path(os.environ.get('SSHWS_DB','/var/lib/ssh-ws/accounts.sqlite3'))
USAGE=Path(os.environ.get('SSHWS_USAGE','/var/lib/ssh-ws/traffic/usage.json'))
QUOTAS=Path(os.environ.get('SSHWS_QUOTAS','/var/lib/ssh-ws/traffic/quotas.conf'))
W=max(76, shutil.get_terminal_size((118,30)).columns//2-2); color=sys.stdout.isatty() and not os.environ.get('NO_COLOR')
R='\033[0m' if color else ''; B='\033[1m' if color else ''; D='\033[2m' if color else ''; CY='\033[36m' if color else ''; GR='\033[32m' if color else ''; YE='\033[33m' if color else ''; RE='\033[31m' if color else ''; MA='\033[35m' if color else ''

def cmd(*args):
    try: return subprocess.check_output(args,text=True,stderr=subprocess.DEVNULL).strip()
    except Exception: return ''
def cfg():
    out={}
    try:
        for line in CONFIG.read_text().splitlines():
            if '=' in line and not line.lstrip().startswith('#'):
                k,v=line.split('=',1); out[k]=v.strip().strip('"\'')
    except OSError: pass
    return out
def usage():
    try: return json.loads(USAGE.read_text())
    except Exception: return {'total_gb':0,'periods':{},'accounts':{}}
def accounts():
    try:
        with sqlite3.connect(DB) as c: return c.execute("SELECT username,status,expires_at,max_sessions FROM accounts ORDER BY status,expires_at").fetchall()
    except Exception: return []
def quotas():
    out={}
    try:
        for line in QUOTAS.read_text().splitlines():
            if '=' in line:
                k,v=line.split('=',1)
                try: out[k]=float(v)
                except ValueError: pass
    except OSError: pass
    return out
def bar(used,cap):
    if not cap: return f'{D}unlimited{R}'
    pct=min(100,used/cap*100); n=24; fill=round(n*pct/100); c=GR if pct<70 else YE if pct<90 else RE
    return f'{c}{"█"*fill}{D}{"░"*(n-fill)}{R} {pct:5.1f}%'
def section(title): print(f'{CY}┌─ {B}{title}{R}{CY} {"─"*(W-len(title)-5)}{R}')
def host_health():
    c=cfg(); svc=cmd('systemctl','is-active','ssh-ws.service') or 'unknown'; load=cmd('cut','-d ','-f1-3','/proc/loadavg') or 'n/a'; mem=cmd('free','-m'); mem=next((f'{parts[2]}/{parts[1]} MB' for parts in (z.split() for z in mem.splitlines()) if parts and parts[0]=='Mem:'),'n/a'); disk=cmd('df','-P','/'); disk=next((x[4] for x in (z.split() for z in disk.splitlines()[1:]) if len(x)>4),'n/a'); temp='n/a'
    for f in Path('/sys/class/thermal').glob('thermal_zone*/temp'):
        try: temp=f'{int(f.read_text())/1000:.1f}°C'; break
        except Exception: pass
    color=GR if svc=='active' else RE
    print(f'  {D}SERVICE{R} {color}{svc}{R:<15} {D}LOAD{R} {load:<18} {D}RAM{R} {mem:<15} {D}DISK{R} {disk:<7} {D}TEMP{R} {temp:<8} {D}UPTIME{R} {cmd("uptime","-p") or "n/a"}')
def session_rows():
    active=','.join(r[0] for r in accounts() if r[1]=='active'); path=Path(__file__).with_name('sshws-session-scanner.py'); path=path if path.exists() else Path('/opt/ssh-ws/sshws-session-scanner.py')
    if not active or not path.exists(): return []
    try: out=subprocess.check_output(['python3',str(path),active],text=True,stderr=subprocess.DEVNULL)
    except Exception: return []
    return [x.split('|') for x in out.splitlines() if x]
def main():
    refresh=0
    if '--refresh' in sys.argv:
        try: refresh=int(sys.argv[sys.argv.index('--refresh')+1])
        except Exception: refresh=5
    while True:
        if color: os.system('clear')
        c=cfg(); d=usage(); p=d.get('periods',{}); q=quotas(); print(f'{CY}╔{"═"*(W-2)}╗\n║{MA}{B}{"SSH-WS  CONTROL CENTER":^{W-2}}{CY}║\n╚{"═"*(W-2)}╝{R}')
        print(f'  {D}HOST{R} {c.get("SSHWS_HOSTNAME","unknown"):<28} {D}UPDATED{R} {time.strftime("%Y-%m-%d %H:%M")}')
        section('HOST HEALTH'); host_health()
        section('TRAFFIC OVERVIEW'); print(f'  {CY}{B}TODAY{R} {p.get("today_gb",0):8.2f} GB    {CY}{B}7 DAYS{R} {p.get("week_gb",0):8.2f} GB    {CY}{B}THIS MONTH{R} {p.get("month_gb",0):8.2f} GB    {CY}{B}ALL TIME{R} {d.get("total_gb",0):8.2f} GB')
        section('ACCOUNTS & QUOTAS'); print(f'  {D}{"ACCOUNT":<18} {"STATUS":<10} {"TODAY":>10} {"TOTAL USED":>12} {"GB CAP":>12}  QUOTA{R}')
        for u,status,expires,maxs in accounts():
            a=d.get('accounts',{}).get(u,{}); used=float(a.get('total_gb',0)); cap=q.get(u,0); online=any(r[0]==u for r in session_rows()); st=f'{GR}online{R}' if online else f'{D}{status}{R}'; captext='Unlimited' if not cap else f'{cap:g} GB'; print(f'  {u:<18} {st:<19} {float(a.get("today_gb",0)):>8.2f} GB {used:>9.2f} GB {captext:>12}  {bar(used,cap)}')
        section('ACTIONS'); print(f'  {CY}[q]{R} Set account GB cap    {CY}[r]{R} Refresh    {CY}[x]{R} Exit')
        if refresh: time.sleep(refresh); continue
        key=input('  Choose q to edit a cap, any other key to exit: ').strip().lower()
        if key!='q': return
        user=input('  Account: ').strip(); value=input('  Cap in GB [0 = Unlimited]: ').strip()
        try: cap=float(value)
        except ValueError: print(f'  {RE}Invalid cap{R}'); input('  Press Enter...'); continue
        QUOTAS.parent.mkdir(parents=True,exist_ok=True); old=[]
        try: old=[x for x in QUOTAS.read_text().splitlines() if x and not x.startswith(user+'=')]
        except OSError: pass
        if cap>0: old.append(f'{user}={cap:g}')
        QUOTAS.write_text('\n'.join(old)+'\n'); print(f'  {GR}Updated {user} → {"Unlimited" if cap==0 else f"{cap:g} GB"}{R}'); input('  Press Enter to refresh...')
if __name__=='__main__':
    if os.geteuid()!=0: raise SystemExit('Run as root.')
    main()
