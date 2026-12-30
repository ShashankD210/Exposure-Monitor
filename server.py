#!/usr/bin/env python3
"""Authenticated server-side API proxy, audit/history store and scheduler."""
import argparse, base64, hashlib, hmac, json, logging, os, threading, time, urllib.request
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
import importlib.machinery, importlib.util
ROOT=Path(__file__).resolve().parent
DATA=Path(os.environ.get("EXPOSURE_DATA_DIR",str(Path.home()/".config/exposure-monitor")))
USER=os.environ.get("EXPOSURE_USERNAME","admin"); PASSWORD=os.environ.get("EXPOSURE_PASSWORD","")
HOST=os.environ.get("EXPOSURE_HOST","127.0.0.1"); PORT=int(os.environ.get("EXPOSURE_PORT","8899"))
INTERVAL=int(os.environ.get("EXPOSURE_INTERVAL_MINUTES","0"))
AUTH_LOCK=threading.Lock()
AUTH_FAILURES={}
AUTH_FAILURE_LIMIT=5
AUTH_FAILURE_WINDOW=60
AUTH_FAILURE_MAX_CLIENTS=4096
DATA_LOCK=threading.RLock()
SCHEDULER_LAST_SUCCESS=None
logging.basicConfig(level=os.getenv('LOG_LEVEL','INFO').upper(),format='%(asctime)s %(levelname)s %(name)s %(message)s')
LOGGER=logging.getLogger('exposure_monitor')
loader=importlib.machinery.SourceFileLoader("monitor_cli",str(ROOT/"exposure-monitor"))
spec=importlib.util.spec_from_loader(loader.name,loader); monitor=importlib.util.module_from_spec(spec); loader.exec_module(monitor)
def dashboard_target(item):
    """Expose a stable dashboard schema while retaining CLI-compatible storage."""
    result = dict(item)
    result["status"] = "pending" if not result.get("checked_at") else ("exposed" if result.get("findings") else "clear")
    result["checkedAt"] = result.get("checked_at")
    result["sourceNotes"] = result.get("notes") or []
    identity=(str(result.get("type",""))+":"+str(result.get("value",""))).encode("utf-8")
    result.setdefault("id", int.from_bytes(hashlib.sha256(identity).digest()[:4],"big"))
    result.setdefault("findings", [])
    return result

def storage_target(item):
    result = dict(item)
    result["checked_at"] = result.pop("checkedAt", result.get("checked_at", None))
    result["notes"] = result.pop("sourceNotes", result.get("notes", [])) or []
    result.pop("status", None)
    return result

def read_list():
    with DATA_LOCK:
        try:
            rows = json.loads((DATA / "watchlist.json").read_text())
            return [dashboard_target(x) for x in rows if isinstance(x, dict)]
        except (OSError, ValueError):
            return []

def write_list(items):
    with DATA_LOCK:
        DATA.mkdir(parents=True, exist_ok=True)
        stored = [storage_target(x) for x in items]
        p = DATA / "watchlist.json.tmp"
        with p.open("w") as f:
            f.write(json.dumps(stored, indent=2))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(p, 0o600)
        p.replace(DATA / "watchlist.json")
def append(name,obj):
 with DATA_LOCK:
  DATA.mkdir(parents=True,exist_ok=True);p=DATA/name
  with p.open("a") as f:f.write(json.dumps(obj)+"\n")
  os.chmod(p,0o600)
def audit(action,target=None,detail=None):append("audit.jsonl",{"at":datetime.now(timezone.utc).isoformat(),"action":action,"target":target,"detail":detail})
def config():return {"hibp_key":os.getenv("HIBP_API_KEY",""),"shodan_key":os.getenv("SHODAN_API_KEY",""),"vt_key":os.getenv("VIRUSTOTAL_API_KEY","")}
def alert_fingerprint(high):
 stable=[{key:item.get(key) for key in ('source','title','detail','severity')} for item in high]
 canonical=json.dumps(stable,sort_keys=True,separators=(',',':')).encode()
 return hashlib.sha256(canonical).hexdigest()

def notify(t):
 high=[x for x in t.get('findings',[]) if x.get('severity')=='high']
 if not high:return
 target=str(t['type'])+':'+str(t['value'])
 fingerprint=alert_fingerprint(high)
 payload=json.dumps({'text':'Exposure Monitor high-severity finding: '+t['value'],'target':t,'findings':high}).encode()
 with DATA_LOCK:
  try:state=json.loads((DATA/'alert_state.json').read_text())
  except (OSError,ValueError):state={}
  sent=state.get(target,{})
  url=os.getenv('ALERT_WEBHOOK_URL','')
  if url and sent.get('webhook')!=fingerprint:
   try:
    req=urllib.request.Request(url,data=payload,headers={'Content-Type':'application/json'})
    urllib.request.urlopen(req,timeout=10).close()
    state.setdefault(target,{})['webhook']=fingerprint
    audit('webhook_alert_sent',t['value'])
   except Exception as ex:audit('webhook_alert_failed',t['value'],str(ex)[:200])
  recipient=os.getenv('ALERT_EMAIL_TO','')
  if recipient and sent.get('email')!=fingerprint:
   try:
    import smtplib
    from email.message import EmailMessage
    m=EmailMessage();m['Subject']='Exposure Monitor alert: '+t['value'];m['From']=os.getenv('SMTP_FROM','exposure-monitor@localhost');m['To']=recipient;m.set_content(payload.decode())
    use_starttls=os.getenv('SMTP_STARTTLS','true').strip().lower() not in ('0','false','no','off')
    smtp_user=os.getenv('SMTP_USERNAME','')
    if smtp_user and not use_starttls:raise ValueError("SMTP authentication requires STARTTLS")
    with smtplib.SMTP(os.getenv('SMTP_HOST','localhost'),int(os.getenv('SMTP_PORT','25')),timeout=10) as smtp:
     smtp.ehlo()
     if use_starttls:
      import ssl
      smtp.starttls(context=ssl.create_default_context())
      smtp.ehlo()
     if smtp_user:smtp.login(smtp_user,os.getenv('SMTP_PASSWORD',''))
     smtp.send_message(m)
    state.setdefault(target,{})['email']=fingerprint
    audit('email_alert_sent',t['value'])
   except Exception as ex:audit('email_alert_failed',t['value'],str(ex)[:200])
  if state:
   p=DATA/'alert_state.json.tmp'
   with p.open('w') as f:f.write(json.dumps(state,indent=2));f.flush();os.fsync(f.fileno())
   os.chmod(p,0o600);p.replace(DATA/'alert_state.json')
def check(t):
 r=monitor.run_check(dict(t),config());r["last_checked_epoch"]=int(time.time())
 append("history.jsonl",{"at":datetime.now(timezone.utc).isoformat(),"target":r});audit("check",r["value"],len(r.get("findings",[])));notify(r);return dashboard_target(r)
class Handler(SimpleHTTPRequestHandler):
 def __init__(self,*a,**k):super().__init__(*a,directory=str(ROOT),**k)
 def auth(self):
  if not PASSWORD:self.send_error(503,"Set EXPOSURE_PASSWORD");return False
  client=self.client_address[0];now=time.monotonic()
  with AUTH_LOCK:
   attempts=[t for t in AUTH_FAILURES.get(client,[]) if now-t<AUTH_FAILURE_WINDOW]
   if len(attempts)>=AUTH_FAILURE_LIMIT:
    self.send_response(429);self.send_header("Retry-After",str(AUTH_FAILURE_WINDOW));self.send_header("Content-Length","0");self.end_headers();return False
  good="Basic "+base64.b64encode((USER+":"+PASSWORD).encode()).decode()
  if not hmac.compare_digest(self.headers.get("Authorization",""),good):
   with AUTH_LOCK:
    AUTH_FAILURES[client]=attempts+[now]
    if len(AUTH_FAILURES)>AUTH_FAILURE_MAX_CLIENTS:
     expired=[ip for ip,values in AUTH_FAILURES.items() if not values or now-values[-1]>=AUTH_FAILURE_WINDOW]
     for ip in expired:AUTH_FAILURES.pop(ip,None)
     while len(AUTH_FAILURES)>AUTH_FAILURE_MAX_CLIENTS:
      AUTH_FAILURES.pop(next(iter(AUTH_FAILURES)))
   self.send_response(401);self.send_header("WWW-Authenticate",'Basic realm="Exposure Monitor"');self.send_header("Content-Length","0");self.end_headers();return False
  with AUTH_LOCK:AUTH_FAILURES.pop(client,None)
  return True
 def end_headers(self):
  self.send_header("X-Content-Type-Options","nosniff")
  self.send_header("X-Frame-Options","DENY")
  self.send_header("Referrer-Policy","no-referrer")
  self.send_header("Permissions-Policy","camera=(), microphone=(), geolocation=()")
  self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
  self.send_header("Cache-Control","no-store")
  super().end_headers()
 def do_HEAD(self):
  if not self.auth():return
  return super().do_HEAD()
 def reply(self,status,obj):
  b=json.dumps(obj).encode();self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Cache-Control","no-store");self.send_header("X-Content-Type-Options","nosniff");self.send_header("Referrer-Policy","no-referrer");self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
 def do_GET(self):
  if self.path=="/healthz":
   status=readiness_status();status["status"]="ok";return self.reply(200,status)
  if self.path=="/readyz":
   status=readiness_status();return self.reply(200 if status["ready"] else 503,status)
  if not self.auth():return
  if self.path=="/api/watchlist":return self.reply(200,read_list())
  if self.path in ("/api/history","/api/audit"):
   name="history.jsonl" if self.path.endswith("history") else "audit.jsonl"; rows=[]
   try:rows=[json.loads(x) for x in (DATA/name).read_text().splitlines()[-500:]]
   except OSError:pass
   return self.reply(200,rows)
  if self.path.startswith("/api/"):return self.send_error(404)
  super().do_GET()
 def do_POST(self):
  if not self.auth():return
  origin=self.headers.get("Origin")
  host=self.headers.get("Host","")
  if origin:
   from urllib.parse import urlsplit
   if urlsplit(origin).netloc.lower()!=host.lower():return self.send_error(403,"Cross-origin request rejected")
  try:
   n=int(self.headers.get("Content-Length","0"))
   if n<1 or n>2097152:return self.send_error(413)
   obj=json.loads(self.rfile.read(n))
  except (ValueError,UnicodeDecodeError):return self.send_error(400,"Invalid JSON")
  if self.path=="/api/watchlist":
   if not isinstance(obj,list) or len(obj)>1000:return self.send_error(400,"Invalid watchlist")
   seen=set()
   for x in obj:
    try:x["value"]=monitor.normalize_target(x["type"],x["value"])
    except (ValueError,KeyError,TypeError) as ex:return self.send_error(400,str(ex))
    k=(x["type"],x["value"])
    if k in seen:return self.send_error(400,"Duplicate target")
    seen.add(k)
   write_list(obj);audit("watchlist_updated",detail=len(obj));return self.reply(200,{"status":"ok"})
  if self.path=="/api/check":
   try:t={"type":obj["type"],"value":monitor.normalize_target(obj["type"],obj["value"])}
   except (ValueError,KeyError,TypeError) as ex:return self.send_error(400,str(ex))
   r=check(t)
   with DATA_LOCK:
    items=read_list();found=False
    for i,x in enumerate(items):
     if x.get("type")==t["type"] and x.get("value")==t["value"]:items[i]=r;found=True
    if not found:items.append(r)
    write_list(items)
   return self.reply(200,{"target":r})
  return self.send_error(404)
 def log_message(self,format,*args):
  if len(args)>=5:LOGGER.info('http_request client=%s status=%s bytes=%s',self.client_address[0],args[3],args[4])
def readiness_status():
    """Return storage readiness and scheduler liveness without exposing paths."""
    writable = DATA.is_dir() and os.access(DATA, os.W_OK)
    scheduler_enabled = INTERVAL > 0
    last_success = SCHEDULER_LAST_SUCCESS
    age = None if last_success is None else max(0, int(time.time()) - last_success)
    # Allow at least five minutes for a cycle, or twice the configured interval.
    stale_after = max(300, INTERVAL * 120) if scheduler_enabled else None
    scheduler_healthy = (not scheduler_enabled) or (
        age is not None and age <= stale_after
    )
    return {
        "ready": writable,
        "storage_writable": writable,
        "scheduler_enabled": scheduler_enabled,
        "scheduler_healthy": scheduler_healthy,
        "scheduler_last_success": last_success,
        "scheduler_last_success_age_seconds": age,
        "scheduler_stale_after_seconds": stale_after,
    }

def scheduler():
 global SCHEDULER_LAST_SUCCESS
 while True:
  snapshot=read_list()
  updates={}
  for t in snapshot:
   try:updates[(t.get("type"),t.get("value"))]=check(t)
   except Exception as ex:
    LOGGER.warning('scheduled_check_failed error_type=%s',type(ex).__name__)
    audit("scheduled_check_failed",t.get("value"),str(ex)[:200])
  with DATA_LOCK:
   current=read_list()
   for i,t in enumerate(current):
    key=(t.get("type"),t.get("value"))
    if key in updates:current[i]=updates[key]
   if current:write_list(current)
  SCHEDULER_LAST_SUCCESS=int(time.time())
  time.sleep(max(5,INTERVAL*60))
def main():
 if not PASSWORD or len(PASSWORD)<16:raise SystemExit("Set EXPOSURE_PASSWORD to at least 16 characters before starting.")
 if INTERVAL<0:raise SystemExit("EXPOSURE_INTERVAL_MINUTES cannot be negative.")
 DATA.mkdir(parents=True,exist_ok=True)
 if INTERVAL>0:
  LOGGER.info('scheduler_started interval_minutes=%s',INTERVAL)
  threading.Thread(target=scheduler,daemon=True).start()
 LOGGER.info('server_start host=%s port=%s data_dir=%s',HOST,PORT,DATA)
 print("Authenticated dashboard at http://%s:%s"%(HOST,PORT))
 ThreadingHTTPServer((HOST,PORT),Handler).serve_forever()
if __name__=="__main__":main()
