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

class WatchlistStorageError(RuntimeError):
    """Raised when persisted watchlist data exists but cannot be safely read."""


def read_list():
    with DATA_LOCK:
        path = DATA / "watchlist.json"
        try:
            raw = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise WatchlistStorageError("watchlist storage cannot be read") from exc
        try:
            rows = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise WatchlistStorageError("watchlist JSON is corrupt; restore a known-good backup before writing") from exc
        if not isinstance(rows, list) or any(not isinstance(item, dict) for item in rows):
            raise WatchlistStorageError("watchlist data has an invalid structure; restore a known-good backup before writing")
        return [dashboard_target(item) for item in rows]

def write_list(items):
    with DATA_LOCK:
        DATA.mkdir(parents=True, exist_ok=True)
        # Never replace an existing damaged watchlist with a new/partial list.
        if (DATA / "watchlist.json").exists():
            read_list()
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

def _read_alert_queue():
    try:
        rows = json.loads((DATA / "alert_queue.json").read_text())
        return rows if isinstance(rows, list) else []
    except (OSError, ValueError):
        return []

MAX_PENDING_ALERTS = 5000
MAX_COMPLETED_ALERT_HISTORY = 5000

def _write_alert_queue(rows):
    """Persist every pending alert; prune only completed history when bounded."""
    pending = [row for row in rows if row.get("status") == "pending"]
    completed = [row for row in rows if row.get("status") in ("sent", "dead")]
    if len(pending) > MAX_PENDING_ALERTS:
        raise ValueError("alert outbox pending capacity reached; pending alerts were not discarded")
    retained_completed = completed[-MAX_COMPLETED_ALERT_HISTORY:]
    retained = pending + retained_completed[-max(0, 10000 - len(pending)):]
    DATA.mkdir(parents=True, exist_ok=True)
    path = DATA / "alert_queue.json.tmp"
    with path.open("w") as stream:
        json.dump(retained, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(path, 0o600)
    path.replace(DATA / "alert_queue.json")

def _send_alert(channel, entry):
    payload = entry["payload"]
    if channel == "webhook":
        req = urllib.request.Request(entry["destination"], data=payload.encode(), headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as response:
            response.read(1)
        return
    import smtplib
    from email.message import EmailMessage
    message = EmailMessage()
    message["Subject"] = "Exposure Monitor alert: " + entry["target_value"]
    message["From"] = os.getenv("SMTP_FROM", "exposure-monitor@localhost")
    message["To"] = entry["destination"]
    message.set_content(payload)
    use_starttls = os.getenv("SMTP_STARTTLS", "true").strip().lower() not in ("0", "false", "no", "off")
    smtp_user = os.getenv("SMTP_USERNAME", "")
    if smtp_user and not use_starttls:
        raise ValueError("SMTP authentication requires STARTTLS")
    with smtplib.SMTP(os.getenv("SMTP_HOST", "localhost"), int(os.getenv("SMTP_PORT", "25")), timeout=10) as smtp:
        smtp.ehlo()
        if use_starttls:
            import ssl
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
        if smtp_user:
            smtp.login(smtp_user, os.getenv("SMTP_PASSWORD", ""))
        smtp.send_message(message)

def process_alert_queue(now=None):
    """Deliver due outbox entries and persist bounded exponential retry state."""
    now = int(time.time()) if now is None else int(now)
    with DATA_LOCK:
        queue = _read_alert_queue()
        state_path = DATA / "alert_state.json"
        try:
            state = json.loads(state_path.read_text())
            if not isinstance(state, dict):
                state = {}
        except (OSError, ValueError):
            state = {}
        changed = False
        for entry in queue:
            if entry.get("status") != "pending" or int(entry.get("next_attempt_at", 0)) > now:
                continue
            try:
                _send_alert(entry["channel"], entry)
                state.setdefault(entry["target"], {})[entry["channel"]] = entry["fingerprint"]
                entry["status"] = "sent"
                entry["sent_at"] = now
                entry.pop("last_error", None)
                audit(entry["channel"] + "_alert_sent", entry["target_value"])
            except Exception as ex:
                entry["attempts"] = int(entry.get("attempts", 0)) + 1
                entry["last_error"] = type(ex).__name__
                if entry["attempts"] >= 8:
                    entry["status"] = "dead"
                    audit("alert_delivery_dead_letter", entry["target_value"], entry["channel"])
                else:
                    delay = min(3600, 30 * (2 ** (entry["attempts"] - 1)))
                    entry["next_attempt_at"] = now + delay
                    audit(entry["channel"] + "_alert_retry_scheduled", entry["target_value"], delay)
            changed = True
        if changed:
            _write_alert_queue(queue)
            path = DATA / "alert_state.json.tmp"
            with path.open("w") as stream:
                json.dump(state, stream, indent=2)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(path, 0o600)
            path.replace(state_path)

def notify(t):
    high = [item for item in t.get("findings", []) if item.get("severity") == "high"]
    if not high:
        process_alert_queue()
        return
    target = str(t["type"]) + ":" + str(t["value"])
    fingerprint = alert_fingerprint(high)
    payload = json.dumps({"text": "Exposure Monitor high-severity finding: " + t["value"], "target": t, "findings": high})
    with DATA_LOCK:
        try:
            state = json.loads((DATA / "alert_state.json").read_text())
            if not isinstance(state, dict):
                state = {}
        except (OSError, ValueError):
            state = {}
        sent = state.get(target, {})
        queue = _read_alert_queue()
        destinations = {"webhook": os.getenv("ALERT_WEBHOOK_URL", ""), "email": os.getenv("ALERT_EMAIL_TO", "")}
        for channel, destination in destinations.items():
            if not destination or sent.get(channel) == fingerprint:
                continue
            exists = any(item.get("target") == target and item.get("channel") == channel and item.get("fingerprint") == fingerprint and item.get("status") in ("pending", "sent") for item in queue)
            if not exists:
                pending_count = sum(item.get("status") == "pending" for item in queue)
                if pending_count >= MAX_PENDING_ALERTS:
                    LOGGER.error("alert_outbox_capacity_reached channel=%s target=%s", channel, target)
                    audit("alert_outbox_capacity_reached", str(t["value"]), channel)
                    continue
                queue.append({
                    "id": hashlib.sha256((target + channel + fingerprint).encode()).hexdigest(),
                    "target": target, "target_value": str(t["value"]), "channel": channel,
                    "destination": destination, "fingerprint": fingerprint, "payload": payload,
                    "status": "pending", "attempts": 0, "created_at": int(time.time()),
                    "next_attempt_at": int(time.time())
                })
        if queue:
            _write_alert_queue(queue)
    process_alert_queue()

def alert_retry_worker(stop_event, poll_seconds=15):
    """Retry durable alert deliveries independently of recurring scan scheduling."""
    while not stop_event.is_set():
        try:
            process_alert_queue()
        except Exception as ex:
            LOGGER.error("alert_retry_worker_failed error_type=%s", type(ex).__name__)
        stop_event.wait(poll_seconds)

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
  if self.path=="/metrics":
   if not self.auth():return
   body=prometheus_metrics().encode("utf-8")
   self.send_response(200);self.send_header("Content-Type","text/plain; version=0.0.4; charset=utf-8");self.send_header("Cache-Control","no-store");self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body);return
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
    watchlist_ok = True
    if writable:
        try:
            read_list()
        except WatchlistStorageError:
            watchlist_ok = False
    storage_ready = writable and watchlist_ok
    scheduler_enabled = INTERVAL > 0
    last_success = SCHEDULER_LAST_SUCCESS
    age = None if last_success is None else max(0, int(time.time()) - last_success)
    # Allow at least five minutes for a cycle, or twice the configured interval.
    stale_after = max(300, INTERVAL * 120) if scheduler_enabled else None
    scheduler_healthy = (not scheduler_enabled) or (
        age is not None and age <= stale_after
    )
    return {
        "ready": storage_ready,
        "storage_writable": writable,
        "watchlist_readable": watchlist_ok,
        "scheduler_enabled": scheduler_enabled,
        "scheduler_healthy": scheduler_healthy,
        "scheduler_last_success": last_success,
        "scheduler_last_success_age_seconds": age,
        "scheduler_stale_after_seconds": stale_after,
    }

def prometheus_metrics():
    """Expose low-cardinality operational metrics without target or secret data."""
    status = readiness_status()
    try:
        queue = _read_alert_queue()
    except Exception:
        queue = []
    pending = sum(1 for item in queue if item.get("status") == "pending")
    dead = sum(1 for item in queue if item.get("status") == "dead")
    sent = sum(1 for item in queue if item.get("status") == "sent")
    lines = [
        "# HELP exposure_monitor_ready Whether application storage is writable.",
        "# TYPE exposure_monitor_ready gauge",
        "exposure_monitor_ready %d" % int(status["ready"]),
        "# HELP exposure_monitor_scheduler_enabled Whether recurring scans are enabled.",
        "# TYPE exposure_monitor_scheduler_enabled gauge",
        "exposure_monitor_scheduler_enabled %d" % int(status["scheduler_enabled"]),
        "# HELP exposure_monitor_scheduler_healthy Whether the scheduler heartbeat is fresh.",
        "# TYPE exposure_monitor_scheduler_healthy gauge",
        "exposure_monitor_scheduler_healthy %d" % int(status["scheduler_healthy"]),
        "# HELP exposure_monitor_alert_queue_entries Alert outbox entries by state.",
        "# TYPE exposure_monitor_alert_queue_entries gauge",
        'exposure_monitor_alert_queue_entries{state="pending"} %d' % pending,
        'exposure_monitor_alert_queue_entries{state="sent"} %d' % sent,
        'exposure_monitor_alert_queue_entries{state="dead"} %d' % dead,
    ]
    if status["scheduler_last_success"] is not None:
        lines.extend([
            "# HELP exposure_monitor_scheduler_last_success_timestamp_seconds Unix timestamp of last successful scan cycle.",
            "# TYPE exposure_monitor_scheduler_last_success_timestamp_seconds gauge",
            "exposure_monitor_scheduler_last_success_timestamp_seconds %d" % status["scheduler_last_success"],
        ])
    return "\n".join(lines) + "\n"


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
  process_alert_queue()
  SCHEDULER_LAST_SUCCESS=int(time.time())
  time.sleep(max(5,INTERVAL*60))
def bounded_int_env(name, default, minimum, maximum):
    """Read a bounded integer setting with an actionable startup error."""
    raw = os.getenv(name, str(default))
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise SystemExit("%s must be an integer between %s and %s." % (name, minimum, maximum))
    if not minimum <= value <= maximum:
        raise SystemExit("%s must be an integer between %s and %s." % (name, minimum, maximum))
    return value


def main():
 if not PASSWORD or len(PASSWORD)<16:raise SystemExit("Set EXPOSURE_PASSWORD to at least 16 characters before starting.")
 if INTERVAL<0:raise SystemExit("EXPOSURE_INTERVAL_MINUTES cannot be negative.")
 retry_poll_seconds = bounded_int_env("ALERT_RETRY_POLL_SECONDS", 15, 1, 300)
 DATA.mkdir(parents=True,exist_ok=True)
 retry_stop = threading.Event()
 retry_thread = threading.Thread(target=alert_retry_worker,args=(retry_stop,retry_poll_seconds),daemon=True,name="alert-retry-worker")
 retry_thread.start()
 LOGGER.info('alert_retry_worker_started poll_seconds=%s',retry_poll_seconds)
 if INTERVAL>0:
  LOGGER.info('scheduler_started interval_minutes=%s',INTERVAL)
  threading.Thread(target=scheduler,daemon=True).start()
 LOGGER.info('server_start host=%s port=%s data_dir=%s',HOST,PORT,DATA)
 print("Authenticated dashboard at http://%s:%s"%(HOST,PORT))
 httpd = ThreadingHTTPServer((HOST,PORT),Handler)
 try:
  httpd.serve_forever()
 except KeyboardInterrupt:
  LOGGER.info("server_shutdown_requested")
 finally:
  httpd.shutdown()
  httpd.server_close()
  retry_stop.set()
  retry_thread.join(timeout=12)
  if retry_thread.is_alive():
   LOGGER.warning("alert_retry_worker_shutdown_timeout")
  else:
   LOGGER.info("alert_retry_worker_stopped")
if __name__=="__main__":main()
