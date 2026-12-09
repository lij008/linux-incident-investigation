import hmac, os, sys, time, json, re, shlex, shutil, subprocess, threading, sqlite3, hashlib, datetime, argparse
from pathlib import Path
from collections import deque, Counter
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import network_evidence as net
ROOT=Path(__file__).resolve().parent
DEMO=ROOT/'demo.txt'
DB=ROOT/'events.sqlite3'
# Fixed, read-only catalogue. No browser-supplied arguments.
CAT={}
def add(group,slide,kind,title,command,why,interpret):
    key=str(len(CAT)+1); CAT[key]=dict(id=key,group=group,kind=kind,title=title,command=command,why=why,interpret=interpret)
for item in [
('System','34–35','Volatile','System time','date -Is','Align evidence timestamps.','Compare offsets and clock drift.'),
('System','35','Current configuration','Time zone and NTP','timedatectl','Check clock configuration.','Clock synchronisation is not proof of exact historical accuracy.'),
('System','35','Current configuration','OS version','cat /etc/os-release','Identify the operating system.','Compare version with known support and patch information.'),
('System','35','Current configuration','Kernel','uname -a','Identify running kernel.','Version alone does not establish vulnerability.'),
('System','35','Volatile','Uptime','uptime','Identify recent restarts and load.','Load is not the same as CPU percentage.'),
('System','35','Volatile','Memory usage','free -h','Inspect memory capacity and use.','Available memory is more useful than free memory alone; this is not a memory dump.'),
('System','35','Current state','Block devices','lsblk','Identify disks and partitions.','A device list is not a forensic disk image.'),
('System','35','Current state','Disk usage','df -h','Check storage pressure.','Full disks can interrupt logging.'),
('System','35','Current state','Mounted filesystems','findmnt','Identify mounted storage.','Check unexpected mounts against the authorised baseline.'),
('Processes','34–35','Volatile','Running processes','ps -eo user,pid,ppid,comm,%cpu,%mem','Identify current processes.','Names alone do not prove malware; arguments omitted to avoid secrets.'),
('Processes','35','Volatile','Running services','systemctl list-units --type=service --state=running --no-pager','Identify active services.','Compare with expected services.'),
('Processes','35','Current configuration','Startup services','systemctl list-unit-files --type=service --no-pager','Inspect service startup configuration.','Enabled does not mean currently running.'),
('Processes','35','Current state','Scheduled timers','systemctl list-timers --all --no-pager','Identify scheduled execution.','Review unfamiliar timers with administrators.'),
('Processes','35','Current configuration','Cron metadata','ls -l /etc/cron.d /etc/cron.daily /etc/crontab','Locate scheduled-task configuration.','Metadata only; task contents require separate authorised review.'),
('Processes','35','Volatile','Kernel modules','lsmod','Identify loaded modules.','Unexpected modules require validation.'),
('Processes','35','Volatile','Open files','lsof -nP -u '+str(os.getuid()),'Inspect open files visible to dashboard user.','Limited to the dashboard user and permissions.'),
('Users','35','Current configuration','Accounts','getent passwd','Identify configured accounts.','System accounts are normal; no password hashes collected.'),
('Users','35','Current configuration','Groups','getent group','Review group membership.','Privileged groups require particular attention.'),
('Users','35','Volatile','Current sessions','who','Identify logged-in sessions.','A session does not establish the person operating it.'),
('Users','35','Historical','Login history','last -n 20','Review recent login records.','History availability depends on logging; shell history is not collected.'),
('Network','35','Current state','Interfaces and MAC','ip -br link','Identify network interfaces.','MAC addresses may change or be spoofed.'),
('Network','35','Current state','IP addresses','ip -br addr','Identify assigned addresses.','An address is not a person.'),
('Network','35','Current state','Routing table','ip route','Identify network paths.','Unexpected routes need context.'),
('Network','35','Volatile','ARP / neighbours','ip neigh','Inspect neighbour cache.','Entries are temporary and may be incomplete.'),
('Network','34–35','Volatile','Active sockets','ss -tunap','Inspect TCP/UDP sockets.','LISTEN and ESTAB represent different states; process visibility depends on permissions.'),
('Network','35','Volatile','Listening ports','ss -tuln','Identify local listening endpoints.','A new port is not automatically a threat.'),
('Network','38','Volatile','Interface counters','ip -s link','Review traffic statistics.','Counters are cumulative, not packet contents.'),
('Network','39–41','Current configuration','DNS configuration','resolvectl status','Identify DNS resolvers.','Resolver settings are not historical DNS query logs.'),
('Network','41','Volatile','DNS statistics','resolvectl statistics','Review resolver cache statistics.','Statistics do not identify individual requested domains.'),
('Network','39–40','Current state','DHCP client network state','networkctl status --no-pager','Inspect network configuration.','Client state cannot replace DHCP server lease history.'),
('Logs','36','Historical','System journal','journalctl -n 40 --no-pager','Review recorded system events.','Visibility and retention depend on journal permissions and settings.'),
('Logs','36','Historical','Kernel journal','journalctl -k -n 30 --no-pager','Review kernel events.','Missing events do not prove absence of activity.'),
('Logs','36','Historical','SSH authentication','journalctl -u ssh -n 40 --no-pager','Review authentication events.','Failures may be innocent mistakes.'),
('Web','43–44','Historical','Apache access log','tail -n 30 /var/log/apache2/access.log','Review HTTP requests.','HTTP status does not prove a database change.'),
('Web','44','Historical','Apache error log','tail -n 30 /var/log/apache2/error.log','Review server diagnostics.','Not every HTTP error appears here.'),
('Web','44','Historical','Log rotation','ls -lh /var/log/apache2','Locate current and archived logs.','Retention limits the available historical evidence.'),
('Web','44','Current configuration','Apache configuration metadata','ls -l /etc/apache2/sites-enabled /etc/apache2','Locate configuration files.','Review the relevant virtual host and LogFormat separately.'),
('Files','35, 43','Current state','Website file metadata','stat /var/www/html/index.html','Inspect file timestamps and permissions.','Modification time is not proof of who changed the file.'),
('Files','35','Current state','Demo file metadata','stat '+shlex.quote(str(DEMO)),'Inspect the controlled teaching file.','Compare modification time with other evidence.'),
('Files','35','Current state','Demo file hash','sha256sum '+shlex.quote(str(DEMO)),'Verify file integrity against baseline.','Hash differences show content changes, not intent.'),
('Infrastructure','39–41','Historical','DHCP server journal','journalctl -u isc-dhcp-server -n 30 --no-pager','Locate lease evidence if service exists.','Kea or external DHCP may use different sources.'),
('Infrastructure','41','Historical','DNS server journal','journalctl -u bind9 -n 30 --no-pager','Locate DNS service events.','Query logging must be configured separately.'),
('Infrastructure','36','Historical','Firewall events','journalctl -k -g UFW -n 30 --no-pager','Review logged firewall decisions.','Only logged decisions are visible.'),
('Infrastructure','36','Historical','FTP service journal','journalctl -u vsftpd -n 30 --no-pager','Locate FTP service events.','Transfer logging is configuration dependent.'),
('Infrastructure','46–47','Historical','Database journal','journalctl -u mysql -u mariadb -n 30 --no-pager','Locate database service events.','This is not a complete query or audit log.'),
('Infrastructure','46–47','Historical','MySQL error log','tail -n 30 /var/log/mysql/error.log','Inspect database diagnostics.','Query and audit logs must be configured separately.'),
('Monitoring','37','Historical','Suricata journal','journalctl -u suricata -n 30 --no-pager','Locate IDS service events if installed.','Service events are not necessarily IDS alerts.'),
('Monitoring','37','Historical','Snort journal','journalctl -u snort -n 30 --no-pager','Locate IDS service events.','Actual alert path depends on configuration.'),
('Monitoring','37–38','Current state','Zeek service status','systemctl status zeek --no-pager','Check optional network monitoring service.','Zeek produces structured network logs when deployed.'),
]: add(*item)

add('Network','','Historical','Today’s interface traffic','python3 '+shlex.quote(str(ROOT/'network_evidence.py'))+' traffic','Review sampled RX and TX totals for the local calendar day.','Only measured intervals since monitoring began; approximate totals, not complete daily traffic.')
add('Network','','Historical','Today’s inbound TCP connection attempts','python3 '+shlex.quote(str(ROOT/'network_evidence.py'))+' syn','Review recorded source and destination ports, including possible scan activity.','Optional capture must be running first. IPv4 initial SYN only; retransmissions possible; not proof of an attack.')

def run(command):
    args=shlex.split(command)
    if not shutil.which(args[0]): return {'status':'Unavailable','output':'Command not installed: '+args[0]}
    try:
        import selectors
        p=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env={**{k:v for k,v in os.environ.items() if k!='INCIDENT_RESET_PASSWORD'},'LC_ALL':'C','SYSTEMD_COLORS':'0'},start_new_session=True)
        data=bytearray(); deadline=time.monotonic()+3; limited=False
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout,selectors.EVENT_READ)
                while len(data)<24001:
                    remaining=deadline-time.monotonic()
                    if remaining<=0 or not sel.select(remaining):
                        return {'status':'Timeout','output':'Collection exceeded 3 seconds.'}
                    chunk=os.read(p.stdout.fileno(),min(4096,24001-len(data)))
                    if not chunk:break
                    data.extend(chunk)
                limited=len(data)>24000
            if limited:return {'status':'Truncated','output':bytes(data[:24000]).decode(errors='replace')+'\n[Output limit reached]'}
            p.wait(timeout=max(0.1,deadline-time.monotonic()))
            out=bytes(data).decode(errors='replace')
            return {'status':'Collected' if p.returncode==0 and '-- No entries --' not in out else 'Unavailable / no entries','output':out or '(No output)'}
        except subprocess.TimeoutExpired:return {'status':'Timeout','output':'Collection exceeded 3 seconds.'}
        finally:
            if p.poll() is None:p.kill()
            p.wait();p.stdout.close()
    except OSError as e: return {'status':'Unavailable','output':str(e)}

APACHE=re.compile(r'^(\S+) .*?\[([^]]+)\] "([^\"]*)" (\d{3})\s')
SSH=re.compile(r'Failed password .*? from (\S+) port ')
def parse_http(line):
    m=APACHE.match(line)
    if m: return m.group(1),int(m.group(4)),m.group(3)
    return None
# Stable keys: exclude queue counts, peer endpoints and process metadata.
COLLECTORS = {'ps','ss','lsof','tail','sha256sum','stat','ls','df','lsblk','findmnt','free','date','uname','uptime','who','last','getent','ip','resolvectl','networkctl','systemctl','timedatectl','cat','journalctl','hostnamectl','lsmod'}
def port_keys(output):
    result=set()
    for line in output.splitlines():
        fields=line.split()
        if len(fields)>=6 and fields[0] in ('tcp','udp') and fields[1] in ('LISTEN','UNCONN'):
            result.add(fields[0].upper()+' '+fields[4])
    return result

def process_keys(output):
    return {x.strip() for x in output.splitlines() if x.strip() and x.strip() not in COLLECTORS|{'(No output)'}}

class Engine:
    def __init__(self,db=DB):
        self.lock=threading.RLock(); self.db=sqlite3.connect(db,check_same_thread=False); self.db.execute('CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts TEXT, source TEXT, level TEXT, message TEXT, evidence TEXT, rule TEXT, command TEXT)'); self.db.commit(); self.windows={}; self.cool={}; self.baseline={}; self.health={}; self.stats={}; self.series=deque(maxlen=60); self.reqs=0; self.fails=0; self.stop=False; self.pending={}; self.reset_pending=False; self.reset_status="Not requested"; self.started=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"); self.changes={}; self.start_id=self.db.execute("SELECT COALESCE(MAX(id),0) FROM events").fetchone()[0]
    def event(self,source,level,message,evidence,rule='',command=''):
        with self.lock:
            self.db.execute('INSERT INTO events(ts,source,level,message,evidence,rule,command) VALUES(?,?,?,?,?,?,?)',(datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),source,level,message,evidence[:4000],rule,command)); self.db.execute('DELETE FROM events WHERE id <= (SELECT max(id)-1500 FROM events)'); self.db.commit()
    def threshold(self,key,n,source,message,line,command):
        now=time.monotonic(); q=self.windows.setdefault(key,deque(maxlen=300)); q.append((now,line))
        while q and q[0][0]<now-60:q.popleft()
        if len(q)>=n and now-self.cool.get(key,-1000)>=60:
            self.cool[key]=now; self.event(source,'Alert',message+' · '+key[1], '\n'.join(v for _,v in list(q)[-n:]),f'{n} events from the same source in 60 seconds',command)
        if len(self.windows)>1000:
            old=next(iter(self.windows)); self.windows.pop(old); self.cool.pop(old,None)
    def http(self,line):
        p=parse_http(line)
        if not p:return
        ip,status,req=p; self.reqs+=1; cmd='tail -n 30 /var/log/apache2/access.log'; self.event('Apache','Info',f'{ip} · {status} · {req}',line,command=cmd)
        self.threshold(('http',ip),30,'Apache','HTTP request-rate threshold exceeded',line,cmd)
        if status==404:self.threshold(('404',ip),5,'Apache','Repeated HTTP 404 responses',line,cmd)
    def ssh(self,line):
        m=SSH.search(line); cmd='journalctl -u ssh -n 40 --no-pager'
        if m:
            self.fails+=1; self.event('SSH','Warning','Failed authentication',line,command=cmd); self.threshold(('ssh',m[1]),3,'SSH','Repeated SSH authentication failures',line,cmd)
        elif 'Accepted ' in line:self.event('SSH','Info','Successful authentication',line,command=cmd)
    def change(self,key,level,message,evidence,rule,cmd,now):
        signature=(key,message)
        if now-self.changes.get(signature,-1000)<60:return
        self.changes[signature]=now
        if len(self.changes)>1000:self.changes.pop(next(iter(self.changes)))
        self.event(key,level,message,evidence,rule,cmd)
    def compare(self,key,values,cmd,now=None):
        now=time.monotonic() if now is None else now
        if key not in self.baseline:
            self.baseline[key]=set(values);return
        old=self.baseline[key]; new=values-old; removed=old-values
        if key=='Process names':
            for name in list(self.pending):
                if name not in values:self.pending.pop(name)
            for name in new:self.pending.setdefault(name,now)
            for name,t in list(self.pending.items()):
                if now-t>=10:
                    self.change(key,'Info','New persistent process: '+name,name,'New name observed for at least 10 seconds; collector names excluded',cmd,now)
                    self.pending.pop(name)
            # Keep existing names as observed; pending tracks persistence separately.
        elif key=='Listening ports':
            for v in sorted(new):self.change(key,'Warning','New listening endpoint: '+v,v,'New protocol/local address/port tuple',cmd,now)
            for v in sorted(removed):self.change(key,'Info','Listening endpoint closed: '+v,v,'Endpoint no longer present',cmd,now)
        elif new or removed:
            self.event(key,'Alert','File integrity changed: demo.txt' if key=='File integrity' else 'Changed '+key,'Previous: '+', '.join(sorted(old))+'\nCurrent: '+', '.join(sorted(values)),'Compare with previous successful snapshot',cmd)
        self.baseline[key]=set(values)
    def request_reset(self):
        with self.lock:
            if self.reset_pending:return False
            self.reset_pending=True; self.reset_status='Pending next successful sample';return True
    def apply_reset(self,ports,processes,digest):
        with self.lock:
            if not self.reset_pending:return False
            self.baseline={'Listening ports':set(ports),'Process names':set(processes),'File integrity':{digest}}
            self.pending.clear();self.changes.clear();self.reset_pending=False
            self.reset_status='Completed at '+datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
            self.event('Administration','Info','Monitoring baseline reset','New process, listening endpoint and demo file snapshots captured.','Password-protected reset')
            return True
    def clear_view(self):
        with self.lock:
            self.start_id=max(self.start_id,self.db.execute('SELECT COALESCE(MAX(id),0) FROM events').fetchone()[0])
            self.event('Administration','Info','Dashboard event view cleared','Historical database records and original Linux logs retained.','Password-protected clear')
    def snapshot(self):
        with self.lock:
            cols='id,ts,source,level,message,evidence,rule,command'
            fields=['id','time','source','level','message','evidence','rule','command']
            def records(sql,args=()):return [dict(zip(fields,r)) for r in self.db.execute(sql,args).fetchall()]
            rows=records(f'SELECT {cols} FROM events WHERE id>? ORDER BY id DESC LIMIT 120',(self.start_id,))
            alerts=records(f"SELECT {cols} FROM events WHERE id>? AND level IN ('Alert','Warning') ORDER BY id DESC LIMIT 120",(self.start_id,))
            count=self.db.execute("SELECT count(*) FROM events WHERE id>? AND level='Alert'",(self.start_id,)).fetchone()[0]
            return dict(events=rows,alerts=alerts,alert_count=count,stats=self.stats.copy(),series=list(self.series),health=self.health.copy(),session_started=self.started,reset_status=self.reset_status,baseline_ready=len(self.baseline)==3,network=list(getattr(self,'network_series',[])))

def follow_file(engine):
    path=Path('/var/log/apache2/access.log'); f=None; identity=None
    while not engine.stop:
        try:
            s=path.stat(); ident=(s.st_dev,s.st_ino)
            if f is None or identity!=ident:
                if f:f.close()
                f=path.open(errors='replace'); f.seek(0,2) if identity is None else None; identity=ident
            if s.st_size<f.tell():f.seek(0)
            for _ in range(500):
                line=f.readline(16384)
                if not line:break
                engine.http(line.strip())
            engine.health['Apache']='Reading live access log'
        except OSError as e:engine.health['Apache']=str(e)
        time.sleep(1)
    if f:f.close()

def follow_ssh(engine):
    while not engine.stop:
        try:
            p=subprocess.Popen(['journalctl','-u','ssh','-f','-n','0','--no-pager','-o','short-iso'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
            engine.health['SSH']='Journal follower started; access depends on permissions'
            for line in p.stdout:
                if 'permission' in line.lower() or 'not seeing messages' in line.lower():engine.health['SSH']=line.strip()
                else:engine.ssh(line.strip())
                if engine.stop:break
            p.terminate(); p.wait(timeout=3)
        except (OSError,subprocess.SubprocessError) as e:engine.health['SSH']=str(e)
        time.sleep(3)

def monitor(e):
    prev=None; lastreq=0; lastfail=0; high=False
    while not e.stop:
        try:
            cpu=list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9])); total=sum(cpu); idle=cpu[3]+cpu[4]; pct=None if prev is None or total==prev[0] else round(100*(1-(idle-prev[1])/(total-prev[0])),1); prev=(total,idle)
            mem={k:int(v.split()[0]) for k,v in (l.split(':',1) for l in Path('/proc/meminfo').read_text().splitlines())}; mp=round(100*(1-mem['MemAvailable']/mem['MemTotal']),1)
            ports=run('ss -H -tuln'); processes=run('ps -eo comm='); sockets=run('ss -H -tun');
            digest=hashlib.sha256(DEMO.read_bytes()).hexdigest()
            with e.lock:
                if e.reset_pending:
                    if ports['status']=='Collected' and processes['status']=='Collected':e.apply_reset(port_keys(ports['output']),process_keys(processes['output']),digest)
                    else:e.reset_status='Pending: process or port collection unavailable'
                else:
                    if ports['status']=='Collected':e.compare('Listening ports',port_keys(ports['output']),'ss -H -tuln')
                    if processes['status']=='Collected':e.compare('Process names',process_keys(processes['output']),'ps -eo comm=')
                    e.compare('File integrity',{digest},'sha256sum '+shlex.quote(str(DEMO)))
            nowhigh=(pct is not None and pct>=85) or mp>=90
            if nowhigh and not high:e.event('Resources','Alert','High system resource usage',f'CPU {pct}%, memory {mp}%','CPU ≥85% or memory ≥90%','cat /proc/stat; cat /proc/meminfo')
            high=nowhigh
            with e.lock:
                e.stats=dict(cpu=pct,memory=mp,connections=len(sockets['output'].splitlines()) if sockets['status']=='Collected' and sockets['output']!='(No output)' else (0 if sockets['status']=='Collected' else None),http=e.reqs,failed=e.fails,hash=digest)
                e.series.append(dict(http=e.reqs-lastreq,failed=e.fails-lastfail,cpu=pct,memory=mp));lastreq=e.reqs;lastfail=e.fails
            e.health['System']='Snapshot monitor running'
        except Exception as ex:e.health['System']=str(ex)
        time.sleep(3)

def network_monitor(e):
    e.network_series=deque(maxlen=120)
    previous={}; last=time.monotonic()
    while not e.stop:
        try:
            current=net.counters(); now=time.monotonic(); elapsed=now-last
            measured=net.rates(previous,current,elapsed); previous=current; last=now
            if measured:
                with e.lock:e.network_series.append({'ts':time.time(),'interfaces':measured})
                db=net.connect()
                try:net.save_sample(measured,elapsed,db)
                finally:db.close()
            e.health['Network traffic']='Sampling non-loopback interface counters every second'
        except (OSError,ValueError,sqlite3.Error) as ex:e.health['Network traffic']=str(ex);previous={}
        time.sleep(1)

class EvidenceCache:
    def __init__(self):
        self.lock=threading.Lock();self.slots=threading.BoundedSemaphore(3);self.cache={};self.inflight={}
    def get(self,item):
        key=item['id']
        with self.lock:
            old=self.cache.get(key)
            if old and time.monotonic()-old[0]<10:return dict(old[1],cached=True),200
            if key in self.inflight:waiter=self.inflight[key];owner=False
            else:
                if not self.slots.acquire(blocking=False):return {'error':'Collector busy; retry shortly'},503
                waiter=self.inflight[key]=threading.Event();owner=True
        if not owner:
            if not waiter.wait(5):return {'error':'Collection still running; retry shortly'},503
            with self.lock:
                old=self.cache.get(key)
                return (dict(old[1],cached=True),200) if old else ({'error':'Collection failed; retry shortly'},503)
        try:
            result=dict(net.today('traffic' if item['title']=='Today’s interface traffic' else 'syn') if item['title'] in ('Today’s interface traffic','Today’s inbound TCP connection attempts') else run(item['command']),collected_at=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'))
            with self.lock:self.cache[key]=(time.monotonic(),result)
            return dict(result,cached=False),200
        finally:
            with self.lock:self.inflight.pop(key,None);waiter.set();self.slots.release()

class AdminGuard:
    def __init__(self,password):
        self.password=password;self.lock=threading.Lock();self.attempts={}
    def check(self,ip,password):
        if not self.password:return 503,'Management password not configured'
        now=time.monotonic()
        with self.lock:
            self.attempts={k:v for k,v in self.attempts.items() if now-v[0]<60}
            if ip not in self.attempts and len(self.attempts)>=4096:return 429,'Too many attempts; retry later'
            start,count=self.attempts.get(ip,(now,0))
            if count>=5:return 429,'Too many attempts; retry in 60 seconds'
            self.attempts[ip]=(start,count+1)
            if not isinstance(password,str) or not hmac.compare_digest(password.encode(),self.password.encode()):return 403,'Incorrect management password'
            return 200,'OK'

class LabServer(ThreadingHTTPServer):
    def __init__(self,address,handler):
        super().__init__(address,handler);self.cache=EvidenceCache();self.guard=AdminGuard(os.environ.get('INCIDENT_RESET_PASSWORD',''))

class Handler(BaseHTTPRequestHandler):
    def send(self,body,typ='application/json',status=200):
        if not isinstance(body,bytes):body=json.dumps(body).encode()
        self.send_response(status);self.send_header('Content-Type',typ);self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.end_headers();self.wfile.write(body)
    def do_GET(self):
        if self.path=='/':return self.send((ROOT/'index.html').read_bytes(),'text/html; charset=utf-8')
        if self.path=='/api/catalog':return self.send(list(CAT.values()))
        if self.path=='/api/live':return self.send(self.server.engine.snapshot())
        if self.path.startswith('/api/evidence/'):
            item=CAT.get(self.path.rsplit('/',1)[-1])
            if not item:return self.send({'error':'Unknown evidence source'},status=404)
            body,status=self.server.cache.get(item);return self.send(body,status=status)
        return self.send({'error':'Not found'},status=404)
    def do_POST(self):
        if self.path not in ('/api/admin/reset','/api/admin/clear'):return self.send({'error':'Not found'},status=404)
        if self.headers.get('Content-Type','').split(';')[0].strip()!='application/json':return self.send({'error':'JSON required'},status=415)
        origin=self.headers.get('Origin')
        if origin and origin not in ('http://'+self.headers.get('Host',''),'https://'+self.headers.get('Host','')):return self.send({'error':'Cross-origin request rejected'},status=403)
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=4096:raise ValueError()
            self.connection.settimeout(5);body=json.loads(self.rfile.read(n))
            if not isinstance(body,dict):raise ValueError()
        except (ValueError,OSError):return self.send({'error':'Invalid request'},status=400)
        status,message=self.server.guard.check(self.client_address[0],body.get('password'))
        if status!=200:return self.send({'error':message},status=status)
        if self.path.endswith('/reset'):
            accepted=self.server.engine.request_reset()
            return self.send({'message':'Reset queued; check baseline status' if accepted else 'Reset already pending'},status=202 if accepted else 409)
        self.server.engine.clear_view();return self.send({'message':'Event view cleared; historical records retained'})
    def log_message(self,*args):pass

def main():
    p=argparse.ArgumentParser();p.add_argument('--port',type=int,default=8080);p.add_argument('--bind',default='0.0.0.0');a=p.parse_args()
    if os.geteuid()==0:sys.exit('Run as an ordinary user, not root.')
    if not DEMO.exists():DEMO.write_text('Controlled integrity demonstration\n')
    e=Engine(); server=LabServer((a.bind,a.port),Handler);server.engine=e
    for fn in (follow_file,follow_ssh,monitor,network_monitor):threading.Thread(target=fn,args=(e,),daemon=True).start()
    print(f'Incident Lab: http://{a.bind}:{a.port}',flush=True)
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:e.stop=True;server.server_close()
if __name__=='__main__':main()
