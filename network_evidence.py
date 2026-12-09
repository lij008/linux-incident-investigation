"""Read-only interface counters and optional inbound TCP SYN metadata journal."""
import datetime as dt
import ipaddress
import os
import re
import sqlite3
import sys
import time
from pathlib import Path

DB = Path(__file__).resolve().parent / 'network.sqlite3'
UTC = dt.timezone.utc

def counters():
    result = {}
    for line in Path('/proc/net/dev').read_text().splitlines()[2:]:
        name, values = line.split(':', 1)
        fields = values.split()
        if name.strip() != 'lo':
            result[name.strip()] = (int(fields[0]), int(fields[8]))
    return result

def rates(previous, current, elapsed):
    return {name: {'rx': round((pair[0]-previous[name][0])/elapsed, 1),
                   'tx': round((pair[1]-previous[name][1])/elapsed, 1)}
            for name, pair in current.items() if elapsed > 0 and name in previous
            and all(a >= b for a,b in zip(pair,previous[name]))}

def connect():
    db = sqlite3.connect(DB, timeout=5)
    db.execute('CREATE TABLE IF NOT EXISTS samples(ts REAL, iface TEXT, rx REAL, tx REAL, seconds REAL)')
    db.execute('CREATE TABLE IF NOT EXISTS syn(ts REAL, iface TEXT, src TEXT, sport INTEGER, dst TEXT, dport INTEGER)')
    db.execute('CREATE INDEX IF NOT EXISTS samples_time ON samples(ts)')
    db.execute('CREATE INDEX IF NOT EXISTS syn_time ON syn(ts)')
    db.commit()
    return db

def prune(db, table, cap):
    db.execute(f'DELETE FROM {table} WHERE ts < ?', (time.time()-7*86400,))
    db.execute(f'DELETE FROM {table} WHERE rowid <= (SELECT max(rowid)-? FROM {table})', (cap,))

def save_sample(current, elapsed, db):
    if not current: return
    db.executemany('INSERT INTO samples VALUES(?,?,?,?,?)', [(time.time(), name, v['rx'],v['tx'],elapsed) for name,v in current.items()])
    prune(db,'samples',500000); db.commit()

SYN = re.compile(r'^(\d+(?:\.\d+)?) IP (\d+\.\d+\.\d+\.\d+)\.(\d+) > (\d+\.\d+\.\d+\.\d+)\.(\d+):')
def parse_syn(line, iface):
    m=SYN.match(line)
    if not m:return None
    ts,src,sp,dst,dp=m.groups()
    try:
        ipaddress.IPv4Address(src);ipaddress.IPv4Address(dst)
        if not (0<=int(sp)<=65535 and 0<=int(dp)<=65535):return None
        return float(ts),iface,src,int(sp),dst,int(dp)
    except ValueError:return None

def ingest(iface):
    if iface not in counters(): raise SystemExit('Select a real non-loopback interface.')
    db=connect(); count=0
    for line in sys.stdin:
        row=parse_syn(line,iface)
        if row:
            db.execute('INSERT INTO syn VALUES(?,?,?,?,?,?)',row); count+=1
            if count%100==0 or count==1:prune(db,'syn',100000)
            db.commit()
    prune(db,'syn',100000);db.commit();db.close()

def today(kind):
    now=dt.datetime.now().astimezone(); start=dt.datetime.combine(now.date(),dt.time.min).timestamp()
    # Use local calendar day, not the dashboard session.
    try:
        from contextlib import closing
        with closing(connect()) as db:
            if kind=='traffic':
                rows=db.execute('SELECT iface, count(*), min(ts), max(ts), sum(rx*seconds), sum(tx*seconds) FROM samples WHERE ts>=? GROUP BY iface',(start,)).fetchall()
                out=['Interface | Samples | First/last sample (local) | Approx RX bytes | Approx TX bytes']
                for name,n,first,last,rx,tx in rows:out.append(f'{name} | {n} | {local(first)} – {local(last)} | {rx:,.0f} | {tx:,.0f}')
            else:
                rows=db.execute('SELECT ts,iface,src,sport,dst,dport FROM syn WHERE ts>=? ORDER BY ts DESC LIMIT 500',(start,)).fetchall()
                count=db.execute('SELECT count(*) FROM syn WHERE ts>=?',(start,)).fetchone()[0]
                out=[f'{count} retained inbound IPv4 TCP SYN observations today; showing latest 500.','Local time | Interface | Source IP:port | Destination IP:port']
                for ts,iface,src,sp,dst,dp in rows:out.append(f'{local(ts)} | {iface} | {src}:{sp} → {dst}:{dp}')
            if not rows:out.append('No observations retained today. Collection may not have been running.')
            return {'status':'Collected' if rows else 'No recorded observations','output':'\n'.join(out)}
    except (OSError,sqlite3.Error) as ex:return {'status':'Unavailable','output':str(ex)}

def local(ts):return dt.datetime.fromtimestamp(ts).astimezone().isoformat(timespec='seconds')

if __name__=='__main__':
    if os.geteuid()==0:raise SystemExit('Run metadata writer as an ordinary user.')
    if len(sys.argv)==3 and sys.argv[1]=='ingest':ingest(sys.argv[2])
    elif len(sys.argv)==2 and sys.argv[1] in ('traffic','syn'):print(today(sys.argv[1])['output'])
    else:raise SystemExit('Usage: network_evidence.py traffic|syn|ingest INTERFACE')
