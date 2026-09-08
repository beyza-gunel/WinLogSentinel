"""Gerçek Qt akışı; ağ, Windows günlükleri ve güvenlik duvarı kontrollü taklittir."""
import os
os.environ['QT_QPA_PLATFORM'] = 'offscreen'
import sys, time, json, base64, copy, tempfile, importlib.util
from pathlib import Path
from datetime import datetime, timezone
from unittest.mock import patch, Mock
from types import SimpleNamespace
from PySide6.QtWidgets import QApplication
from PySide6.QtTest import QTest

path=Path(__file__).resolve().parents[1]/'main.py'
spec=importlib.util.spec_from_file_location('wls_auto',path)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
now=time.time();ip='8.8.4.4' # Sadece sentetik veride; ağ/Windows işlemleri taklit.
def event(i=1, **changes):
 e={'_origin':'windows_security','_live_session':'test','ip':ip,'user':'TEST',
    'event_id':'4625','source':'Microsoft-Windows-Security-Auditing','channel':'Security',
    'hostname':'TEST-PC','logon_type':'3','event_epoch':now,'record_id':str(i)}
 e.update(changes);return e

def receipt(address=ip, created=True):
 return {'ok':True,'created':created,'ip':address,
    'profiles':[{'name':n,'enabled':'True','allow_local':'NotConfigured'} for n in ['Domain','Private','Public']],
    'rules':[{'enabled':'True','direction':'Inbound','action':'Block','profile':'Any','primary_status':'OK',
    'remote':[address],'local':['Any'],'protocol':'Any','local_port':['Any'],'remote_port':['Any'],
    'program':'Any','service':'Any'}]}

policy=m.AutoBlockPolicy()
for i in range(9):assert not policy.evaluate(event(i),now,now-1)
assert policy.evaluate(event(9),now,now-1)
policy=m.AutoBlockPolicy()
for i in range(9):policy.evaluate(event(i),now,now-1)
assert not policy.evaluate(event(10,event_id='4624'),now,now-1)
assert not policy.evaluate(event(11),now,now-1)
policy=m.AutoBlockPolicy()
for i in range(20):assert not policy.evaluate(event(1),now,now-1), 'duplicate counted'
for kwargs in [{'_origin':'file'},{'logon_type':'5'},{'event_id':'4672'},{'ip':'127.0.0.1'},
               {'ip':'192.168.1.20'},{'ip':'203.0.113.254'},{'event_epoch':now-500},
               {'source':'CSV'},{'channel':'Application'},{'ip':'::ffff:127.0.0.1'}]:
 p=m.AutoBlockPolicy()
 for i in range(12):assert not p.evaluate(event(i,**kwargs),now,now-1)
for excluded in ['whitelist','test_ips']:
 p=m.AutoBlockPolicy()
 for i in range(12):assert not p.evaluate(event(i),now,now-1,**{excluded:[ip]})
for count in [0,1,2,True,None]:
 assert not m.AutoBlockPolicy().evaluate(event(vt_evidence={'result':'malicious','malicious':count,'checked_at':now}),now,now-1)
assert m.AutoBlockPolicy().evaluate(event(vt_evidence={'result':'malicious','malicious':3,'checked_at':now}),now,now-1)
assert not m.AutoBlockPolicy().evaluate(event(vt_evidence={'result':'malicious','malicious':30,'checked_at':now-601}),now,now-1)
assert m.normalized_ip('::ffff:8.8.4.4')==ip
print('PASS: thresholds, successful-login reset, duplicates, provenance, freshness, protected/test addresses')

m.FirewallWorker.validate_receipt(receipt(),ip)
for section,key,value in [('rules','enabled','False'),('rules','direction','Outbound'),('rules','action','Allow'),
                         ('rules','remote',['1.1.1.1']),('rules','local_port',['3389']),
                         ('rules','program','C:\\test.exe'),('profiles','enabled','False'),
                         ('profiles','allow_local','False')]:
 data=receipt();data[section][0][key]=value
 try:m.FirewallWorker.validate_receipt(data,ip)
 except ValueError:pass
 else:raise AssertionError((section,key,value))
print('PASS: wrong address, direction, disabled/narrow rule and inactive profiles cannot report success')

app=QApplication([]);w=m.MainWindow();w.add_audit_log=lambda msg:None
w.show()
def wait_for(predicate,seconds=5):
 deadline=time.monotonic()+seconds
 while not predicate():
  assert time.monotonic()<deadline,'Qt test timeout'
  QTest.qWait(10)

with patch.object(m.subprocess,'run') as shell:
 shell.return_value=SimpleNamespace(returncode=0,stdout=json.dumps(receipt()),stderr='')
 w.request_ip_block(ip,'Manuel kontrollü test')
 wait_for(lambda:not w.active_firewall_workers)
 assert ip in w.already_blocked_ips
 assert 'MANUEL ENGEL DOĞRULANDI' in w.lbl_defence_notice.text()
 script=base64.b64decode(shell.call_args.args[0][-1]).decode('utf-16-le')
 assert 'Get-NetFirewallRule -PolicyStore ActiveStore' in script
 assert 'Get-NetIPAddress' in script and 'New-NetFirewallRule' in script and '-Direction Inbound' in script
 # No claimed success on failed verification; pending state released for retries.
 bad=receipt('1.1.1.1');bad['profiles'][0]['enabled']='False'
 shell.return_value=SimpleNamespace(returncode=0,stdout=json.dumps(bad),stderr='')
 w.request_ip_block('1.1.1.1','Hata senaryosu')
 wait_for(lambda:not w.active_firewall_workers)
 assert '1.1.1.1' not in w.already_blocked_ips
 assert 'ENGELLEME DOĞRULANAMADI' in w.lbl_defence_notice.text()
print('PASS: manual blocking uses worker/verification; success/failure notifications reflect receipt')

# Real Windows XML parsing, QThread delivery, policy, firewall callback, label and report field.
stamp=datetime.fromtimestamp(now,timezone.utc).isoformat().replace('+00:00','Z')
xml=''.join(f'''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID><EventRecordID>{100+i}</EventRecordID>
<TimeCreated SystemTime="{stamp}"/><Computer>TEST-PC</Computer><Channel>Security</Channel></System>
<EventData><Data Name="TargetUserName">TEST</Data><Data Name="IpAddress">{ip}</Data><Data Name="LogonType">3</Data></EventData></Event>''' for i in range(10))
commands=[]
def fake_shell(command,**kw):
 commands.append(command)
 if command[0]=='wevtutil':return SimpleNamespace(returncode=0,stdout=xml,stderr='')
 return SimpleNamespace(returncode=0,stdout=json.dumps(receipt()),stderr='')
w.firewall_verified_at.clear();w.is_security_live_active=True;w.live_session_token='test';w.auto_armed_at=now-1
with patch.object(m.subprocess,'run',fake_shell):
 w.run_live_update()
 wait_for(lambda:len(w.analyzed_events)==10 and not w.active_firewall_workers)
 assert 'OTOMATİK ENGEL DOĞRULANDI' in w.lbl_defence_notice.text()
 assert sum(c[0]=='powershell.exe' for c in commands)==1
 assert w.last_seen_record_id==109
 assert w.analyzed_events[-1]['block_status']=='Windows gelen trafik engeli doğrulandı'
 assert w.dashboard_stats['suspicious']>0
 # Static malicious/test fixtures must never cause actual firewall operations.
 before=len(commands)
 for i in range(3):w.add_single_log_row_live({'record_id':f'csv{i}','event_id':'4634','ip':ip,'detection':'IOC MATCH DETECTED'},i)
 QTest.qWait(30);assert len(commands)==before
 w.auto_block_checkbox.setChecked(False)
 assert not w.automatic_block_reason(event(900,vt_evidence={'result':'malicious','malicious':50,'checked_at':now}))
print('PASS: live XML -> brute force -> single verified firewall request -> notification/report; static files cannot block')

# API stats remain explicit evidence and are cached between live reads.
state={'cache':{},'next_request':0}
a=m.LogWorker('','VirusTotal Canlı Sorgu (Çevrim içi)',[],scan_mode='live_security');a.shared_vt_state=state
b=m.LogWorker('','VirusTotal Canlı Sorgu (Çevrim içi)',[],scan_mode='live_security');b.shared_vt_state=state
with patch.dict(os.environ,{'VT_API_KEY':'test-placeholder'}),patch.object(m.requests,'get') as api:
 api.return_value=SimpleNamespace(status_code=200,json=lambda:{'data':{'attributes':{'last_analysis_stats':{'malicious':3,'suspicious':0,'harmless':10}}}})
 assert a.check_virustotal(ip)=='malicious'
 assert b.check_virustotal(ip)=='malicious'
 assert b.vt_last_stats['malicious']==3 and api.call_count==1
 assert b.check_virustotal('1.1.1.1')=='unknown' and api.call_count==1
print('PASS: VirusTotal evidence, shared cache and live request throttle')

w.is_security_live_active=False
w.close();QTest.qWait(100)
print('ALL AUTOMATIC DEFENCE TESTS PASSED; no real network request or Windows rule mutation')
