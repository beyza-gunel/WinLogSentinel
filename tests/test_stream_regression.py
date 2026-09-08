import os, sys, time, csv, tempfile, importlib.util
from pathlib import Path
from unittest.mock import patch
from PySide6.QtWidgets import QApplication
from PySide6.QtTest import QTest
os.environ['QT_QPA_PLATFORM']='offscreen'
p=Path(__file__).resolve().parents[1] / 'main.py'
spec=importlib.util.spec_from_file_location('wls',p); m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
app=QApplication([])
w=m.MainWindow();w.show()
w.add_audit_log=lambda msg: None
checks=0

def check():
 global checks
 n=len(w.analyzed_events)
 assert w.dashboard_stats['total']==n
 assert f'Toplam Olay: {n}<' in w.lbl_total.text() or w.lbl_total.text()==f'Toplam Olay: {n}',(n,w.lbl_total.text())
 assert w.log_table.rowCount()==min(n,10000)
 assert sum(w.dashboard_stats['risk'].values())==n
 checks+=1

def until(pred, seconds=20):
 deadline=time.monotonic()+seconds
 while not pred():
  assert time.monotonic()<deadline,'timed out'
  QTest.qWait(20);check()

def reset():
 w.cancel_file_stream(); w.log_table.setRowCount(0);w.analyzed_events=[]
 w.seen_logs_set.clear();w.seen_logs_deque.clear();w.reset_dashboard_stats();w.detection_engine=m.DetectionEngine()

with tempfile.TemporaryDirectory() as tmp:
 large=Path(tmp)/'large.csv';small=Path(tmp)/'small.csv'
 for path,count in [(large,12000),(small,37)]:
  with path.open('w',newline='') as f:
   out=csv.writer(f)
   for i in range(count):out.writerow(['2026-09-08','10:00:00', '4672' if i%5==0 else '4634','TEST','-','TEST-PC'])
 w.process_file(str(large),False,'csv')
 until(lambda: len(w.analyzed_events)>=250)
 before=len(w.analyzed_events);t=time.monotonic();w.btn_load_log.click();elapsed=time.monotonic()-t
 for _ in range(20):QTest.qWait(20);check()
 assert len(w.analyzed_events)==before
 assert elapsed<.1,elapsed
 assert not w.batch_timer.isActive()
 print('PASS: CSV stop, late records rejected, elapsed',round(elapsed,4),'s; preserved',before)
 reset();w.process_file(str(small),False,'csv')
 until(lambda:w._file_queue is None)
 assert len(w.analyzed_events)==37
 assert w.btn_export.isEnabled()
 print('PASS: restart after cancel, completion drains all 37 records')
 # Old completion cannot finish the new session.
 w.file_read_error('late stale error'); w.file_read_finished(False,'file')
 assert w._file_completion is None
 # Real XML parser and real QThread/UI with synthetic EVTX record source.
 class Record:
  def __init__(self,i): self.i=i
  def xml(self):return f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Test"/><EventID>4634</EventID><EventRecordID>{self.i}</EventRecordID><TimeCreated SystemTime="2026-09-08T10:00:00Z"/><Computer>TEST-PC</Computer></System><EventData><Data Name="TargetUserName">TEST</Data></EventData></Event>'
 class Evtx:
  def __init__(self,path): pass
  def __enter__(self):return self
  def __exit__(self,*a):pass
  def records(self):return (Record(i) for i in range(1500))
 with patch.object(m.evtx,'Evtx',Evtx):
  reset();w.process_file('synthetic.evtx',False,'file')
  until(lambda: len(w.analyzed_events)>=150)
  w.stop_analysis_worker();before=len(w.analyzed_events)
  until(lambda: not w.worker.isRunning())
  QTest.qWait(100);assert len(w.analyzed_events)==before
  reset();w.process_file('synthetic.evtx',False,'file')
  until(lambda:w._file_queue is None,30)
  assert len(w.analyzed_events)==1500
 print('PASS: EVTX XML streaming cancellation and complete 1500 rows; dashboard synchronized')
 # Complete a large file; table retention must not lose report/statistics data.
 reset();w.process_file(str(large),False,'csv')
 until(lambda:w._file_queue is None,60)
 assert len(w.analyzed_events)==12000
 assert w.log_table.rowCount()==10000
 assert w.dashboard_stats['suspicious']==2400
 assert w.log_table.verticalHeaderItem(0).text()=='2001'
 assert w.log_table.verticalHeaderItem(9999).text()=='12000'
 assert w.log_table.item(0,0).data(m.Qt.UserRole)==2000
 print('PASS: 12000-row completion, 10000-row view, full totals and risk counts')
 # Cancel an in-flight reputation lookup, start another file, then release old result.
 import threading
 entered=threading.Event();release=threading.Event()
 delayed=Path(tmp)/'delayed.csv'
 delayed.write_text('2026-09-08,10:00:00,4634,OLD,8.8.8.8,OLD-PC\n')
 def slow_vt(worker,ip):
  entered.set();release.wait(3);return 'clean'
 reset()
 online='VirusTotal Canlı Sorgu (Çevrim içi)'
 with patch.dict(os.environ,{'VT_API_KEY':'test-placeholder'}), patch.object(m.LogWorker,'check_virustotal',slow_vt):
  w.combo_ioc_mode.setCurrentText(online)
  w.process_file(str(delayed),False,'csv')
  until(entered.is_set)
  old=w.worker
  w.stop_analysis_worker();reset()
  w.combo_ioc_mode.setCurrentIndex(0)
  w.process_file(str(small),False,'csv')
  release.set()
  until(lambda:w._file_queue is None)
  until(lambda:not old.isRunning())
  QTest.qWait(100);check()
  assert len(w.analyzed_events)==37
  assert all(e['user']=='TEST' for e in w.analyzed_events)
 print('PASS: cancelled lookup and late old completion cannot contaminate a new file')
 # Switching from file import to live clears only the file session.
 reset();w.process_file(str(large),False,'csv')
 until(lambda:len(w.analyzed_events)>=50)
 with patch.object(w,'run_live_update'):
  w.toggle_security_live_mode()
  QTest.qWait(100);check()
  assert w.dashboard_stats['total']==0
  assert w.current_file_name=='Windows Security canlı akışı'
  assert w.is_security_live_active
  event={'record_id':'live1','event_id':'4634','user':'LIVE','ip':'-'}
  w.add_single_log_row_live(event,0)
  w.toggle_security_live_mode();w.toggle_security_live_mode()
  check();assert len(w.analyzed_events)==1
  w.toggle_security_live_mode()
 print('PASS: file-to-live resets, live stop/restart preserves session')
 # Producer must remain bounded even while UI consumer does not run.
 worker=m.LogWorker(str(large),'Yerel',[],scan_mode='csv');worker.event_queue=m.Queue(maxsize=20)
 worker.start();time.sleep(.15)
 assert worker.event_queue.qsize()==20
 worker.requestInterruption();assert worker.wait(500)
 print('PASS: full bounded queue cancels without a consumer')
 reset();w.process_file(str(Path(tmp)/'missing.evtx'),False,'file')
 until(lambda:w._file_queue is None)
 assert 'Hata' in w.statusBar().currentMessage()
 assert w.btn_load_log.isEnabled()
 print('PASS: read error returns to usable UI')
print('PASS:',checks,'intermediate dashboard/table comparisons')
w.close();QTest.qWait(100)
