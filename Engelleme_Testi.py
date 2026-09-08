"""Ana uygulamanın IOC -> kural -> bildirim zincirini Windows'ta test eder.

Kullanım: py Engelleme_Testi.py
main.py yanına koyun. Mevcut ana kod ve IOC dosyası değiştirilmez.
203.0.113.254 belgeleme adresi için GERÇEK gelen trafik engeli oluşturulur.
Test penceresi normal kapatıldığında yalnızca yeni test kuralı kaldırılır.
Bu test paketlerin gerçekten düşürüldüğünü doğrulamaz.
"""
import ast
import csv
import ctypes
import json
import ipaddress
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime

TEST_IP = '203.0.113.254'
RULE = 'WinLogSentinel_Block_' + TEST_IP


def powershell(command):
    prefix = "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[System.Text.UTF8Encoding]::new(); "
    result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', prefix + command],
                            capture_output=True, encoding='utf-8', errors='replace', timeout=30)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or 'PowerShell kural işlemi başarısız.')
    return result.stdout.lstrip('\ufeff').strip()


def read_rules(store='ActiveStore'):
    if store not in ('ActiveStore', 'PersistentStore'):
        raise ValueError('Geçersiz kural deposu.')
    command = f"""
$rows = @(Get-NetFirewallRule -PolicyStore {store} | Where-Object {{ $_.DisplayName -eq '{RULE}' }} | ForEach-Object {{
    $r = $_
    $a = $r | Get-NetFirewallAddressFilter
    [PSCustomObject]@{{ Id=$r.Name; Name=$r.DisplayName; Enabled=[string]$r.Enabled;
                       Direction=[string]$r.Direction; Action=[string]$r.Action;
                       Remote=@($a.RemoteAddress) }}
}})
ConvertTo-Json -InputObject $rows -Depth 5 -Compress
"""
    result = json.loads(powershell(command))
    if not isinstance(result, list):
        raise RuntimeError('Kural sorgusundan beklenmeyen yanıt alındı.')
    return result


def is_expected(row):
    # ConvertTo-Json tek adresi bazen liste yerine düz metin olarak döndürür;
    # Windows sürümünden bağımsız olarak hem biçimleri hem de /32 gösterimini kabul et.
    remote = row.get('Remote', [])
    if isinstance(remote, str):
        remote = [remote]
    remote_ok = False
    for value in remote if isinstance(remote, list) else []:
        try:
            network = ipaddress.ip_network(str(value), strict=False)
            remote_ok = (network.num_addresses == 1
                         and ipaddress.ip_address(TEST_IP) in network)
        except ValueError:
            continue
        if remote_ok:
            break
    return (row.get('Name') == RULE and str(row.get('Enabled')).lower() == 'true'
            and row.get('Direction') == 'Inbound' and row.get('Action') == 'Block'
            and remote_ok)


def cleanup():
    # Başlangıçta aynı adlı kural bulunursa test hiç başlamaz.
    # Sonradan başka adrese/yöne değiştirilmiş kurala dokunulmaz.
    for row in read_rules('PersistentStore'):
        if not is_expected(row):
            print('TEMİZLENMEDİ: Test kuralının özellikleri değişmiş; elle inceleyin:', RULE)
            continue
        identity = str(row['Id']).replace("'", "''")
        powershell(f"Remove-NetFirewallRule -PolicyStore PersistentStore -Name '{identity}'")
    if read_rules('PersistentStore') or read_rules('ActiveStore'):
        print('TEMİZLİK DOĞRULANAMADI: Kural hâlâ görünüyor:', RULE)
    else:
        print('TEMİZLİK TAMAM: Test kuralı kalmadı; diğer kurallar korunuyor.')


def prepare_copy(source, directory):
    copied = directory / 'main.py'
    shutil.copyfile(source, copied)
    (directory / 'ioc_list.json').write_text(json.dumps({
        'malicious_ips': [TEST_IP], 'test_ips': [], 'whitelisted_ips': []
    }), encoding='utf-8')
    fixture = directory / 'engelleme_testi.csv'
    with fixture.open('w', encoding='utf-8-sig', newline='') as handle:
        writer = csv.writer(handle)
        now = datetime.now()
        writer.writerow(['Tarih', 'Saat', 'Event ID', 'Kullanıcı', 'IP Adresi', 'Hostname', 'Process', 'Durum'])
        writer.writerow([now.strftime('%Y-%m-%d'), now.strftime('%H:%M:%S'), '4634',
                         'ENGELLEME_TESTI', TEST_IP, 'TEST-PC', '-', 'Sentetik engelleme testi'])
    return copied, fixture


def launch(source):
    with tempfile.TemporaryDirectory(prefix='WinLogSentinel_Engelleme_') as tmp:
        copied, fixture = prepare_copy(source, Path(tmp))
        module = runpy.run_path(str(copied), run_name='wls_engelleme_test')
        Window, Worker = module['MainWindow'], module['LogWorker']
        QApplication, QTimer = module['QApplication'], module['QTimer']
        app = QApplication([str(copied)])
        # Ana uygulamanın mevcut tema sabitini kullan.
        for node in ast.walk(ast.parse(copied.read_text(encoding='utf-8-sig'))):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == 'app'
                    and node.func.attr == 'setStyleSheet' and node.args
                    and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
                app.setStyleSheet(node.args[0].value)

        class TestWindow(Window):
            def closeEvent(self, event):
                workers = list(getattr(self, 'active_firewall_workers', []))
                workers += [getattr(self, 'worker', None), getattr(self, 'live_worker', None)]
                if any(w is not None and w.isRunning() for w in workers):
                    self.statusBar().showMessage('Test işlemi sürüyor. Birkaç saniye sonra tekrar kapatın.', 10000)
                    event.ignore()
                    return
                super().closeEvent(event)

        window = TestWindow()
        window.setWindowTitle('WinLogSentinel — GEÇİCİ ENGELLEME TESTİ — Bitince bu pencereyi kapatın')
        window.known_malicious_ips = [TEST_IP]
        window.test_ips = []
        window.whitelisted_ips = set()
        window.notifications_enabled = True
        window.current_file_name = 'Sentetik engelleme testi'
        window.current_file = str(fixture)
        # Test penceresinde sadece sonuçlar incelenir; ek kural/izleme işlemi açılmaz.
        for button in window.findChildren(module['QPushButton']):
            button.setEnabled(False)
        window.combo_ioc_mode.setEnabled(False)

        def start_test():
            window.worker = Worker(str(fixture), 'Yerel Veritabanı (Çevrim dışı)',
                                   [TEST_IP], scan_mode='csv', test_ips=[])
            # Dosya analizi otomatik korumayı bilerek çalıştırmaz. Bu kontrollü
            # testte FirewallWorker'ı doğrudan çağırarak gerçek Windows kuralı
            # oluşturma ve doğrulama yolunu test ediyoruz; ağ trafiği üretmiyoruz.
            requested = {'done': False}
            def show_and_request(event, row_idx):
                window.add_single_log_row_live(event, row_idx)
                if (not requested['done']) and isinstance(event, dict):
                    requested['done'] = True
                    window.request_ip_block(
                        TEST_IP,
                        'Kontrollü firewall kuralı testi',
                        automatic=False,
                        event=event,
                    )
            window.worker.log_ready.connect(show_and_request)
            window.worker.error.connect(window.handle_worker_error)
            # Bu gerçek uygulama yolu DetectionEngine ve FirewallWorker'ı çağırır.
            window.worker.start()

        window.showMaximized()
        QTimer.singleShot(1200, start_test)
        print('Test penceresi açılıyor. Olay ve alt bildirimin ekran görüntüsünü alın.')
        print('Ardından TEST PENCERESİNİ KAPATIN; kural kontrolü ve temizliği terminalde tamamlanacak.')
        app.exec()


def main():
    if os.name != 'nt':
        print('Bu gerçek kural testi yalnızca Windows üzerinde çalışır.')
        return 1
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print('VS Code veya PowerShell uygulamasını Yönetici olarak açıp tekrar çalıştırın.')
        return 1
    source = Path(__file__).resolve().parent / 'main.py'
    if not source.is_file():
        print('Bu dosyayı uygulamanızın main.py dosyasının yanına koyun.')
        return 1
    print('İncelenen ana uygulama:', source)
    print('Test IP:', TEST_IP, '| GERÇEK gelen trafik engelleme kuralı denenecek.')
    try:
        if read_rules('PersistentStore') or read_rules('ActiveStore'):
            print('TEST BAŞLAMADI: Aynı adlı kural zaten var; değiştirilmedi:', RULE)
            return 1
    except Exception as error:
        print('ÖN KONTROL BAŞARISIZ:', error)
        return 1
    try:
        launch(source)
        rows = read_rules()
        if rows and all(is_expected(row) for row in rows):
            print('KURAL TESTİ GEÇTİ: Etkin, gelen yönlü Block kuralında doğru IP görüldü.')
        else:
            print('KURAL TESTİ BAŞARISIZ: Beklenen etkin engelleme kuralı doğrulanamadı.')
        print('Bu sonuç kural oluşturmayı doğrular; gerçek paket engelleme testi yapılmadı.')
    except Exception as error:
        print('TEST TAMAMLANAMADI:', type(error).__name__, str(error))
        return 1
    finally:
        try:
            cleanup()
        except Exception as error:
            print('TEST KURALI TEMİZLENEMEDİ:', RULE, '|', type(error).__name__)
            print('Bu çıktıyı paylaşın. Test kuralı Windows güvenlik duvarında kalmış olabilir.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
