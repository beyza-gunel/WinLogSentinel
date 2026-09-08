"""WinLogSentinel kontrolü: uygulama kodunu test eder, mevcut kuralları okur.

Kullanım: py WinLogSentinel_Kontrol.py --source WinLogSentinel_FINAL.py
Bu araç güvenlik duvarına kural eklemez/silmez. API anahtarını kaydetmez.
"""
import argparse
import ast
import base64
import csv
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock, patch


class CapturedSignal:
    def __init__(self, *args):
        self.values = []

    def emit(self, *values):
        self.values.append(values)


class TestThread:
    def __init__(self, *args):
        for name in dir(type(self)):
            if isinstance(getattr(type(self), name), CapturedSignal):
                setattr(self, name, CapturedSignal())

    def isInterruptionRequested(self):
        return False


def load_test_classes(path):
    # Ana uygulama başlatılmaz; yalnızca test edilen sınıflar alınır.
    tree = ast.parse(path.read_text(encoding='utf-8-sig'))
    wanted = {'LogWorker', 'DetectionEngine', 'FirewallWorker'}
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name in wanted]
    if len(classes) != len(wanted):
        raise ValueError('Bu dosyada beklenen sınıflar yok. Güncel ana dosyayı --source ile seçin.')
    network = SimpleNamespace(get=Mock(side_effect=RuntimeError('Testte ağ kapalı')))
    shell = SimpleNamespace(run=Mock(), CalledProcessError=subprocess.CalledProcessError,
                            TimeoutExpired=subprocess.TimeoutExpired)
    def normalized_ip(value):
        try:
            return str(ipaddress.ip_address(str(value).strip()))
        except (ValueError, TypeError):
            return ''

    namespace = dict(QThread=TestThread, Signal=CapturedSignal, os=os, csv=csv,
                     datetime=datetime, timedelta=timedelta, ipaddress=ipaddress,
                     requests=network, subprocess=shell, EVENT_TYPE_MAP={},
                     normalized_ip=normalized_ip, base64=base64, json=json, time=time)
    exec(compile(ast.Module(body=classes, type_ignores=[]), str(path), 'exec'), namespace)
    return namespace


def controlled_tests(path):
    ns = load_test_classes(path)
    Worker, Engine, Firewall = (ns[n] for n in ('LogWorker', 'DetectionEngine', 'FirewallWorker'))
    print('\n1. UYGULAMA KODUNUN KONTROLLÜ TESTLERİ (gerçek ağ/kural işlemi yok)')
    with tempfile.TemporaryDirectory(prefix='wls_kontrol_') as tmp:
        fixture = Path(tmp) / 'ioc_test.csv'
        with fixture.open('w', newline='', encoding='utf-8') as handle:
            writer = csv.writer(handle)
            writer.writerow(['Tarih', 'Saat', 'Event ID', 'Kullanıcı', 'IP', 'Hostname'])
            for address in ('203.0.113.10', '10.0.0.99', '192.168.1.20'):
                writer.writerow(['2026-09-07', '12:00:00', '4634', 'TEST', address, 'TEST-PC'])
        worker = Worker(str(fixture), 'Yerel Veritabanı (Çevrim dışı)',
                        ['203.0.113.10'], scan_mode='csv', test_ips=['10.0.0.99'])
        worker.run()
        assert not worker.error.values, worker.error.values
        events = [v[0] for v in worker.log_ready.values]
        assert len(events) == 3, 'Üç CSV kaydı bekleniyordu.'
        assert 'IOC MATCH' in events[0]['detection']
        assert 'TEST IP' in events[1]['detection']
        assert not events[2]['detection']
        assert ns['requests'].get.call_count == 0
        assert Engine().analyze(events[0])[1] >= 100
        assert Engine().analyze(events[1])[1] == 0
        print('GEÇTİ: CSV -> çevrimdışı IOC -> analiz; test IP ayrı, ağ isteği yok.')

    def fresh():
        return Worker('', 'VirusTotal Canlı Sorgu (Çevrim içi)', [], scan_mode='csv')

    # Gerçek anahtar varsa bile kontrollü testlerde kullanılmaz.
    with patch.dict(os.environ, {'VT_API_KEY': 'test-placeholder'}):
        for code, count, expected in ((200, 2, 'malicious'), (200, 0, 'clean'),
                                       (401, 0, 'unknown'), (403, 0, 'unknown'),
                                       (404, 0, 'unknown'), (429, 0, 'unknown'), (503, 0, 'unknown')):
            ns['requests'].get = Mock(return_value=SimpleNamespace(
                status_code=code, json=lambda: {'data': {'attributes': {
                    'last_analysis_stats': {'malicious': count, 'suspicious': 0, 'harmless': 5}}}}))
            assert fresh().check_virustotal('8.8.8.8') == expected
        ns['requests'].get = Mock(side_effect=TimeoutError('kontrollü zaman aşımı'))
        assert fresh().check_virustotal('8.8.8.8') == 'unknown'
        ns['requests'].get = Mock(return_value=SimpleNamespace(status_code=200,
                                                               json=lambda: {'data': {}}))
        incomplete = fresh().check_virustotal('8.8.8.8')
        assert incomplete == 'unknown', 'HATA: Eksik VT verisi temiz kabul ediliyor.'
        for stats, expected in (({}, 'unknown'),
                                ({'malicious': 0, 'suspicious': 0}, 'unknown'),
                                ({'malicious': True, 'suspicious': 0}, 'unknown'),
                                ({'malicious': -1, 'suspicious': 0}, 'unknown'),
                                ({'malicious': 0, 'suspicious': 2}, 'suspicious')):
            ns['requests'].get = Mock(return_value=SimpleNamespace(status_code=200,
                json=lambda: {'data': {'attributes': {'last_analysis_stats': stats}}}))
            assert fresh().check_virustotal('8.8.8.8') == expected
        ns['requests'].get = Mock()
        assert fresh().check_virustotal('192.168.1.2') == 'skipped'
        ns['requests'].get.assert_not_called()
        event = {'event_id': '4634', 'detection': 'VT BİLİNMİYOR: Kota'}
        assert Engine().analyze(event)[1] == 0
        print('GEÇTİ: Eksik/geçersiz VT verisi bilinmiyor; özel IP sorgulanmadı; API hatası risk puanı eklemedi.')
    with patch.dict(os.environ, {'VT_API_KEY': ''}):
        assert fresh().check_virustotal('8.8.8.8') == 'unknown'
    print('GEÇTİ: VT zararlı/sıfır tespit, 401/403/404/429/503, zaman aşımı, anahtar yok senaryoları.')

    test_ip = '203.0.113.10'
    receipt = {
        'ok': True, 'created': True, 'ip': test_ip,
        'profiles': [
            {'name': name, 'enabled': 'True', 'allow_local': 'NotConfigured'}
            for name in ('Domain', 'Private', 'Public')
        ],
        'rules': [{
            'enabled': 'True', 'direction': 'Inbound', 'action': 'Block',
            'profile': 'Any', 'primary_status': 'OK', 'remote': [test_ip],
            'local': ['Any'], 'protocol': 'Any', 'local_port': ['Any'],
            'remote_port': ['Any'], 'program': 'Any', 'service': 'Any'
        }]
    }
    ns['subprocess'].run = Mock(return_value=SimpleNamespace(
        returncode=0, stdout=json.dumps(receipt), stderr=''))
    fw = Firewall(test_ip)
    fw.run()
    assert fw.success_signal.values == [(test_ip,)]
    command = ns['subprocess'].run.call_args.args[0]
    assert command[0].lower().endswith('powershell.exe')
    assert '-EncodedCommand' in command
    print('GEÇTİ: Engelleme komutu ve Windows doğrulama makbuzu (taklit PowerShell). Yön: Inbound')

    existing = dict(receipt, created=False)
    ns['subprocess'].run = Mock(return_value=SimpleNamespace(
        returncode=0, stdout=json.dumps(existing), stderr=''))
    fw = Firewall(test_ip)
    fw.run()
    assert fw.already_blocked_signal.values == [(test_ip,)]

    for mocked in (
        SimpleNamespace(returncode=1, stdout=json.dumps({'ok': False, 'error': 'izin yok'}), stderr=''),
        SimpleNamespace(returncode=0, stdout='bozuk json', stderr=''),
    ):
        ns['subprocess'].run = Mock(return_value=mocked)
        fw = Firewall(test_ip)
        fw.run()
        assert fw.error_signal.values and not fw.success_signal.values
    ns['subprocess'].run = Mock(side_effect=FileNotFoundError('PowerShell test hatası'))
    fw = Firewall(test_ip)
    fw.run()
    assert fw.error_signal.values and not fw.success_signal.values
    ns['subprocess'].run = Mock(side_effect=subprocess.TimeoutExpired(['powershell.exe'], 30))
    fw = Firewall(test_ip)
    fw.run()
    assert fw.error_signal.values
    print('GEÇTİ: Başarısız/malformed/zaman aşımı/PowerShell yok senaryoları başarı sayılmadı.')


def check_local_ioc(path):
    file = path.parent / 'ioc_list.json'
    print('\n2. YEREL IOC DOSYASI')
    if not file.exists():
        print('EKSİK: Ana dosyanın yanında ioc_list.json bulunamadı.')
        return
    data = json.loads(file.read_text(encoding='utf-8-sig'))
    for key in ('malicious_ips', 'test_ips', 'whitelisted_ips'):
        values = data.get(key, [])
        if not isinstance(values, list):
            print('HATA:', key, 'liste olmalı.')
            continue
        invalid = 0
        for value in values:
            try:
                ipaddress.ip_address(value)
            except ValueError:
                invalid += 1
        print(f'{key}: {len(values)} kayıt, {invalid} geçersiz adres.')
    print('Not: Listede bulunmak, adresin bugün gerçekten zararlı olduğunu doğrulamaz.')


def windows_read_only():
    print('\n3. WINDOWS GÜVENLİK DUVARI (yalnızca okuma)')
    if os.name != 'nt':
        print('DENENEMEDİ: Gerçek kural kontrolü Windows üzerinde çalıştırılmalı.')
        return
    command = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()
Get-NetFirewallProfile | Select-Object Name, Enabled | Format-Table -AutoSize
$rules = @(Get-NetFirewallRule -PolicyStore ActiveStore | Where-Object { $_.DisplayName -like 'WinLogSentinel_Block_*' })
Write-Output ('Uygulamaya ait kural sayısı: ' + $rules.Count)
$rules | ForEach-Object {
    $r = $_
    $a = $r | Get-NetFirewallAddressFilter
    [PSCustomObject]@{Kural=$r.DisplayName; Etkin=$r.Enabled; Yon=$r.Direction; Eylem=$r.Action; IP=($a.RemoteAddress -join ',')}
} | Format-List
"""
    try:
        result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', command],
                                capture_output=True, encoding='utf-8', errors='replace', timeout=30)
        print(result.stdout.strip())
        if result.returncode:
            print('KONTROL BAŞARISIZ: Yönetici PowerShell ile tekrar deneyin.')
            print(result.stderr.strip())
        else:
            print('Kural görünmesi paketlerin gerçekten engellendiğinin uçtan uca testi değildir.')
    except (OSError, subprocess.TimeoutExpired) as error:
        print('DENENEMEDİ:', type(error).__name__)


def vt_connection():
    print('\n4. GERÇEK VIRUSTOTAL BAĞLANTISI (tek IP raporu isteği)')
    key = os.getenv('VT_API_KEY', '').strip()
    if not key:
        key = getpass.getpass('VT API anahtarını buraya girin (gizlidir; atlamak için Enter): ').strip()
    if not key:
        print('DENENEMEDİ: Anahtar girilmedi.')
        return
    try:
        import requests
        response = requests.get('https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8',
                                headers={'x-apikey': key, 'accept': 'application/json'}, timeout=(5, 15))
        meanings = {401: 'Anahtar/hesap doğrulanamadı.', 403: 'Erişim izni yok.',
                    404: 'IP raporu bulunamadı.', 429: 'Sorgu kotası dolmuş.'}
        print('HTTP:', response.status_code)
        if response.status_code == 200:
            stats = response.json().get('data', {}).get('attributes', {}).get('last_analysis_stats')
            if not isinstance(stats, dict) or 'malicious' not in stats:
                print('EKSİK YANIT: Tespit istatistikleri yok; temiz denilemez.')
            else:
                print('BAĞLANTI BAŞARILI: Anahtar doğrulandı, IP raporu alındı.')
                print('Zararlı tespiti:', stats.get('malicious'), '| Şüpheli tespiti:', stats.get('suspicious', 0))
                print('Bu sonuç bağlantı kontrolüdür; IP için güvenlik garantisi değildir.')
        else:
            print(meanings.get(response.status_code, 'Sunucu veya istek hatası.'))
    except ImportError:
        print('DENENEMEDİ: requests kurulu değil. Projenin requirements.txt paketlerini kurun.')
    except Exception as error:
        # Hata nesnesi/istek başlıkları yazdırılmaz; anahtar çıktıya düşmez.
        print('BAĞLANTI BAŞARISIZ:', type(error).__name__)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', default='WinLogSentinel_FINAL.py')
    parser.add_argument('--local-only', action='store_true', help='Gerçek Windows/VT kontrolünü atla')
    args = parser.parse_args()
    path = Path(args.source).resolve()
    print('İncelenen dosya:', path)
    if not path.is_file():
        print('Dosya bulunamadı. --source sonrasında çalıştırdığınız Python dosyasını yazın.')
        return 1
    print('SHA256:', hashlib.sha256(path.read_bytes()).hexdigest())
    try:
        controlled_tests(path)
        check_local_ioc(path)
    except Exception as error:
        print('KONTROLLÜ TEST TAMAMLANAMADI:', type(error).__name__, str(error))
        return 1
    if not args.local_only:
        windows_read_only()
        vt_connection()
    print('\nKontrol bitti. Gerçek engelleme eklenmedi, hiçbir kural silinmedi.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
