import sys
import csv
import json
import subprocess
import pandas as pd
import openpyxl
import os
import requests
import ipaddress
import time
import hashlib
import base64
from queue import Queue, Empty, Full
import Evtx.Evtx as evtx
from PySide6.QtCore import Qt
from datetime import datetime, timedelta
from collections import deque

import xml.etree.ElementTree as ET

from PySide6.QtCore import QTimer, Signal, QThread, QFileInfo
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QPushButton, QVBoxLayout,
    QHBoxLayout, QGridLayout, QWidget, QTableWidget, QTableWidgetItem,
    QFileDialog, QLabel, QGroupBox, QMessageBox, QAbstractItemView,
    QComboBox, QLineEdit, QInputDialog, QDialog, QListWidget,
    QDialogButtonBox, QCheckBox, QSystemTrayIcon, QStyle
)
from PySide6.QtGui import QColor, QFont

from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)
from reportlab.lib.styles import getSampleStyleSheet

EVENT_TYPE_MAP = {
    "4624": "Successful Logon",
    "4625": "Failed Logon",
    "4634": "Logoff",
    "4648": "Explicit Credential Logon",
    "4672": "Special Privilege",
    "4688": "Process Creation",
    "4720": "Account Creation",
    "4722": "Account Enabled",
    "4724": "Password Reset",
    "4732": "Group Membership Change",
    "4740": "Account Lockout",
    "1102": "Audit Log Cleared",
    "5379": "Credential Access"
}

DISPLAY_TRANSLATIONS = {
    "Successful Logon": "Başarılı Oturum Açma", "Failed Logon": "Başarısız Oturum Açma",
    "Logoff": "Oturum Kapatma", "Explicit Credential Logon": "Açık Kimlik Bilgisiyle Oturum",
    "Special Privilege": "Özel Yetki Ataması", "Process Creation": "Process Oluşturma",
    "Account Creation": "Hesap Oluşturma", "Account Enabled": "Hesap Etkinleştirme",
    "Password Reset": "Parola Sıfırlama", "Group Membership Change": "Grup Üyeliği Değişikliği",
    "Account Lockout": "Hesap Kilitleme", "Audit Log Cleared": "Denetim Günlüğü Temizlendi",
    "Credential Access": "Kimlik Bilgisi Erişimi", "Other": "Diğer",
    "Normal Activity": "Normal Aktivite", "Normal Aktivite": "Normal Aktivite",
    "🟢 Low": "🟢 Düşük", "🟡 Medium": "🟡 Orta", "🟠 High": "🟠 Yüksek",
    "🔴 Critical": "🔴 Kritik", "☠️ Fatal": "☠️ Acil/Kritik",
    "Low": "Düşük", "Medium": "Orta", "High": "Yüksek", "Critical": "Kritik", "Fatal": "Acil/Kritik",
    "Rule 1: Possible Brute Force": "Kural 1: Olası Kaba Kuvvet",
    "Rule 2: Multiple Failed Login": "Kural 2: Çok Sayıda Başarısız Giriş",
    "Rule 3: Suspicious Admin Privilege Activity": "Kural 3: Şüpheli Yönetici Yetkisi",
    "Rule 4: Suspicious Process": "Kural 4: Şüpheli Process",
    "Rule 5: Unusual Login Time": "Kural 5: Olağandışı Giriş Saati",
    "Rule 6: Unusual Login IP": "Kural 6: Olağandışı Giriş IP'si",
    "Rule 7: Explicit Credential Logon": "Kural 7: Açık Kimlik Bilgisiyle Oturum",
    "Rule 8: Audit Log Cleared": "Kural 8: Denetim Günlüğü Temizlendi",
    "Rule 9: Account Lockout": "Kural 9: Hesap Kilitleme",
    "Rule 10: New Account Created": "Kural 10: Yeni Hesap Oluşturuldu",
    "Rule 11: Failed Logins Followed by Successful Login": "Kural 11: Başarısız Girişler Sonrası Başarılı Oturum Açma",
    "IOC MATCH DETECTED": "IOC EŞLEŞMESİ TESPİT EDİLDİ",
    "TEST IP ALGILANDI": "TEST IP ALGILANDI",
}

def display_text(value):
    text = str(value)
    for source, target in sorted(DISPLAY_TRANSLATIONS.items(), key=lambda item: len(item[0]), reverse=True):
        text = text.replace(source, target)
    return text

class TimelineDialog(QDialog):

    def __init__(self, events, parent=None):
        super().__init__(parent)

        self.setWindowTitle("🕒 Olay Zaman Çizelgesi")
        self.resize(800, 600)

        layout = QVBoxLayout(self)

        self.list_widget = QListWidget()
        layout.addWidget(self.list_widget)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Close
        )

        buttons.rejected.connect(self.reject)

        layout.addWidget(buttons)

        sorted_events = sorted(
            events,
            key=lambda x: (
                x.get("datetime")
                if isinstance(x.get("datetime"), datetime)
                else datetime.min
            )
        )

        for event in sorted_events:

            detection = event.get(
                "detection",
                "Normal Aktivite"
            )

            text = (
                f"{event.get('date', '-')} "
                f"{event.get('time', '-')}  |  "
                f"Olay {event.get('event_id', '-')}  |  "
                f"{event.get('user', '-')}  |  "
                f"{event.get('ip', '-')}  |  "
                f"{display_text(event.get('risk', '-'))}  |  "
                f"{display_text(detection)}"
            )

            self.list_widget.addItem(text)
        
class ClickableLabel(QLabel):
    clicked = Signal()
    def mousePressEvent(self, event):
        self.clicked.emit()
        super().mousePressEvent(event)

class DetectionEngine:

    def __init__(self):
        self.failed_attempts = {}
        self.login_history = {}

    def analyze(self, event):

        detections = []
        score = 0

        event_id = str(event.get("event_id", "")).strip()
        user = event.get("user", "-")
        ip = event.get("ip", "-")
        process = event.get("process", "-")
        event_time = event.get("datetime")

        # =====================================================
        # IOC / VIRUSTOTAL
        # =====================================================

        external_detection = event.get("detection", "")

        if external_detection:

            detections.append(external_detection)

            # Gerçek IOC / VT eşleşmesi
            if (
                "IOC MATCH" in external_detection
                or "VT DETECTED" in external_detection
            ):
                score += 100

            # VT sorgusu başarısız / bilinmiyor
            elif "BİLİNMİYOR" in external_detection:
                # Bağlantı/kota hatası saldırı kanıtı değildir; açıklama korunur.
                score += 0
            elif "VT ŞÜPHELİ" in external_detection:
                score += 5

            # Test IP gerçek tehdit değildir
            elif "TEST IP" in external_detection:
                score += 0

        # =====================================================
        # RULE 1 + RULE 2
        # FAILED LOGIN / BRUTE FORCE
        # =====================================================

        if event_id == "4625":

            key = (user, ip)

            if key not in self.failed_attempts:
                self.failed_attempts[key] = []

            if event_time is not None:

                self.failed_attempts[key].append(event_time)

                threshold = event_time - timedelta(minutes=5)

                self.failed_attempts[key] = [
                    t
                    for t in self.failed_attempts[key]
                    # Tam 5 dakika dolduğunda eski deneme artık sayılmasın.
                    if t > threshold
                ]

            count = len(self.failed_attempts[key])

            if count >= 10:

                detections.append(
                    f"Rule 1: Possible Brute Force "
                    f"({count} attempts / 5 min)"
                )

                score += 20

            elif count >= 6:

                detections.append(
                    f"Rule 2: Multiple Failed Login "
                    f"({count} attempts / 5 min)"
                )

                # 6–9 deneme, brute-force eğilimini turuncu/yüksek
                # seviyeye taşır; otomatik firewall engeli yine 10. denemede.
                score += 10

            elif count >= 3:

                detections.append(
                    f"Rule 2: Multiple Failed Login "
                    f"({count} attempts / 5 min)"
                )

                score += 5

            else:

                detections.append(
                    f"Failed Login ({count}. attempt)"
                )

                score += 1

        # =====================================================
        # BAŞARILI LOGIN → BRUTE FORCE SAYACINI SIFIRLA
        # =====================================================

        if event_id == "4624":
            # Başarılı girişte yalnızca aynı kullanıcı/IP akışını sıfırla.
            # Windows bazı 4624 kayıtlarında IP'yi '-' verdiği için bu durumda
            # kullanıcının bilinen tüm başarısız giriş akışları eşleştirilir.
            matching_keys = []
            if ip and ip != "-":
                for candidate in ((user, ip), (user, "-")):
                    if candidate in self.failed_attempts and candidate not in matching_keys:
                        matching_keys.append(candidate)
            else:
                matching_keys = [
                    key for key in self.failed_attempts
                    if key[0] == user
                ]

            previous_failures = 0
            if event_time is not None:
                threshold = event_time - timedelta(minutes=5)
                for key in matching_keys:
                    self.failed_attempts[key] = [
                        t for t in self.failed_attempts[key]
                        if t > threshold
                    ]
                    previous_failures += len(self.failed_attempts[key])
            else:
                previous_failures = sum(
                    len(self.failed_attempts[key]) for key in matching_keys
                )

            # Üç veya daha fazla başarısız girişten sonra başarı geldiyse,
            # başarılı olayın üzerine korelasyon uyarısını yaz; sayaç daha sonra
            # sıfırlanır ve yeni başarısız girişler 1. denemeden başlar.
            if previous_failures >= 3:
                detections.append(
                    "Rule 11: Failed Logins Followed by Successful Login "
                    f"({previous_failures} attempts / 5 min)"
                )
                score += 5

            for key in matching_keys:
                self.failed_attempts.pop(key, None)

        # =====================================================
        # RULE 3 - SUSPICIOUS ADMIN ACTIVITY
        # =====================================================

        if event_id == "4672":

            detections.append(
                "Rule 3: Suspicious Admin Privilege Activity"
            )

            score += 5

        # =====================================================
        # RULE 4 - SUSPICIOUS PROCESS
        # =====================================================

        suspicious_processes = {
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe"
        }

        process_name = os.path.basename(
            str(process)
        ).lower()

        if (
            event_id == "4688"
            and process_name in suspicious_processes
        ):

            detections.append(
                f"Rule 4: Suspicious Process "
                f"({process_name})"
            )

            score += 10

        # =====================================================
        # RULE 5 - UNUSUAL LOGIN TIME
        # =====================================================

        if (
            event_id == "4624"
            and event_time is not None
        ):

            hour = event_time.hour

            if hour < 6 or hour >= 20:

                detections.append(
                    "Rule 5: Unusual Login Time"
                )

                score += 5

        # =====================================================
        # RULE 6 - UNUSUAL LOGIN IP
        # Aynı kullanıcı kısa geçmişte farklı IP'den giriyorsa
        # =====================================================

        if event_id == "4624":

            previous_login = self.login_history.get(user)
            if isinstance(previous_login, tuple):
                previous_ip, previous_login_time = previous_login
            else:
                # Eski oturum kayıtlarıyla uyumluluk.
                previous_ip, previous_login_time = previous_login, None

            recent_login_window = (
                previous_login_time is None
                or event_time is None
                or event_time - previous_login_time <= timedelta(minutes=5)
            )

            if (
                previous_ip
                and previous_ip != "-"
                and ip
                and ip != "-"
                and previous_ip != ip
                and recent_login_window
            ):

                detections.append(
                    "Rule 6: Unusual Login IP"
                )

                score += 5

            if ip and ip != "-":
                self.login_history[user] = (ip, event_time)

        # =====================================================
        # EXTRA RULE - EXPLICIT CREDENTIAL
        # =====================================================

        if event_id == "4648":

            detections.append(
                "Rule 7: Explicit Credential Logon"
            )

            score += 3

        # =====================================================
        # EXTRA RULE - AUDIT LOG CLEARED
        # =====================================================

        if event_id == "1102":

            detections.append(
                "Rule 8: Audit Log Cleared"
            )

            score += 20

        # =====================================================
        # EXTRA RULE - ACCOUNT LOCKOUT
        # =====================================================

        if event_id == "4740":

            detections.append(
                "Rule 9: Account Lockout"
            )

            score += 10

        # =====================================================
        # EXTRA RULE - NEW ACCOUNT
        # =====================================================

        if event_id == "4720":

            detections.append(
                "Rule 10: New Account Created"
            )

            score += 8

        return detections, score   

class RiskEngine:

    @staticmethod
    def calculate(score):

        if score <= 4:
            return "🟢 Low"

        elif score <= 9:
            return "🟡 Medium"

        elif score <= 19:
            return "🟠 High"

        elif score <= 49:
            return "🔴 Critical"

        return "☠️ Fatal"
         

# Eski dağıtımdaki örnek adresler doğrulanmış tehdit listesi değildir.
LEGACY_EXAMPLE_IPS = frozenset({'185.15.15.15', '45.33.32.156', '93.114.45.1'})


def normalized_ip(value):
    try:
        address = ipaddress.ip_address(str(value).strip())
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return str(address)
    except ValueError:
        return ''


class AutoBlockPolicy:
    """Yalnızca güncel, yerel Windows Security kaynağından gelen ağ oturumları."""
    def __init__(self):
        self.failures = {}

    def evaluate(self, event, now, armed_at, whitelist=(), test_ips=()):
        ip = normalized_ip(event.get('ip', ''))
        if not ip or event.get('_origin') != 'windows_security':
            return ''
        address = ipaddress.ip_address(ip)
        excluded = {normalized_ip(x) for x in (*whitelist, *test_ips)}
        if not address.is_global or address.is_multicast or ip in excluded:
            return ''
        if event.get('source') != 'Microsoft-Windows-Security-Auditing':
            return ''
        if event.get('channel') != 'Security' or str(event.get('logon_type')) not in ('3', '8', '10'):
            return ''
        stamp = event.get('event_epoch')
        if type(stamp) not in (int, float) or not max(armed_at, now - 120) <= stamp <= now + 5:
            return ''
        event_id = str(event.get('event_id', ''))
        if event_id not in ('4624', '4625'):
            return ''
        # Süresi geçen kaynakları temizle; zaman penceresini olay saatine göre tut.
        self.failures = {k: deque((x for x in v if x[0] > now - 300), maxlen=10)
                         for k, v in self.failures.items() if any(x[0] > now - 300 for x in v)}
        key = (ip, event.get('hostname', ''))
        if key not in self.failures and len(self.failures) >= 4096:
            # Bellek sınırında eski bir kaydı atmak yanlış engel üretmez.
            self.failures.pop(next(iter(self.failures)))
        attempts = self.failures.setdefault(key, deque(maxlen=10))
        user = str(event.get('user', '')).casefold()
        record_id = str(event.get('record_id', ''))
        if event_id == '4624':
            # Başarılı oturum aynı hesabın yanlış parola serisini sona erdirir.
            attempts = deque((x for x in attempts if x[1] != user), maxlen=10)
            self.failures[key] = attempts
        elif record_id and not any(x[2] == record_id for x in attempts):
            attempts.append((stamp, user, record_id))
        vt = event.get('vt_evidence') or {}
        count = vt.get('malicious')
        checked_at = vt.get('checked_at')
        if (vt.get('result') == 'malicious' and type(count) is int and count >= 3
                and type(checked_at) in (int, float) and 0 <= now - checked_at <= 600):
            return f'VirusTotal: {count} zararlı tespiti; canlı dış ağ oturumu'
        if event_id == '4625' and len(attempts) >= 10:
            return 'Aynı dış IP’den 5 dakika içinde 10 başarısız ağ/uzak masaüstü girişi'
        return ''


class FirewallWorker(QThread):
    success_signal = Signal(str)
    already_blocked_signal = Signal(str)
    error_signal = Signal(str, str)

    def __init__(self, ip_address, parent=None):
        super().__init__(parent)
        self.ip_address = normalized_ip(ip_address)

    @staticmethod
    def build_script(ip):
        # IP, ipaddress ile doğrulanıp normalleştirildiği için PowerShell kodu olamaz.
        return r'''
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$ip = '__IP__'
$label = 'WinLogSentinel_Block_' + $ip
try {
    $local = @(Get-NetIPAddress -ErrorAction Stop | Select-Object -ExpandProperty IPAddress)
    $gateways = @(Get-NetRoute -ErrorAction Stop | Where-Object {
        $_.DestinationPrefix -eq '0.0.0.0/0' -or $_.DestinationPrefix -eq '::/0'
    } | Select-Object -ExpandProperty NextHop)
    if ($ip -in $local -or $ip -in $gateways) { throw 'Bilgisayarin veya varsayilan ag gecidinin IP adresi engellenemez.' }
    $old = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.DisplayName -eq $label })
    if ($old.Count -gt 0) {
        # Eski/elle değiştirilmiş aynı isimli uygulama kuralını yalnızca
        # doğrulama için yenile; başka Windows kurallarına dokunma.
        $old | Remove-NetFirewallRule -Confirm:$false
    }
    New-NetFirewallRule -PolicyStore PersistentStore -Name $label -DisplayName $label -Group 'WinLogSentinel' -Direction Inbound -Action Block -Enabled True -Profile Any -RemoteAddress $ip -Protocol Any | Out-Null
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    $active = @(Get-NetFirewallRule -PolicyStore ActiveStore | Where-Object { $_.DisplayName -eq $label })
    $details = @($active | ForEach-Object {
        $rule = $_
        $address = $rule | Get-NetFirewallAddressFilter
        $port = $rule | Get-NetFirewallPortFilter
        $app = $rule | Get-NetFirewallApplicationFilter
        $service = $rule | Get-NetFirewallServiceFilter
        [pscustomobject]@{
            enabled = [string]$rule.Enabled; direction = [string]$rule.Direction
            action = [string]$rule.Action; profile = [string]$rule.Profile
            primary_status = [string]$rule.PrimaryStatus
            remote = @($address.RemoteAddress); local = @($address.LocalAddress)
            protocol = [string]$port.Protocol; local_port = @($port.LocalPort); remote_port = @($port.RemotePort)
            program = [string]$app.Program; service = [string]$service.Service
        }
    })
    [pscustomobject]@{
        ok = $true; created = ($old.Count -eq 0); ip = $ip; rules = $details
        profiles = @($profiles | ForEach-Object {
            [pscustomobject]@{name=[string]$_.Name; enabled=[string]$_.Enabled; allow_local=[string]$_.AllowLocalFirewallRules}
        })
    } | ConvertTo-Json -Depth 6 -Compress
} catch {
    [pscustomobject]@{ok=$false; error=$_.Exception.Message} | ConvertTo-Json -Compress
    exit 1
}
'''.replace('__IP__', ip)

    @staticmethod
    def validate_receipt(data, ip):
        if not isinstance(data, dict) or data.get('ok') is not True or data.get('ip') != ip:
            raise ValueError('Windows kural doğrulaması başarısız.')
        profiles = data.get('profiles') or []
        if (not isinstance(profiles, list) or len(profiles) != 3
                or any(not isinstance(p, dict) for p in profiles)
                or any(str(p.get('enabled')).lower() != 'true'
                or str(p.get('allow_local')).lower() == 'false' for p in profiles)):
            raise ValueError('Güvenlik duvarı profili kapalı veya yerel kurallar ilkeyle devre dışı; engelleme doğrulanamadı.')
        rules = data.get('rules') or []
        def matches(rule):
            if not isinstance(rule, dict):
                return False
            remote = rule.get('remote') or []
            try:
                correct_ip = len(remote) == 1 and ipaddress.ip_network(remote[0], strict=False).num_addresses == 1 and ipaddress.ip_address(ip) in ipaddress.ip_network(remote[0], strict=False)
            except (ValueError, TypeError):
                return False
            return (correct_ip and str(rule.get('enabled')).lower() == 'true'
                and rule.get('direction') == 'Inbound' and rule.get('action') == 'Block'
                and rule.get('profile') == 'Any' and rule.get('primary_status') == 'OK'
                and rule.get('local') == ['Any'] and rule.get('protocol') == 'Any'
                and rule.get('local_port') == ['Any'] and rule.get('remote_port') == ['Any']
                and rule.get('program') == 'Any' and rule.get('service') == 'Any')
        if not isinstance(rules, list) or not rules or not any(matches(rule) for rule in rules):
            raise ValueError('Doğru IP için etkin ve kapsamı tam gelen trafik Block kuralı bulunamadı.')

    def run(self):
        try:
            address = ipaddress.ip_address(self.ip_address)
            if address.is_loopback or address.is_unspecified or address.is_multicast:
                raise ValueError('Bu adres engelleme için uygun değil.')
            script = self.build_script(self.ip_address)
            encoded = base64.b64encode(script.encode('utf-16-le')).decode('ascii')
            result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=30,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            try:
                data = json.loads(result.stdout.lstrip('\ufeff').strip())
            except (ValueError, AttributeError):
                raise ValueError('Windows doğrulama yanıtı okunamadı. Yönetici yetkisini kontrol edin.')
            if not isinstance(data, dict):
                raise ValueError('Windows doğrulama yanıtının biçimi geçersiz.')
            if result.returncode != 0 or data.get('ok') is not True:
                raise ValueError(str(data.get('error') or 'Kural uygulanamadı. Yönetici olarak çalıştırın.'))
            self.validate_receipt(data, self.ip_address)
            signal = self.success_signal if data.get('created') else self.already_blocked_signal
            signal.emit(self.ip_address)
        except subprocess.TimeoutExpired:
            self.error_signal.emit(self.ip_address, 'İşlem zaman aşımına uğradı; kuralın durumu doğrulanamadı.')
        except OSError:
            self.error_signal.emit(self.ip_address, 'Windows PowerShell başlatılamadı.')
        except (ValueError, TypeError, KeyError) as exc:
            self.error_signal.emit(self.ip_address, str(exc))
        except Exception:
            self.error_signal.emit(self.ip_address, 'Beklenmeyen Windows yanıtı; engelleme doğrulanamadı.')


class LogWorker(QThread):
    @staticmethod
    def csv_header_map(parts):
        """Türkçe/İngilizce başlıkları ortak alan adlarına eşler."""
        aliases = {
            'date': ('date', 'tarih'), 'time': ('time', 'saat'),
            'event_id': ('eventid', 'olaykimligi', 'olayid'),
            'user': ('user', 'username', 'kullanici'),
            'ip': ('ip', 'ipaddress', 'ipadresi'),
            'hostname': ('hostname', 'computer', 'computername', 'bilgisayaradi'),
            'process': ('process', 'processname', 'islem', 'islemprocess'),
            'status': ('status', 'durum'),
        }
        mapping = {}
        for index, value in enumerate(parts):
            key = str(value).strip().lower().translate(str.maketrans('ıişğüöç', 'iisguoc'))
            key = ''.join(c for c in key if c.isalnum())
            for field, names in aliases.items():
                if key in names:
                    mapping[field] = index
                    break
        return mapping if {'date', 'time', 'event_id'}.issubset(mapping) else None

    @staticmethod
    def normalize_csv_row(parts, mapping=None):
        """Mevcut analiz motoruna tarih/saat/id/user/ip/host/process/status verir."""
        parts = [p.strip() for p in parts]
        if mapping is None:
            # Başlıksız eski sekiz sütunlu dosyaların sırası korunur.
            return parts if len(parts) >= 6 else None
        required = ('date', 'time', 'event_id')
        if any(mapping[k] >= len(parts) or not parts[mapping[k]] for k in required):
            return None
        fields = ('date', 'time', 'event_id', 'user', 'ip', 'hostname', 'process', 'status')
        return [parts[mapping[k]] or '-' if k in mapping and mapping[k] < len(parts)
                else '-' for k in fields]

    @staticmethod
    def read_windows_fields(system, event_data, ns):
        """XML alanlarını sıralarından bağımsız, kaynaktaki anlamıyla okur."""
        fields = {}
        if event_data is not None:
            fields = {
                item.get("Name"): (item.text or "").strip()
                for item in event_data.findall(f"{ns}Data")
            }

        def first(*names):
            return next((fields[name] for name in names
                         if fields.get(name) not in (None, "", "-")), "-")

        # SYSTEM geçerli bir hedeftir; SubjectUserName ile değiştirilmez.
        user = first("TargetUserName", "SubjectUserName")
        ip = first("IpAddress", "SourceNetworkAddress")
        # Computer olayı kaydeden makinedir; WorkstationName kaynak makinedir.
        computer = (system.findtext(f"{ns}Computer") or "").strip() or "-"
        process = first("NewProcessName", "ProcessName")
        return user, ip, computer, process

    
    security_last_id_updated = Signal(int)
    log_ready = Signal(dict, int)
    logs_batch_ready = Signal(list)
    analysis_finished = Signal(int)
    error = Signal(str)
    position_updated = Signal(int) # 🚀 Yeni imleç konumunu ana sınıfa bildirmek için eklenen sinyal

    def create_event(
        self,
        tarih,
        saat,
        event_id,
        kullanici,
        ip,
        hostname,
        process,
        event_type,
        source,
        durum,
        record_id
    ):
        try:
            event_datetime = datetime.strptime(
                f"{tarih} {saat}",
                "%Y-%m-%d %H:%M:%S"
            )
        except ValueError:
            event_datetime = None

        return {
            "date": tarih,
            "time": saat,
            "datetime": event_datetime,
            "event_id": str(event_id),
            "user": kullanici,
            "ip": ip,
            "hostname": hostname,
            "process": process,
            "event_type": event_type,
            "source": source,
            "status": durum,
            "record_id": str(record_id),
            "detection": "",
            "detections": [],
            "score": 0,
            "risk": "🟢 Low",
            "recommended_action": ""
        }

    def __init__(self, file_path, ioc_mode, known_malicious_ips, scan_mode="gecmis_evtx", last_seen_record_id=0, test_ips=None):
        super().__init__()
        self.file_path = file_path
        self.ioc_mode = ioc_mode
        self.known_malicious_ips = known_malicious_ips
        self.scan_mode = scan_mode
        self.last_seen_record_id = last_seen_record_id
        # Doğrudan içeride güvenle tanımlıyoruz (gelmezse boş set yap)
        self.test_ips = test_ips if test_ips is not None else set()

    def publish_file_event(self, event, index):
        """Dosya üreticisini ekran hızına sınırlar; iptal dolu kuyrukta da işler."""
        output = getattr(self, "event_queue", None)
        if output is None:
            # Kontrol araçları ve eski sinyal tüketicileriyle uyumluluk.
            if not self.isInterruptionRequested():
                self.log_ready.emit(event, index)
                return True
            return False
        while not self.isInterruptionRequested():
            try:
                output.put(event, timeout=0.05)
                return True
            except Full:
                continue
        return False

    def run(self):
        try:
            total_records_processed = 0
            
            if self.scan_mode == "live_security":
                total_records_processed = self.parse_wevtutil_live()
                
            elif self.scan_mode == "live_file":
                if not self.file_path or not os.path.exists(self.file_path):
                    return
                
                current_position = self.last_seen_record_id
                new_rows = []
                
                with open(self.file_path, "rb") as file:
                    file_size = os.path.getsize(self.file_path)
                    first_line = file.readline().decode('utf-8-sig', errors='replace')
                    csv_mapping = self.csv_header_map(next(csv.reader([first_line]), []))
                    
                    if current_position > file_size:
                        current_position = 0
                        self.last_seen_record_id = 0
                        
                    file.seek(current_position)
                    
                    valid_lines = []
                    while True:
                        if self.isInterruptionRequested():
                            break
                            
                        line_bytes = file.readline()
                        if not line_bytes:
                            break
                            
                        if not line_bytes.endswith(b'\n'):
                            break
                            
                        line_str = line_bytes.decode("utf-8-sig", errors="ignore")
                        valid_lines.append(line_str)
                        current_position = file.tell()
                        
                if valid_lines:
                    for parts in csv.reader(valid_lines):
                        if self.isInterruptionRequested():
                            break
                    
                        parts = [p.strip() for p in parts]

                        if self.csv_header_map(parts) is not None:
                            continue

                        normalized = self.normalize_csv_row(parts, csv_mapping)
                        if normalized is not None:
                            new_rows.append(normalized)
                
                total_records_processed = len(new_rows)
                
                for idx, row in enumerate(new_rows):
                    if self.isInterruptionRequested():
                        break
                    
                    ip = row[4] if len(row) > 4 else "-"
                    
                    tespit_nedeni = ""
                    if ip and ip != "-":
                        if getattr(self, 'ioc_mode', '') == "VirusTotal Canlı Sorgu (Çevrim içi)":
                            vt_result = self.check_virustotal(ip)
                            if vt_result == "malicious":
                                tespit_nedeni = "🚨 VT DETECTED (VirusTotal Zararlı Tespiti)"
                            elif vt_result == "clean":
                                tespit_nedeni = "VT TAMAMLANDI: Raporda zararlı veya şüpheli tespit yok."
                            elif vt_result == "unknown":
                                tespit_nedeni = "⚠️ VT BİLİNMİYOR: " + self.vt_last_message
                            elif vt_result == "suspicious":
                                tespit_nedeni = "⚠️ VT ŞÜPHELİ (VirusTotal raporunda şüpheli tespit)"
                            elif vt_result == "skipped":
                                tespit_nedeni = "VT SORGULANMADI: " + self.vt_last_message
                        else:
                            if hasattr(self, 'known_malicious_ips') and ip in self.known_malicious_ips:
                                tespit_nedeni = "🚨 IOC MATCH DETECTED (Zararlı IP Tespiti)"
                            elif hasattr(self, 'test_ips') and ip in self.test_ips:
                                tespit_nedeni = "🧪 TEST IP ALGILANDI (Simülasyon)"
    
                    try:
                        dt_obj = datetime.strptime(f"{row[0]} {row[1]}", "%Y-%m-%d %H:%M:%S")
                    except:
                        dt_obj = None

                    event = {
                        "date": row[0],
                        "time": row[1],
                        "event_id": str(row[2]),
                        "user": row[3] if len(row) > 3 else "-",
                        "ip": ip,
                        "hostname": row[5] if len(row) > 5 else "-",      
                        "process": row[6] if len(row) > 6 else "-",       
                        "event_type": EVENT_TYPE_MAP.get(str(row[2]), "Other"),
                        "source": "CSV",
                        "status": row[7] if len(row) > 7 else "-",        
                        "record_id": f"{current_position}_{idx}",
                        "datetime": dt_obj,
                        "detection": tespit_nedeni,
                        "detections": [tespit_nedeni] if tespit_nedeni else [],
                        "score": 0,
                        "risk": "🟢 Low",
                        "recommended_action": ""
                    }
                    self.log_ready.emit(event, idx)

                self.position_updated.emit(current_position)
                
            elif self.scan_mode == "csv":
                if not self.file_path or not os.path.exists(self.file_path):
                    return
                
                with open(self.file_path, "r", encoding="utf-8-sig", errors="ignore") as file:
                    csv_mapping = None
                    for idx, parts in enumerate(csv.reader(file)):
                        if self.isInterruptionRequested():
                            break
                    
                        parts = [p.strip() for p in parts]

                        if idx == 0:
                            csv_mapping = self.csv_header_map(parts)
                            if csv_mapping is not None:
                                continue

                        parts = self.normalize_csv_row(parts, csv_mapping)
                        if parts is None:
                            continue

                        if len(parts) >= 6:
                            ip = parts[4] if len(parts) > 4 else "-"
                            tespit_nedeni = ""
                            if ip and ip != "-":
                                if getattr(self, 'ioc_mode', '') == "VirusTotal Canlı Sorgu (Çevrim içi)":
                                    vt_result = self.check_virustotal(ip)
                                    if vt_result == "malicious":
                                        tespit_nedeni = "🚨 VT DETECTED (VirusTotal Zararlı Tespiti)"
                                    elif vt_result == "clean":
                                        tespit_nedeni = "VT TAMAMLANDI: Raporda zararlı veya şüpheli tespit yok."
                                    elif vt_result == "unknown":
                                        tespit_nedeni = "⚠️ VT BİLİNMİYOR: " + self.vt_last_message
                                    elif vt_result == "suspicious":
                                        tespit_nedeni = "⚠️ VT ŞÜPHELİ (VirusTotal raporunda şüpheli tespit)"
                                    elif vt_result == "skipped":
                                        tespit_nedeni = "VT SORGULANMADI: " + self.vt_last_message
                                else:
                                    if hasattr(self, 'known_malicious_ips') and ip in self.known_malicious_ips:
                                        tespit_nedeni = "🚨 IOC MATCH DETECTED (Zararlı IP Tespiti)"
                                    elif hasattr(self, 'test_ips') and ip in self.test_ips:
                                        tespit_nedeni = "🧪 TEST IP ALGILANDI (Simülasyon)"
    
                            try:
                                dt_obj = datetime.strptime(f"{parts[0]} {parts[1]}", "%Y-%m-%d %H:%M:%S")
                            except:
                                dt_obj = None

                            event = {
                                "date": parts[0],
                                "time": parts[1],
                                "event_id": str(parts[2]),
                                "user": parts[3] if len(parts) > 3 else "-",
                                "ip": ip,
                                "hostname": parts[5] if len(parts) > 5 else "-",   
                                "process": parts[6] if len(parts) > 6 else "-",    
                                "event_type": EVENT_TYPE_MAP.get(str(parts[2]), "Other"),
                                "source": "CSV",
                                "status": parts[7] if len(parts) > 7 else "-",     
                                "record_id": str(idx),
                                "datetime": dt_obj,
                                "detection": tespit_nedeni,
                                "detections": [tespit_nedeni] if tespit_nedeni else [],
                                "score": 0,
                                "risk": "🟢 Low",
                                "recommended_action": ""
                            }
                            if not self.publish_file_event(event, idx):
                                break
                            total_records_processed += 1
            else:    
                temp_path = self.file_path
                    
                with evtx.Evtx(temp_path) as evtx_file:
                    ns = '{http://schemas.microsoft.com/win/2004/08/events/event}'
                    
                    total_records_processed = 0
                    
                    for idx, record in enumerate(evtx_file.records()):
                        if self.isInterruptionRequested(): 
                            break
                            
                        total_records_processed = idx + 1
                        
                        try:
                            root = ET.fromstring(record.xml())
                            system = root.find(f'{ns}System')
                            event_data = root.find(f'{ns}EventData')
                            if system is None: continue
                            
                            event_id = system.find(f'{ns}EventID').text if system.find(f'{ns}EventID') is not None else ""
                            
                            provider = system.find(f'{ns}Provider')
                            source = "-"
                            if provider is not None:
                                source = provider.get("Name", "-")

                            event_type = EVENT_TYPE_MAP.get(str(event_id), "Other")

                            raw_time = system.find(f'{ns}TimeCreated').get('SystemTime') if system.find(f'{ns}TimeCreated') is not None else ""
                            record_id_el = system.find(f'{ns}EventRecordID')
                            event_record_id = record_id_el.text if record_id_el is not None else str(idx)
                            
                            tarih, saat = "-", "-"
                            if raw_time:
                                dt_local = datetime.fromisoformat(raw_time.replace("Z", "+00:00")).astimezone()
                                t_str, s_str = dt_local.strftime("%Y-%m-%d"), dt_local.strftime("%H:%M:%S")
                            else:
                                t_str, s_str = "-", "-"
                                
                            kullanici, ip, hostname, process = self.read_windows_fields(system, event_data, ns)
                            durum = "Bilgi"

                            tespit_nedeni = ""
                            if ip and ip != "-":
                                if self.isInterruptionRequested():
                                    break
                                if getattr(self, 'ioc_mode', '') == "VirusTotal Canlı Sorgu (Çevrim içi)":
                                    vt_result = self.check_virustotal(ip)
                                    if vt_result == "malicious":
                                        tespit_nedeni = "🚨 VT DETECTED (VirusTotal Zararlı Tespiti)"
                                    elif vt_result == "clean":
                                        tespit_nedeni = "VT TAMAMLANDI: Raporda zararlı veya şüpheli tespit yok."
                                    elif vt_result == "unknown":
                                        tespit_nedeni = "⚠️ VT BİLİNMİYOR: " + self.vt_last_message
                                    elif vt_result == "suspicious":
                                        tespit_nedeni = "⚠️ VT ŞÜPHELİ (VirusTotal raporunda şüpheli tespit)"
                                    elif vt_result == "skipped":
                                        tespit_nedeni = "VT SORGULANMADI: " + self.vt_last_message
                                else:
                                    if hasattr(self, 'known_malicious_ips') and ip in self.known_malicious_ips:
                                        tespit_nedeni = "🚨 IOC MATCH DETECTED (Zararlı IP Tespiti)"
                                    elif hasattr(self, 'test_ips') and ip in self.test_ips:
                                        tespit_nedeni = "🧪 TEST IP ALGILANDI (Simülasyon)"

                            try:
                                dt_obj = datetime.strptime(f"{t_str} {s_str}", "%Y-%m-%d %H:%M:%S")
                            except:
                                dt_obj = None

                            event = {
                                "date": t_str,
                                "time": s_str,
                                "event_id": str(event_id),
                                "user": kullanici,
                                "ip": ip,
                                "hostname": hostname,
                                "process": process,
                                "event_type": event_type,
                                "source": source,
                                "status": durum,
                                "record_id": str(event_record_id),
                                "datetime": dt_obj,
                                "detection": tespit_nedeni,
                                "detections": [tespit_nedeni] if tespit_nedeni else [],
                                "score": 0,
                                "risk": "🟢 Low",
                                "recommended_action": ""
                            }
                            
                            if not self.publish_file_event(event, idx):
                                break
                                
                        except Exception as e:
                            print(f"EVTX kayıt işleme hatası (index={idx}): {e}")
                            continue
                            
            self.analysis_finished.emit(total_records_processed)
            
        except Exception as e:
            self.error.emit(str(e))

    def check_virustotal(self, ip):
        """Sorgu hatası temiz değildir; canlı sorgu kotası ve önbelleği oturumda ortaktır."""
        self.vt_last_message = ''
        self.vt_last_stats = {}
        self.vt_checked_at = 0
        ip = normalized_ip(ip)
        if not ip or not ipaddress.ip_address(ip).is_global or ipaddress.ip_address(ip).is_multicast:
            self.vt_last_message = 'Yerel/özel veya geçersiz adres; VirusTotal sorgusu uygulanmaz.'
            return 'skipped'
        if not hasattr(self, 'shared_vt_state'):
            self.shared_vt_state = {'cache': {}, 'next_request': 0}
        state = self.shared_vt_state
        cached = state['cache'].get(ip)
        now = time.time()
        if cached and 0 <= now - cached['checked_at'] <= 600:
            self.vt_last_stats = dict(cached['stats'])
            self.vt_checked_at = cached['checked_at']
            return cached['result']
        api_key = os.getenv('VT_API_KEY', '').strip()
        if not api_key:
            self.vt_last_message = 'API anahtarı tanımlı değil.'
            return 'unknown'
        # Canlı okumada sorgu kotasını tüketip olay akışını durdurma.
        if self.scan_mode == 'live_security' and time.monotonic() < state['next_request']:
            self.vt_last_message = 'Sorgu aralığı/kota nedeniyle bekleniyor; sonraki canlı olayda yeniden denenir.'
            return 'unknown'
        state['next_request'] = time.monotonic() + 16
        try:
            response = requests.get(f'https://www.virustotal.com/api/v3/ip_addresses/{ip}',
                headers={'accept': 'application/json', 'x-apikey': api_key}, timeout=(3, 5))
            if response.status_code != 200:
                descriptions = {401:'Anahtar/hesap doğrulanamadı.', 403:'API erişim izni yok.',
                    404:'IP raporu bulunamadı.', 429:'VirusTotal sorgu kotası doldu.',
                    503:'VirusTotal hizmeti geçici olarak kullanılamıyor.'}
                self.vt_last_message = descriptions.get(response.status_code, f'VirusTotal HTTP {response.status_code} hatası.')
                if response.status_code == 429:
                    state['next_request'] = time.monotonic() + 60
                return 'unknown'
            payload = response.json()
            stats = payload.get('data', {}).get('attributes', {}).get('last_analysis_stats')
            if (not isinstance(stats, dict) or 'malicious' not in stats or 'suspicious' not in stats
                    or any(type(v) is not int or v < 0 for v in stats.values()) or sum(stats.values()) == 0):
                self.vt_last_message = 'Raporun analiz istatistikleri eksik/geçersiz.'
                return 'unknown'
            result = 'malicious' if stats['malicious'] > 0 else ('suspicious' if stats['suspicious'] > 0 else 'clean')
            self.vt_last_stats = dict(stats)
            self.vt_checked_at = time.time()
            if len(state['cache']) >= 2048:
                state['cache'].pop(next(iter(state['cache'])))
            state['cache'][ip] = {'result':result, 'stats':dict(stats), 'checked_at':self.vt_checked_at}
            return result
        except Exception:
            self.vt_last_message = 'Bağlantı, zaman aşımı veya yanıt çözümleme hatası.'
            return 'unknown'

    def parse_wevtutil_live(self):
        logs_count = 0
        try:
            safe_last_id = max(0, int(getattr(self, 'last_seen_record_id', 0)))
            cmd = ['wevtutil', 'qe', 'Security', '/f:xml', '/rd:true', '/c:100']
            if safe_last_id:
                # Son 100 kaydı tekrar çekmek yoğun akışta olay kaçırır.
                cmd = ['wevtutil', 'qe', 'Security', '/f:xml', '/rd:false', '/c:250',
                       f'/q:*[System[EventRecordID > {safe_last_id}]]']
            result = subprocess.run(cmd, shell=False, capture_output=True, text=True,
                encoding='utf-8', errors='replace', timeout=10,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))

            if result.returncode != 0:
                detay = (result.stderr or "").strip()
                self.error.emit(
                    "Windows Security günlüğü okunamadı. "
                    + (detay if detay else "Uygulamayı Yönetici olarak çalıştırıp tekrar deneyin.")
                )
                return 0

            # Yeni kayıt yoksa bu normaldir; arayüzü boşaltmayız ve hata göstermeyiz.
            if not result.stdout.strip():
                return 0

            xml_output = f"<Events>{result.stdout}</Events>"
            root = ET.fromstring(xml_output)
            ns = '{http://schemas.microsoft.com/win/2004/08/events/event}'
            
            records = root.findall(f'.//{ns}Event')
            logs_count = len(records)
            
            try:
                safe_last_id = int(getattr(self, 'last_seen_record_id', 0))
            except (TypeError, ValueError):
                safe_last_id = 0

            gecici_liste = []
            for event in records:
                if self.isInterruptionRequested(): 
                    break

                try:
                    system = event.find(f'{ns}System')
                    event_data = event.find(f'{ns}EventData')
                    if system is None: continue
                    
                    event_id = system.find(f'{ns}EventID').text if system.find(f'{ns}EventID') is not None else ""

                    provider = system.find(f'{ns}Provider')
                    source = "-"
                    if provider is not None:
                        source = provider.get("Name", "-")

                    event_type = EVENT_TYPE_MAP.get(str(event_id), "Other")
                    raw_time = system.find(f'{ns}TimeCreated').get('SystemTime') if system.find(f'{ns}TimeCreated') is not None else ""
                    
                    record_id_el = system.find(f'{ns}EventRecordID')
                    event_record_id = record_id_el.text if record_id_el is not None else "0"
                    
                    # 🚀 Python tarafında ID filtresi (Wevtutil hata 6'yı tamamen tarihe gömer)
                    if safe_last_id > 0 and str(event_record_id).isdigit():
                        if int(event_record_id) <= safe_last_id:
                            continue

                    siralama_zamani = raw_time if raw_time else "0000"
                    tarih, saat = "-", "-"
                    if raw_time:
                        dt_local = datetime.fromisoformat(raw_time.replace("Z", "+00:00")).astimezone()
                        tarih, saat = dt_local.strftime("%Y-%m-%d"), dt_local.strftime("%H:%M:%S")
                        
                    kullanici, ip, hostname, process = self.read_windows_fields(system, event_data, ns)
                    durum = "Bilgi"

                    fields = {e.get('Name'): (e.text or '').strip() for e in event_data} if event_data is not None else {}
                    ip = normalized_ip(ip) or '-'
                    tespit_nedeni = ''
                    if ip in self.test_ips:
                        tespit_nedeni = '🧪 TEST IP ALGILANDI (Simülasyon)'
                    elif ip in self.known_malicious_ips:
                        tespit_nedeni = 'Yerel IOC listesinde eşleşme; otomatik engelleme için canlı kanıt gerekir.'

                    try:
                        dt_obj = datetime.strptime(f"{tarih} {saat}", "%Y-%m-%d %H:%M:%S")
                    except:
                        dt_obj = None

                    event_dict = {
                        '_origin': 'windows_security',
                        '_live_session': getattr(self, 'live_session_token', ''),
                        'logon_type': fields.get('LogonType', ''),
                        'channel': system.findtext(f'{ns}Channel') or '',
                        'event_epoch': dt_local.timestamp() if raw_time else None,
                        "date": tarih,
                        "time": saat,
                        "event_id": str(event_id),
                        "user": kullanici,
                        "ip": ip,
                        "hostname": hostname,
                        "process": process,
                        "event_type": event_type,
                        "source": source,
                        "status": durum,
                        "record_id": str(event_record_id),
                        "datetime": dt_obj,
                        "detection": tespit_nedeni,
                        "detections": [tespit_nedeni] if tespit_nedeni else [],
                        "score": 0,
                        "risk": "🟢 Low",
                        "recommended_action": ""
                    }
                    gecici_liste.append((siralama_zamani, event_dict))
                except Exception:
                    continue
            
            gecici_liste.sort(key=lambda x: int(x[1]['record_id']))

            max_id_seen = safe_last_id
            for idx, item in enumerate(gecici_liste):
                if self.isInterruptionRequested():
                    break
                
                record = item[1]
                if (self.ioc_mode == 'VirusTotal Canlı Sorgu (Çevrim içi)'
                        and record['ip'] != '-' and record['ip'] not in self.test_ips
                        and record['event_id'] in ('4624', '4625')
                        and record['logon_type'] in ('3', '8', '10')):
                    vt_result = self.check_virustotal(record['ip'])
                    record['vt_evidence'] = {'result':vt_result,
                        'malicious':getattr(self, 'vt_last_stats', {}).get('malicious'),
                        'checked_at':getattr(self, 'vt_checked_at', 0)}
                    descriptions = {
                        'malicious': f"🚨 VT DETECTED: {getattr(self, 'vt_last_stats', {}).get('malicious', 0)} zararlı tespiti",
                        'suspicious':'⚠️ VT ŞÜPHELİ: Raporda şüpheli tespit var.',
                        'clean':'VT TAMAMLANDI: Raporda zararlı veya şüpheli tespit yok.',
                        'unknown':'⚠️ VT BİLİNMİYOR: ' + getattr(self, 'vt_last_message', ''),
                        'skipped':'VT SORGULANMADI: ' + getattr(self, 'vt_last_message', '')}
                    record['detection'] = descriptions[vt_result]
                if self.isInterruptionRequested():
                    break
                self.log_ready.emit(record, idx)
                rec_id = item[1].get("record_id", "0")
                if str(rec_id).isdigit():
                    max_id_seen = max(max_id_seen, int(rec_id))

            if max_id_seen > safe_last_id:
                self.last_seen_record_id = max_id_seen
                if hasattr(self, 'security_last_id_updated'):
                    self.security_last_id_updated.emit(self.last_seen_record_id)

        except Exception as e:
            self.error.emit(f"Windows canlı okuma hatası: {e}")

        return logs_count
    
class MainWindow(QMainWindow):

    def detect_account_compromise(self):

        if len(self.analyzed_events) < 4:
            return None

        recent = self.analyzed_events[-20:]

        failed = [
            e for e in recent
            if e.get("event_id") == "4625"
        ]

        successful = [
            e for e in recent
            if e.get("event_id") == "4624"
        ]

        privileges = [
            e for e in recent
            if e.get("event_id") == "4672"
        ]

        processes = [
            e for e in recent
            if e.get("event_id") == "4688"
        ]

        if (
            len(failed) >= 3
            and successful
            and (privileges or processes)
        ):

            user = successful[-1].get("user", "-")
            ip = successful[-1].get("ip", "-")

            return {
                "name": "Possible Account Compromise",
                "user": user,
                "ip": ip,
                "failed_count": len(failed),
                "risk": "☠️ Fatal"
            }

        return None

    def calculate_file_hash(self, file_path):
        sha256 = hashlib.sha256()

        try:
            with open(file_path, "rb") as f:
                for chunk in iter(
                    lambda: f.read(1024 * 1024),
                    b""
                ):
                    sha256.update(chunk)

            return sha256.hexdigest()

        except Exception:
            return "-"

    def get_recommended_action(self, event):

        detection = event.get("detection", "")
        risk = event.get("risk", "")
        event_id = str(event.get("event_id", ""))

        if "Brute Force" in detection:
            return (
                "Aynı kaynak IP ve kullanıcı için başarısız "
                "girişler incelenmeli; gerekirse IP engellenmelidir."
            )

        if "Failed Logins Followed by Successful Login" in detection:
            return (
                "Başarılı oturum açılmadan önceki başarısız girişler "
                "incelenmeli; kullanıcı ve kaynak IP doğrulanmalıdır."
            )

        if "Multiple Failed Login" in detection:
            return (
                "Kullanıcı hesabı ve kaynak IP adresi "
                "güvenlik açısından incelenmelidir."
            )

        if "Suspicious Admin" in detection:
            return (
                "Yönetici yetkisinin gerekliliği ve ilgili "
                "hesap aktivitesinin doğrulanması önerilir."
            )

        if "Suspicious Process" in detection:
            return (
                "Oluşturulan process'in komut satırı, kullanıcı "
                "bağlamı ve parent process bilgilerinin incelenmesi önerilir."
            )

        # 🚀 Unusual Login IP, Unusual Login'den önce gelmeli (çakışmayı önlemek için)
        if "Unusual Login IP" in detection:
            return (
                "Kullanıcının önceki oturumları ile yeni kaynak IP adresi "
                "karşılaştırılmalı ve giriş doğrulanmalıdır."
            )

        if "Unusual Login" in detection:
            return (
                "Oturum açma zamanı ve ilgili kullanıcı aktivitesi "
                "ile kaynak IP'nin doğrulanması önerilir."
            )

        # 🚀 12. ADIM: Yeni Eklenen Olay Aksiyonları
        if "Audit Log Cleared" in detection:
            return (
                "Audit loglarının neden temizlendiği incelenmeli "
                "ve ilgili kullanıcı aktivitesi doğrulanmalıdır."
            )

        if "Account Lockout" in detection:
            return (
                "Hesap kilitlenmesine neden olan başarısız girişler "
                "ve kaynak IP adresleri incelenmelidir."
            )

        if "New Account Created" in detection:
            return (
                "Yeni oluşturulan hesabın yetkileri ve oluşturulma amacı "
                "doğrulanmalıdır."
            )

        if "Explicit Credential" in detection:
            return (
                "Alternatif kimlik bilgileriyle gerçekleştirilen oturum "
                "açma işleminin kullanıcı tarafından doğrulanması önerilir."
            )

        # ---------------------------------------------------------
        # FATAL / KRİTİK SEVİYE UYARILAR

        if "IOC MATCH" in detection:
            return (
                "IOC eşleşmesinin doğrulanması ve ilgili IP'nin "
                "güvenlik açısından incelenmesi önerilir."
            )

        if "VT DETECTED" in detection:
            return (
                "VirusTotal tarafından şüpheli olarak işaretlenen "
                "IP adresinin güvenlik açısından incelenmesi önerilir."
            )

        if "Critical" in risk or "Fatal" in risk:
            return (
                "Olayın ilgili sistem kayıtları ve kullanıcı "
                "aktivitesiyle birlikte ayrıntılı olarak incelenmesi önerilir."
            )

        return "Normal aktivite için ek işlem gerekmemektedir."

    def stop_worker_safely(self, worker):
        if worker is not None and worker.isRunning():
            worker.requestInterruption()
            worker.wait(3000)

    def add_log_rows_batch(self, logs):
        if not logs:
            return
        self.pending_batches.append(deque(logs))
        if not self.batch_timer.isActive():
            self.batch_timer.start()

    def process_pending_batch(self):
        """Tabloyu ve sayaçları aynı küçük işlem diliminde günceller."""
        output = getattr(self, "_file_queue", None)
        if output is None and not self.pending_batches:
            self.batch_timer.stop()
            return
        sorting = self.log_table.isSortingEnabled()
        self._batch_update = True
        self.log_table.setUpdatesEnabled(False)
        self.log_table.setSortingEnabled(False)
        deadline = time.monotonic() + 0.012
        added = 0
        try:
            for idx in range(25):
                if output is not None:
                    try:
                        log = output.get_nowait()
                    except Empty:
                        break
                elif self.pending_batches:
                    log = self.pending_batches[0].popleft()
                    if not self.pending_batches[0]:
                        self.pending_batches.pop(0)
                else:
                    break
                self.add_single_log_row_live(log, idx, insert_row=True)
                added += 1
                if time.monotonic() >= deadline:
                    break
            # Sayaçlar tüm analiz edilen kayıtları, tablo son 10.000 kaydı tutar.
            while self.log_table.rowCount() > 10000:
                self.log_table.removeRow(0)
            if added:
                self.update_dashboard()
                self.btn_export.setEnabled(bool(self.analyzed_events))
        finally:
            self._batch_update = False
            self.log_table.setSortingEnabled(sorting)
            self.log_table.setUpdatesEnabled(True)
        if added:
            self.log_table.scrollToBottom()
        # Üretici bitse bile çizilmeyi bekleyen kayıtlar tamamlanmadan
        # yükleme düğmesi sıfırlanmaz ve tamamlandı mesajı verilmez.
        completion = getattr(self, "_file_completion", None)
        if output is not None and output.empty() and completion is not None:
            self._file_queue = None
            self._file_completion = None
            self.batch_timer.stop()
            show_popup, scan_mode, error = completion
            if error:
                self.on_analysis_error(error)
            else:
                self.on_analysis_finished(len(self.analyzed_events), show_popup, scan_mode)

    def file_read_finished(self, show_popup, scan_mode):
        worker = self.sender()
        if worker is self.worker and not self._file_stopped:
            self._file_completion = (show_popup, scan_mode, self._file_error)

    def file_read_error(self, message):
        if self.sender() is self.worker and not self._file_stopped:
            self._file_error = message

    def cancel_file_stream(self):
        """Ekrana kabulü hemen keser; eski worker yeni oturuma veri taşıyamaz."""
        self._file_stopped = True
        self._file_queue = None
        self._file_completion = None
        self.pending_batches.clear()
        self.batch_timer.stop()
        worker = getattr(self, "worker", None)
        if worker is not None and worker.isRunning():
            worker.requestInterruption()
        self.update_dashboard()
        self.reset_load_button()

    def retain_file_worker(self, worker):
        # İptal edilen VT isteği tamamlanırken QThread nesnesini canlı tut.
        self._retired_file_workers = [w for w in self._retired_file_workers if w.isRunning()]
        if worker is not None and worker.isRunning():
            self._retired_file_workers.append(worker)

    def update_security_last_id(self, last_id):
        """Windows Security canlı izlemede son taranan record ID'yi günceller."""
        try:
            self.last_seen_record_id = int(last_id)
        except (TypeError, ValueError):
            pass

    def block_ip_in_firewall(self, ip_address):
        """Manuel istek de arka planda çalışan doğrulanmış engelleme yolunu kullanır."""
        return self.request_ip_block(ip_address, 'Kullanıcı tarafından manuel engelleme')

    def add_audit_log(self, message):
        """Sistemde gerçekleşen tüm güvenlik işlemlerini tarih ve saat damgasıyla denetim kaydına yazar."""
        try:
            BASE_DIR = os.path.dirname(os.path.abspath(__file__))
            audit_path = os.path.join(BASE_DIR, "denetim_kaydi.txt")
            
            zaman = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            with open(audit_path, "a", encoding="utf-8") as f:
                f.write(f"[{zaman}] {message}\n")
        except Exception as e:
            print(f"Denetim kaydı yazılamadı: {e}")

    def add_event_to_table(self, event, insert_row=True, target_row=None):
        if insert_row or target_row is None:
            target_row = self.log_table.rowCount()
            self.log_table.insertRow(target_row)

        risk = event.get("risk", "🟢 Low")

        # Renkler
        # Referans tasarımdaki risk bazlı canlı satır renkleri.
        if "Low" in risk:
            renk, yazi_rengi = QColor("#55f266"), QColor("#073b20")
        elif "Medium" in risk:
            renk, yazi_rengi = QColor("#fff45a"), QColor("#493b00")
        elif "High" in risk:
            renk, yazi_rengi = QColor("#ff9d00"), QColor("#4a2500")
        elif "Critical" in risk:
            renk, yazi_rengi = QColor("#ff3038"), QColor("#ffffff")
        else:
            renk, yazi_rengi = QColor("#050505"), QColor("#ffffff")
        # 🚀 AŞAMA 14: 12 Sütunlu yeni mimari ile %100 uyumlu liste:
        values = [
            event.get("date", "-"),                          # 0: Tarih
            event.get("time", "-"),                          # 1: Saat
            event.get("display_event", event.get("event_id", "-")), # 2: Event ID (Açıklamalı)
            event.get("user", "-"),                          # 3: Kullanıcı
            event.get("ip", "-"),                            # 4: IP Adresi
            event.get("hostname", "-"),                      # 5: Hostname
            event.get("process", "-"),                       # 6: Process
            event.get("status", "-"),                        # 7: Durum
            event.get("source", "-"),                        # 8: Kaynak (Source)
            event.get("event_type", "-"),                    # 9: Olay Tipi (Event Type)
            risk,                                            # 10: Risk Seviyesi
            event.get("detection") or "Normal Aktivite"      # 11: Tespit Nedeni
        ]

        kalin_yazi = ("Critical" in risk or "Fatal" in risk)
        event_index = len(self.analyzed_events) - 1
        self.log_table.setVerticalHeaderItem(
            target_row, QTableWidgetItem(str(event_index + 1))
        )

        for col, value in enumerate(values):
            item = QTableWidgetItem(display_text(value))
            if col == 0:
                item.setData(Qt.UserRole, event_index)
            item.setBackground(renk)
            item.setForeground(yazi_rengi)
            if kalin_yazi:
                # Varsayılan QFont'un pointSize değeri -1 olabilir; geçerli
                # bir punto vererek Qt terminal uyarısını önlüyoruz.
                kalin_font = QFont("Segoe UI", 10)
                kalin_font.setBold(True)
                item.setFont(kalin_font)
            if col == 11:  # Tespit Nedeni sütunu
                item.setTextAlignment(Qt.AlignLeft | Qt.AlignVCenter)    
            self.log_table.setItem(target_row, col, item)

    def add_single_log_row_live(self, event, row_idx, insert_row=True, target_row=None):
        """Worker'dan gelen veriyi karşılayan ana kontrolcü."""
        # 🛡️ Eğer gelen veri sözlük değilse (liste geldiyse) Shiboken hatasını önlemek için güvenle dön
        if isinstance(event, list):
            # Eğer eski tip listeden gelen sistem mesajı değilse dön
            if len(event) >= 3 and not any(k in str(event[2]) for k in ["🟢", "⏳", "HATA"]):
                return
            
            # 1️⃣ Sistem Mesajları Koruması (Yeşil bilgi satırları için)
            event_id_str = str(event[2])
            if "🟢 CANLI" in event_id_str or "⏳ BİLGİ" in event_id_str or "HATA" in event_id_str:
                target_row = self.log_table.rowCount()
                self.log_table.insertRow(target_row)
                for col_idx in range(min(len(event), self.log_table.columnCount())):
                    hucre = QTableWidgetItem(str(event[col_idx]))
                    hucre.setBackground(QColor(0, 80, 0))
                    hucre.setForeground(QColor(255, 255, 255))
                    font = QFont("Segoe UI", 10)
                    font.setBold(True)
                    hucre.setFont(font)
                    self.log_table.setItem(target_row, col_idx, hucre)
                self.log_table.scrollToBottom()
                return

        if not isinstance(event, dict): return
        
        # 2️⃣ Kesin Tekilleştirme
        log_id = str(event.get("record_id", ""))
        if log_id in self.seen_logs_set:
            return
            
        if len(self.seen_logs_deque) >= self.seen_logs_deque.maxlen:
            oldest_id = self.seen_logs_deque[0]
            self.seen_logs_set.discard(oldest_id)

        self.seen_logs_deque.append(log_id)
        self.seen_logs_set.add(log_id) 

        # =========================================================
        # DETECTION ENGINE
        # =========================================================
        detections, risk_score = self.detection_engine.analyze(event)

        auto_reason = self.automatic_block_reason(event)
        if auto_reason:
            detections.append('Otomatik koruma koşulu: ' + auto_reason)
            risk_score = max(risk_score, 20)
        event["detections"] = detections
        event["detection"] = " | ".join(detections)

        # =========================================================
        # RISK ENGINE
        # =========================================================
        event["score"] = risk_score
        event["risk"] = self.risk_engine.calculate(risk_score)

        # =========================================================
        # ÖNERİLEN AKSİYON
        # =========================================================
        event["recommended_action"] = self.get_recommended_action(event)

        if auto_reason:
            self.request_ip_block(event.get('ip'), auto_reason, automatic=True, event=event)

        # 🚀 ADIM 8: Bildirim Oluşturma (Kritik ve Fatal Olaylar)
        risk = event.get("risk", "🟢 Low")
        if risk in ["🔴 Critical", "☠️ Fatal"]:
            if hasattr(self, 'queue_status_message'):
                self.queue_status_message(
                    f"🚨 DİKKAT: {event.get('ip', '-')} adresinden Kritik/Fatal aktivite! ({event.get('detection', '')})"
                )
            
            if risk == "☠️ Fatal":
                if not hasattr(self, 'current_fatal_alerts'):
                    self.current_fatal_alerts = []
                self.current_fatal_alerts.append(f"⏱️ {event.get('time', '-')} | IP: {event.get('ip', '-')} - {event.get('detection', '')}")

        # 4️⃣ Analyzed Events Veritabanına Ekle
        if not hasattr(self, 'analyzed_events'):
            self.analyzed_events = []
        self.analyzed_events.append(event)

        # 🚀 ADIM 10: Dashboard İstatistiklerini Güncelleme (Hata Düzeltildi!)
        if hasattr(self, 'register_dashboard_stat'):
            self.register_dashboard_stat(
                event.get("event_id", "-"),
                event.get("user", "-"),
                event.get("ip", "-"),
                event.get("risk", "🟢 Low"),
                event.get("detection", "")
            )

        # 5️⃣ Tabloyu Güncelle (View Fonksiyonunu Çağır)
        self.add_event_to_table(event, insert_row, target_row)

        if not getattr(self, '_batch_update', False):
            self.update_dashboard()
            if insert_row:
                # 🚀 Canlı loglar akarken tabloyu ve scrollbar'ı anında en alta sabitleyen kesin çözüm
                self.log_table.scrollToBottom()
                scrollbar = self.log_table.verticalScrollBar()
                if scrollbar:
                    scrollbar.setValue(scrollbar.maximum())

    def start_live_timer(self):
        """Sadece CSV dosyası canlı takibini başlatır."""
        if not self.timer.isActive():
            self.timer.start(3000)

    def toggle_security_live_mode(self):
        """Windows Security canlı izleme modunu ayrı bir butonla başlatır/durdurur."""
        # Eğer zaten canlı Windows Security modu çalışıyorsa durdur
        if getattr(self, 'is_security_live_active', False):
            if self.security_timer.isActive():
                self.security_timer.stop()

            self.is_security_live_active = False
            if hasattr(self, 'live_worker') and self.live_worker.isRunning():
                self.live_worker.requestInterruption()

            self.notifications_enabled = False
            self.status_queue.clear()

            self.btn_security_live.setText(
                "🛡️ Windows Güvenlik Günlüğünü Canlı İzle"
            )

            self.btn_security_live.setStyleSheet("")

            self.add_audit_log(
                "Windows Security canlı izleme durduruldu."
            )
            self.show_defence_notice(
                'Windows canlı izleme durduruldu. Mevcut kayıtlar korundu; otomatik koruma yeni olay işlemiyor.'
            )

            return

        QApplication.processEvents()

        # Dosya analiz worker'ı hâlâ çalışıyorsa canlı sorguyla çakışmasını önle.
        self.cancel_file_stream()
        if hasattr(self, 'live_worker') and self.live_worker.isRunning():
            self.stop_worker_safely(self.live_worker)
        if hasattr(self, 'pending_batches'):
            self.pending_batches.clear()
        if hasattr(self, 'batch_timer') and self.batch_timer.isActive():
            self.batch_timer.stop()

        # İlk kez Windows canlı moduna geçerken statik dosya sayfasını temizle.
        # Durdur -> tekrar başlat akışında ise mevcut olaylar, sayaçlar ve
        # EventRecordID korunur; canlı izleme kaldığı yerden devam eder.
        devam_eden_canli_oturum = (
            getattr(self, "live_session_initialized", False)
            and getattr(self, "current_file_name", "") == "Windows Security canlı akışı"
        )
        if not devam_eden_canli_oturum:
            self.log_table.setRowCount(0)
            self.seen_logs_deque.clear()
            self.seen_logs_set.clear()
            self.analyzed_events = []
            self.event_history = []
            self.detection_engine = DetectionEngine()
            self.reset_dashboard_stats()
            self.failed_attempts = {}
            self.current_fatal_alerts = []
            self.current_file = None
            self.current_file_name = "Windows Security canlı akışı"
            self.current_file_hash = "-"
            self.last_seen_record_id = 0

        self.live_session_initialized = True
        self.live_session_token = os.urandom(16).hex()
        self.auto_armed_at = time.time()
        self.auto_policy = AutoBlockPolicy()

        # Eğer o sırada CSV canlı takibi çalışıyorsa çakışmaması için onu durdur
        if hasattr(self, 'timer') and self.timer.isActive():
            self.timer.stop()

        self.notifications_enabled = True
        self.status_queue.clear()
        
        # __init__ içinde zaten tanımlı olduğu için direkt başlatıyoruz
        self.security_timer.start(3000) 
        self.is_security_live_active = True
        
        self.btn_security_live.setText("⏹️ Windows Güvenlik İzlemesini Durdur")
        self.btn_security_live.setStyleSheet("background-color: #d32f2f; color: white; font-weight: bold;")
        self.show_defence_notice(
            'Windows canlı izleme aktif. Otomatik koruma: canlı dış ağ oturumları izleniyor.'
            if self.auto_block_checkbox.isChecked()
            else 'Windows canlı izleme aktif. Otomatik koruma kapalı.'
        )
        self.add_audit_log("Windows Security canlı izleme modu başlatıldı.")
        
        # Timer'ın 3 saniye beklemesini beklemeden ilk verileri hemen çekmesi için manuel tetikliyoruz
        self.run_live_update()

    def queue_status_message(self, message):
        """Bildirimleri yalnızca canlı izleme modunda kuyruğa ekler."""
    
        if not self.notifications_enabled:
            return

        if message not in self.status_queue:
            self.status_queue.append(message)

    def process_status_queue(self):
        if not self.notifications_enabled:
            self.status_queue.clear()
            return

        if self.status_queue:
            msg = self.status_queue.pop(0)
            self.statusBar().showMessage(msg, 2000)

    def __init__(self):

        super().__init__()

        self.risk_engine = RiskEngine()
        self.detection_engine = DetectionEngine()
        
        self.setWindowTitle("WinLogSentinel - Windows Güvenlik Log Analizörü")
        self.resize(1100, 750) 
        
        ekran = QApplication.primaryScreen().availableGeometry()
        self.move((ekran.width() - self.width()) // 2, (ekran.height() - self.height()) // 2)

        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)

        self.dashboard_group = QGroupBox("📊 Güvenlik Gösterge Paneli (Detaylar için metinlere tıklayabilirsiniz)")
        dashboard_layout = QGridLayout() 

        self.last_seen_record_id = 0

        # Oturum durumu ve Worker takibi için başlangıç tanımlamaları
        self.session_blocked_ips = set()
        self.already_blocked_ips = set()
        self.active_firewall_workers = []
        self.pending_firewall_ips = set()
        self.firewall_context = {}
        self.firewall_retry_after = {}
        self.firewall_verified_at = {}
        self.auto_policy = AutoBlockPolicy()
        self.auto_armed_at = time.time()
        self.live_session_token = ''
        self._shared_vt_state = {'cache': {}, 'next_request': 0}
        self.current_fatal_alerts = []
        self.whitelisted_ips = set()

        self.timer = QTimer(self)  # Sadece CSV canlı takip için
        self.timer.timeout.connect(self.run_live_file_update)

        self.security_timer = QTimer(self)  # Sadece Windows Security için
        self.security_timer.timeout.connect(self.run_live_update)

        self.lbl_total = ClickableLabel("Toplam Olay: 0")
        self.lbl_critical = ClickableLabel("🔴 Kritik Olay: 0")
        self.lbl_suspicious = ClickableLabel("🚨 Şüpheli Olay: 0") # 🚀 YENİ EKLENDİ
        self.lbl_risk_dist = ClickableLabel("📊 Risk Dağılımı: 🟢 Düşük | 🟡 Orta | 🟠 Yüksek | 🔴 Kritik | ☠️ Acil/Kritik")
        self.lbl_top_ip = ClickableLabel("🌐 En Aktif IP: -")
        self.lbl_top_user = ClickableLabel("👤 En Aktif Kullanıcı: -")
        self.lbl_top_event_id = ClickableLabel("🆔 En Sık Event ID: -")

        self.notifications_enabled = False

        self.status_queue = []
        self.status_timer = QTimer(self)
        self.status_timer.timeout.connect(self.process_status_queue)
        self.status_timer.start(2500) # Her 2.5 saniyede bir sıradaki bildirimi gösterir
        self.pending_batches = []
        self._file_queue = None
        self._file_completion = None
        self._file_error = ""
        self._file_stopped = True
        self._retired_file_workers = []
        self.batch_timer = QTimer(self)
        self.batch_timer.setInterval(15)
        self.batch_timer.timeout.connect(self.process_pending_batch)

        self.lbl_total.clicked.connect(
            lambda: self.clear_filter()
        )

        self.lbl_suspicious.clicked.connect(
            lambda: self.quick_filter("Risk Seviyesi", "Şüpheli")
        )

        self.lbl_critical.clicked.connect(
            lambda: self.quick_filter("Risk Seviyesi", "Critical")
        )
        self.lbl_risk_dist.clicked.connect(self.select_risk_level_dialog) 
        
        # Değişkenleri başlatıyoruz
        self.top_ip_value = ""
        self.top_user_value = ""
        self.top_event_id_value = ""

        # Etiketlere tıklama sinyallerini bağlıyoruz
        self.lbl_top_ip.clicked.connect(lambda: self.quick_filter("IP Adresi", getattr(self, 'top_ip_value', '')))
        self.lbl_top_user.clicked.connect(lambda: self.quick_filter("Kullanıcı", getattr(self, 'top_user_value', '')))
        # Filtre kutusundaki gerçek sütun adı "Olay Kimliği (Event ID)"dir.
        # Eski "Event ID" adı nedeniyle düğmeye basınca filtre uygulanmıyordu.
        self.lbl_top_event_id.clicked.connect(
            lambda: self.quick_filter("Olay Kimliği (Event ID)", getattr(self, 'top_event_id_value', ''))
        )

        font = QFont("Segoe UI", 11)
        font.setBold(True)
        # 🚀 YENİ: self.lbl_suspicious listeye eklendi
        labels = [
            self.lbl_total,
            self.lbl_suspicious,
            self.lbl_critical,
            self.lbl_risk_dist,
            self.lbl_top_ip,
            self.lbl_top_user,
            self.lbl_top_event_id
        ]
        dashboard_accents = ["#2f80ed", "#f59e0b", "#ef476f", "#8b5cf6", "#00b8d9", "#f97316", "#d946ef"]
        for lbl, accent in zip(labels, dashboard_accents):
            lbl.setFont(font)
            lbl.setAutoFillBackground(False)
            lbl.setStyleSheet(f"color:#eaf4ff; background:#111f35; border:1px solid #28476a; border-left:4px solid {accent}; border-radius:10px; padding:12px 14px; text-decoration:none;")
            
        dashboard_layout.addWidget(self.lbl_total, 0, 0)
        dashboard_layout.addWidget(self.lbl_suspicious, 0, 1)
        dashboard_layout.addWidget(self.lbl_critical, 0, 2)

        dashboard_layout.addWidget(self.lbl_risk_dist, 1, 0, 1, 3)

        dashboard_layout.addWidget(self.lbl_top_ip, 2, 0)
        dashboard_layout.addWidget(self.lbl_top_user, 2, 1)
        dashboard_layout.addWidget(self.lbl_top_event_id, 2, 2)
        
        self.dashboard_group.setLayout(dashboard_layout)
        main_layout.addWidget(self.dashboard_group) 

        self.btn_security_live = QPushButton("🛡️ Windows Güvenlik Günlüğünü Canlı İzle")
        self.btn_security_live.clicked.connect(self.toggle_security_live_mode)
        main_layout.addWidget(self.btn_security_live)

        button_layout = QHBoxLayout()
        self.btn_load_log = QPushButton("📁 Güvenlik Logu Yükle (.csv / .evtx)")
        self.btn_load_log.setMinimumHeight(40)
        self.btn_load_log.clicked.connect(self.load_log_file)
        button_layout.addWidget(self.btn_load_log)

        self.btn_export = QPushButton("📥 Analiz Raporunu Dışa Aktar")
        self.btn_export.setMinimumHeight(40)
        self.btn_export.clicked.connect(self.export_report)
        self.btn_export.setEnabled(False)
        button_layout.addWidget(self.btn_export)

        self.btn_timeline = QPushButton("🕒 Olay Zaman Çizelgesi")
        self.btn_timeline.setMinimumHeight(40)
        self.btn_timeline.clicked.connect(self.show_timeline)
        button_layout.addWidget(self.btn_timeline)
        
        self.btn_manage_blocks = QPushButton("🛡️ Güvenlik Duvarı ve Güvenilir Liste")
        self.btn_manage_blocks.setMinimumHeight(40)
        self.btn_manage_blocks.clicked.connect(self.show_blocked_ips_manager)
        button_layout.addWidget(self.btn_manage_blocks)
        main_layout.addLayout(button_layout)

        ioc_layout = QHBoxLayout()
        ioc_layout.addWidget(QLabel("🛡️ IOC Tehdit İstihbarat Modu:"))
        self.combo_ioc_mode = QComboBox()
        self.combo_ioc_mode.addItems(["Yerel Veritabanı (Çevrim dışı)", "VirusTotal Canlı Sorgu (Çevrim içi)"])
        self.combo_ioc_mode.setMinimumHeight(30)
        self.combo_ioc_mode.currentTextChanged.connect(self.on_ioc_mode_changed)
        ioc_layout.addWidget(self.combo_ioc_mode)
        main_layout.addLayout(ioc_layout)

        filter_layout = QHBoxLayout()
        filter_layout.addWidget(QLabel("Filtrele:"))
        self.filter_column = QComboBox()
        self.filter_column.addItems([
            "Tümü",
            "Tarih",
            "Saat",
            "Olay Kimliği (Event ID)",
            "Kullanıcı",
            "IP Adresi",
            "Hostname",
            "İşlem (Process)",
            "Olay Türü",
            "Kaynak",
            "Durum",
            "Risk Seviyesi",
            "Tespit Nedeni"
        ])
        filter_layout.addWidget(self.filter_column)
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("Aramak istediğiniz değeri yazın...")
        self.filter_input.returnPressed.connect(self.apply_filter)
        filter_layout.addWidget(self.filter_input)
        self.btn_filter = QPushButton("🔍 Ara")
        self.btn_filter.clicked.connect(self.apply_filter)
        filter_layout.addWidget(self.btn_filter)
        self.btn_clear_filter = QPushButton("❌ Temizle")
        self.btn_clear_filter.clicked.connect(self.clear_filter)
        filter_layout.addWidget(self.btn_clear_filter)
        main_layout.addLayout(filter_layout) 

        self.log_table = QTableWidget()
        self.log_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        # 🚀 AŞAMA 14: Tablo artık tam yönergeye uygun 12 sütunlu
        self.log_table.setColumnCount(12)
        self.log_table.setHorizontalHeaderLabels([
            "Tarih", 
            "Saat", 
            "Olay Kimliği", 
            "Kullanıcı", 
            "IP", 
            "Hostname", 
            "İşlem (Process)",
            "Durum", 
            "Kaynak", 
            "Olay Tipi", 
            "Risk Seviyesi", 
            "Tespit Nedeni"
        ])

        from PySide6.QtWidgets import QHeaderView
        header = self.log_table.horizontalHeader()
        # Satır numaraları global başlık stilindeki büyük padding yüzünden
        # dikey olarak kırpılmasın; ayrı ve sabit bir numara alanı kullan.
        row_header = self.log_table.verticalHeader()
        row_header.setFixedWidth(58)
        row_header.setDefaultSectionSize(32)
        row_header.setDefaultAlignment(Qt.AlignCenter)
        row_header.setFont(QFont("Segoe UI", 10, QFont.Weight.DemiBold))
        row_header.setStyleSheet(
            "QHeaderView::section {"
            "background:#17365d; color:#f3f8ff; padding:0px 3px; "
            "margin:0px; border-right:1px solid #2d80c9; "
            "border-bottom:1px solid #2d80c9; font-size:10pt; font-weight:700; }"
        )
        header.setSectionResizeMode(QHeaderView.ResizeToContents)
        # Her küçük kayıt grubunda binlerce hücrenin boyutunu yeniden ölçme.
        header.setResizeContentsPrecision(64)
        header.setSectionResizeMode(11, QHeaderView.Stretch) # 11. sütun (Tespit Nedeni) esner

        # Sütun genişlikleri (isteğe bağlı düzenleyebilirsin)
        self.log_table.setColumnWidth(0, 100) 
        self.log_table.setColumnWidth(1, 90)  
        self.log_table.setColumnWidth(2, 200)  
        self.log_table.setColumnWidth(3, 110) 
        self.log_table.setColumnWidth(4, 120) 
        self.log_table.setColumnWidth(5, 110) 
        self.log_table.setColumnWidth(6, 90)  
        self.log_table.setColumnWidth(7, 130) 
        self.log_table.setColumnWidth(8, 100) 
        self.log_table.setColumnWidth(9, 150)
        main_layout.addWidget(self.log_table)

        self.auto_block_checkbox = QCheckBox('Otomatik koruma — yalnızca canlı dış ağ oturumları')
        self.auto_block_checkbox.setChecked(True)
        self.auto_block_checkbox.setToolTip(
            'Gelen bağlantı engeli: VirusTotal ≥3 zararlı tespiti veya aynı dış IP’den 5 dakikada 10 başarısız ağ girişi. '
            'Dosya/test kayıtları ve yerel/güvenilir IP’ler otomatik engellenmez. Uygulama yönetici olarak açık kalmalıdır.')
        self.auto_block_checkbox.toggled.connect(self.on_auto_block_toggled)
        main_layout.addWidget(self.auto_block_checkbox)
        self.lbl_defence_notice = QLabel('Koruma hazır. Windows canlı izlemeyi başlatın. Engelleme sonuçları burada gösterilir.')
        self.lbl_defence_notice.setTextFormat(Qt.PlainText)
        self.lbl_defence_notice.setWordWrap(True)
        self.lbl_defence_notice.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.lbl_defence_notice.setStyleSheet('background:#17273e;color:#eff6ff;padding:9px;border:1px solid #365a80;border-radius:7px;')
        main_layout.addWidget(self.lbl_defence_notice)
        self.defence_tray = None
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.defence_tray = QSystemTrayIcon(self.style().standardIcon(QStyle.SP_ComputerIcon), self)
            self.defence_tray.setToolTip('WinLogSentinel — Otomatik koruma')
            self.defence_tray.show()
        self.log_table.cellDoubleClicked.connect(self.show_event_details)
        self.log_table.cellDoubleClicked.connect(self.manual_block_from_table)

        self.log_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)

        self.current_file = None
        self.live_session_initialized = False
        
        # 🚀 Performans için deque + set senkronize yapısı:
        self.seen_logs_deque = deque(maxlen=10000)
        self.seen_logs_set = set()

        self.dashboard_stats = {
            "total": 0,
            "suspicious": 0,
            "risk": {
                "Low": 0,
                "Medium": 0,
                "High": 0,
                "Critical": 0,
                "Fatal": 0
            },
            "ips": {},
            "users": {},
            "events": {},
            "detections": {}
        }

        # =========================================================
        # ANA OLAY DEPOSU
        # QTableWidget veri kaynağı değildir.
        # Tüm analiz edilen olaylar burada tutulur.
        # =========================================================
        self.analyzed_events = []

        # Olay korelasyonu için geçmiş
        self.event_history = []

        # Dosya analiz bilgileri
        self.current_file_hash = "-"
        self.current_file_name = "-"
        self.analysis_start_time = None
        self.analysis_end_time = None


        # 🚀 1. GÜVENLİ DOSYA YOLU MİMARİSİ (Çalışma dizini bağımlılığını koparır)
        BASE_DIR = os.path.dirname(os.path.abspath(__file__))
        ioc_path = os.path.join(BASE_DIR, "ioc_list.json")

        self.known_malicious_ips = []
        self.test_ips = []
        self.whitelisted_ips = set() # 🎯 2. Kalıcı Whitelist Kümesi
        
        # 3. JSON verilerini güvenli yoldan ve whitelist dahil yükleme
        if os.path.exists(ioc_path):
            try:
                with open(ioc_path, "r", encoding="utf-8") as f:
                    ioc_data = json.load(f)
                    previous_ips = ioc_data.get('malicious_ips', [])
                    self.unverified_ips = sorted(set(ioc_data.get('unverified_ips', [])) | (set(previous_ips) & LEGACY_EXAMPLE_IPS))
                    self.known_malicious_ips = [ip for ip in previous_ips if ip not in LEGACY_EXAMPLE_IPS]
                    self.test_ips = ioc_data.get("test_ips", [])
                    self.whitelisted_ips = set(ioc_data.get("whitelisted_ips", []))
            except Exception as e:
                print(f"IOC dosyası okunamadı: {e}")
        else:
            # JSON dosyası henüz yoksa yedek:
            self.test_ips = ["10.0.0.99"]

    def save_ioc_data(self):
        BASE_DIR = os.path.dirname(os.path.abspath(__file__))
        ioc_path = os.path.join(BASE_DIR, "ioc_list.json")
        try:
            existing = {}
            if os.path.exists(ioc_path):
                with open(ioc_path, 'r', encoding='utf-8') as handle:
                    existing = json.load(handle)
            ioc_data = {**existing,
                "malicious_ips": self.known_malicious_ips,
                "test_ips": self.test_ips,
                "whitelisted_ips": list(self.whitelisted_ips),
                "unverified_ips": getattr(self, 'unverified_ips', [])
            }
            with open(ioc_path, "w", encoding="utf-8") as f:
                json.dump(ioc_data, f, indent=4, ensure_ascii=False)
        except Exception as e:
            print(f"IOC dosyası kaydedilemedi: {e}")

    def quick_filter(self, kolon_adi, deger):
        # Eğer değer boşsa veya "-" ise filtreleme yapma (bug'ı önler)
        if not deger or deger == "-":
            return
            
        index = self.filter_column.findText(kolon_adi)
        if index >= 0:
            self.filter_column.setCurrentIndex(index)
            self.filter_input.setText(str(deger))
            self.apply_filter()

    def reset_dashboard_stats(self):
        self.dashboard_stats = {
            "total": 0,
            "suspicious": 0,
            "risk": {
                "Low": 0,
                "Medium": 0,
                "High": 0,
                "Critical": 0,
                "Fatal": 0
            },
            "ips": {},
            "users": {},
            "events": {},
            "detections": {}
        }
        self.update_dashboard()  

    def register_dashboard_stat(
        self,
        event_id,
        user,
        ip,
        risk_level,
        detection=""
    ):
        stats = self.dashboard_stats

        stats["total"] += 1

        risk_name = (
            risk_level
            .replace("🟢 ", "")
            .replace("🟡 ", "")
            .replace("🟠 ", "")
            .replace("🔴 ", "")
            .replace("☠️ ", "")
            .strip()
        )

        if risk_name in stats["risk"]:
            stats["risk"][risk_name] += 1

        # Medium ve üstü olayları şüpheli kabul ediyoruz.
        if risk_name in ["Medium", "High", "Critical", "Fatal"]:
            stats["suspicious"] += 1

        if ip and ip != "-":
            stats["ips"][ip] = stats["ips"].get(ip, 0) + 1

        if user and user != "-":
            stats["users"][user] = stats["users"].get(user, 0) + 1

        event_id = str(event_id).strip()

        if event_id and event_id != "-":
            stats["events"][event_id] = (
                stats["events"].get(event_id, 0) + 1
            )

        if detection and detection != "Normal Aktivite":
            stats["detections"][detection] = (
                stats["detections"].get(detection, 0) + 1
            )

    def select_risk_level_dialog(self):
        risk_seviyeleri = ["Düşük", "Orta", "Yüksek", "Kritik", "Acil/Kritik"]
        secim, ok = QInputDialog.getItem(self, "Risk Seviyesi Seç", "Filtrelemek istediğiniz risk seviyesini seçin:", risk_seviyeleri, 0, False)
        internal = {"Düşük": "Low", "Orta": "Medium", "Yüksek": "High", "Kritik": "Critical", "Acil/Kritik": "Fatal"}
        if ok and secim: self.quick_filter("Risk Seviyesi", internal.get(secim, secim))

    def update_dashboard(self):

        stats = self.dashboard_stats
        total = stats.get("total", 0)
        suspicious = stats.get("suspicious", 0)

        if total == 0:
            self.lbl_total.setText("Toplam Olay: 0")
            self.lbl_critical.setText("🔴 Kritik Olay: 0")
            self.lbl_suspicious.setText("🚨 Şüpheli Olay: 0")
            self.lbl_risk_dist.setText(
                "📊 Risk Dağılımı: 🟢 Düşük: 0 | 🟡 Orta: 0 | "
                "🟠 Yüksek: 0 | 🔴 Kritik: 0 | ☠️ Acil/Kritik: 0"
            )
            self.lbl_top_ip.setText("🌐 En Aktif IP: -")
            self.lbl_top_user.setText("👤 En Aktif Kullanıcı: -")
            self.lbl_top_event_id.setText("🆔 En Sık Event ID: -")
            return

        risk = stats.get("risk", {})

        en_aktif_ip = max(stats["ips"], key=stats["ips"].get) if stats.get("ips") else "-"
        en_aktif_user = max(stats["users"], key=stats["users"].get) if stats.get("users") else "-"
        en_sik_event = max(stats["events"], key=stats["events"].get) if stats.get("events") else "-"

        self.top_ip_value = en_aktif_ip
        self.top_user_value = en_aktif_user
        self.top_event_id_value = str(en_sik_event).split(" ")[0] if en_sik_event != "-" else "-"

        self.lbl_total.setText(
            f'<span style="color: #66b3ff;">Toplam Olay: {total}</span>'
        )
        self.lbl_suspicious.setText(
            f'<span style="color: #ff9800;">'
            f'🚨 Şüpheli Olay: {stats["suspicious"]}'
            f'</span>'
        )

        self.lbl_critical.setText(
            f'<span style="color: #ff6666;">'
            f'🔴 Kritik Olay: {risk.get("Critical", 0) + risk.get("Fatal", 0)}'
            f'</span>'
        )

        # 🚀 İŞTE EKSİK OLAN VE SAYIYI EKRANA BASACAK KISIM BURASI:
        self.lbl_suspicious.setText(
            f'<span style="color: #ffb74d;">'
            f'🚨 Şüpheli Olay: {suspicious}'
            f'</span>'
        )

        self.lbl_risk_dist.setText(
            f'📊 Risk Dağılımı: '
            f'🟢 Düşük: {risk.get("Low", 0)} | '
            f'🟡 Orta: {risk.get("Medium", 0)} | '
            f'🟠 Yüksek: {risk.get("High", 0)} | '
            f'🔴 Kritik: {risk.get("Critical", 0)} | '
            f'☠️ Acil/Kritik: {risk.get("Fatal", 0)}'
        )

        self.lbl_top_ip.setText(
            f'<span style="color: #66b3ff;">🌐 En Aktif IP: {en_aktif_ip}</span>'
        )

        self.lbl_top_user.setText(
            f'<span style="color: #ffb74d;">👤 En Aktif Kullanıcı: {en_aktif_user}</span>'
        )

        self.lbl_top_event_id.setText(
            f'<span style="color: #b366ff;">🆔 En Sık Event ID: {en_sik_event}</span>'
        )

    def manual_block_from_table(self, row, column):
        # Sadece IP Adresi sütununa (4. sütun) tıklandıysa çalışır
        if column != 4:
            return
            
        ip_item = self.log_table.item(row, 4)
        if not ip_item: return
        
        ip_address = ip_item.text().strip()
        
        # IP boşsa, "-" ise veya localhost ise işlem yapma
        if not ip_address or ip_address == "-" or ip_address == "127.0.0.1":
            return
            
        
        # 🚀 YENİ: Whitelist (Güvenilir Liste) Kontrolü ve Akıllı Diyalog
        if hasattr(self, 'whitelisted_ips') and ip_address in self.whitelisted_ips:
            cevap = QMessageBox.warning(
                self,
                "⚠️ Whitelist Uyarısı",
                f"Dikkat: {ip_address} adresi şu anda Güvenilir Listede (Whitelist) yer alıyor.\n\nBuna rağmen bu IP adresini güvenlik duvarında manuel olarak engellemek istiyor musunuz?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No  # Varsayılanı 'No' yaparak kazaları önlüyoruz
            )
        else:
            # Standart Onay Penceresi (IP Whitelist'te değilse)
            cevap = QMessageBox.question(
                self, 
                "🎯 Manuel Hedefleme", 
                f"Seçilen IP: {ip_address}\n\nBu IP adresini güvenlik duvarında manuel olarak engellemek istiyor musunuz?", 
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No
            )
        
        if cevap == QMessageBox.StandardButton.Yes:
            item = self.log_table.item(row, 0)
            idx = item.data(Qt.UserRole) if item else None
            event = self.analyzed_events[idx] if isinstance(idx, int) and 0 <= idx < len(self.analyzed_events) else None
            self.request_ip_block(ip_address, 'Kullanıcı tarafından manuel engelleme', event=event)

    def load_log_file(self):

        if hasattr(self, 'timer') and self.timer.isActive():
            self.timer.stop()

        self.cancel_file_stream()

        if hasattr(self, 'live_worker'):
            self.stop_worker_safely(self.live_worker)

        if hasattr(self, 'security_timer') and self.security_timer.isActive():
            self.security_timer.stop()
            self.is_security_live_active = False

            self.btn_security_live.setText(
                "🛡️ Windows Güvenlik Günlüğünü Canlı İzle"
            )
            self.btn_security_live.setStyleSheet("")

        self.is_security_live_active = False
        self.notifications_enabled = False
        self.status_queue.clear()
        self.show_defence_notice(
            'İzleme durduruldu. Analiz için dosya seçin; dosya kayıtlarında otomatik engelleme uygulanmaz.'
        )

        file_path, _ = QFileDialog.getOpenFileName(
            self, "Log Dosyası Seç", "", "Log Dosyaları (*.csv *.evtx);;Tüm Dosyalar (*.*)"
        )
        
        if not file_path:
            return  # Kullanıcı "İptal"e bastıysa hiçbir şey yapma

        # 🚀 AŞAMA 34: DOSYA GÜVENLİĞİ VE BOYUT KONTROLÜ BURAYA GİRİYOR
        if not os.path.isfile(file_path):
            QMessageBox.critical(self, "Hata", "Seçilen dosya bulunamadı veya okunamıyor.")
            return

        allowed_extensions = (".csv", ".evtx")
        if not file_path.lower().endswith(allowed_extensions):
            QMessageBox.critical(self, "Hata", f"Desteklenmeyen dosya formatı. Lütfen {', '.join(allowed_extensions)} uzantılı bir dosya seçin.")
            return

        try:
            file_size_mb = os.path.getsize(file_path) / (1024 * 1024)
            if file_size_mb > 200:
                reply = QMessageBox.warning(
                    self, 
                    "Büyük Dosya Uyarı", 
                    f"Seçilen dosya oldukça büyük ({file_size_mb:.1f} MB). Analiz işlemi sistem kaynaklarına bağlı olarak zaman alabilir.\n\nDevam etmek istiyor musunuz?", 
                    QMessageBox.Yes | QMessageBox.No
                )
                if reply == QMessageBox.No:
                    return
        except Exception as e:
            print(f"Dosya boyutu hesaplanırken hata oluştu: {e}")
        
        if file_path:
            # 🚀 DÜZELTİLEN KISIM: Hash hesaplama ve loglama işlemi en başa alındı!
            self.current_file_name = os.path.basename(file_path)
            self.current_file_hash = self.calculate_file_hash(file_path)
            self.analysis_start_time = datetime.now()
            
            if hasattr(self, 'add_audit_log'):
                self.add_audit_log(
                    f"ANALİZ BAŞLATILDI | "
                    f"Dosya={self.current_file_name} | "
                    f"SHA256={self.current_file_hash}"
                )
            # ---------------------------------------------------------

            if hasattr(self, 'log_table'):
                self.log_table.setRowCount(0)

            self.seen_logs_deque.clear()
            self.seen_logs_set.clear()
            self.analyzed_events = []
            self.event_history = []
            self.detection_engine = DetectionEngine()
            self.reset_dashboard_stats()
            self.failed_attempts = {}
            self.current_fatal_alerts = []
            self.current_file = file_path
            self.live_session_initialized = False
            self.show_defence_notice(
                'Dosya analizi: ' + self.current_file_name + '. Otomatik engelleme uygulanmaz.'
            )
            
            if file_path.lower().endswith(".csv"):
                cevap = QMessageBox.question(
                    self, 
                    "Canlı Dosya İzleme Modu", 
                    "Seçtiğiniz CSV dosyasını canlı olarak takip etmek (arkaya eklenen yeni satırları anlık okumak) ister misiniz?\n\n"
                    "EVET: Dosyayı canlı takip et (Tail)\n"
                    "HAYIR: Klasik tek seferlik analiz",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
                )
                
                if cevap == QMessageBox.StandardButton.Yes:
                    self.notifications_enabled = True
                    self.status_queue.clear()

                    self.file_read_position = 0
                    self.show_defence_notice(
                        'CSV dosyası takip ediliyor. Windows Security canlı izleme kapalı; otomatik engelleme uygulanmaz.'
                    )
                    self.start_live_timer()
                    self.run_live_file_update()
                    return
                else:
                    # STATİK CSV ANALİZİ
                    self.notifications_enabled = False
                    self.status_queue.clear()

                    self.process_file(
                        file_path=file_path,
                        show_popup=True,
                        scan_mode="csv"
                    )
            else:
                # STATİK EVTX ANALİZİ
                self.notifications_enabled = False
                self.status_queue.clear()

                self.process_file(
                    file_path=file_path,
                    show_popup=True,
                    scan_mode="file"
                )      

    def process_file(self, file_path, show_popup=False, scan_mode="gecmis_evtx"):

        # Aktif dosya akışını çoğaltma; iptal edilmiş worker arka planda kapanabilir.
        if not self._file_stopped and self._file_queue is not None:
            return
        self.retain_file_worker(getattr(self, "worker", None))
        self._file_stopped = False
        self._file_completion = None
        self._file_error = ""
        self._file_queue = Queue(maxsize=500)

        ioc_mode = self.combo_ioc_mode.currentText() if hasattr(self, 'combo_ioc_mode') else "Yerel"
        # 🚀 Hassas VT_API_KEY satırı tamamen kaldırıldı! Artık ortam değişkeninden güvenli okunuyor.

        self.btn_load_log.setText("⏹️ Akışı Durdur (İptal Et)")
        self.btn_load_log.setStyleSheet("background-color: #d32f2f; color: white; font-weight: bold;")
        
        try: self.btn_load_log.clicked.disconnect()
        except RuntimeError: pass
        self.btn_load_log.clicked.connect(self.stop_analysis_worker)
        
        self.current_fatal_alerts = [] 
        
        # 🚀 Test IP'lerini güvenle alıyoruz
        current_test_ips = getattr(self, 'test_ips', set())
        
        # Worker çağrısından vt_api_key parametresi uçuruldu
        # 🚀 Yeni hali (Ana penceredeki self.last_seen_record_id değerini ve test_ips'i işçiye yolluyoruz):
        self.worker = LogWorker(
            file_path, 
            ioc_mode, 
            self.known_malicious_ips, 
            scan_mode, 
            last_seen_record_id=self.last_seen_record_id,
            test_ips=current_test_ips  # 🚀 EKSİK OLAN KISIM BURAYA EKLENDİ
        )
        
        self.worker.event_queue = self._file_queue
        # finished gerçek iş parçacığı bitişidir; kayıt teslimi yalnızca
        # sınırlandırılmış kuyruktan ana iş parçacığında yapılır.
        self._file_show_popup = show_popup
        self._file_scan_mode = scan_mode
        self.worker.finished.connect(self.on_file_worker_finished)
        self.worker.error.connect(self.file_read_error)
        self.batch_timer.start()
        self.worker.start()

    def on_file_worker_finished(self):
        self.file_read_finished(self._file_show_popup, self._file_scan_mode)

    def stop_analysis_worker(self):
        if self.timer.isActive():
            self.timer.stop()
        self.cancel_file_stream()
        count = len(getattr(self, "analyzed_events", []))
        self.btn_export.setEnabled(count > 0)
        self.reset_load_button()
        self.analysis_end_time = datetime.now()
        self.statusBar().showMessage(
            f"Akış durduruldu. İşlenen {count} kayıt korundu; bekleyen kayıtlar iptal edildi.", 8000
        )
        self.add_audit_log(f"ANALİZ DURDURULDU | İşlenen kayıt={count}")

    def reset_load_button(self):
        self.btn_load_log.setText("📁 Güvenlik Logu Yükle (.csv / .evtx)")
        self.btn_load_log.setStyleSheet("")
        try: self.btn_load_log.clicked.disconnect()
        except RuntimeError: pass
        self.btn_load_log.clicked.connect(self.load_log_file)
        self.btn_load_log.setEnabled(True)

    def on_analysis_finished(self, total_count, show_popup, scan_mode):
        if total_count > 0:
            self.btn_export.setEnabled(True)

        if hasattr(self, 'btn_load_log'):
            self.btn_load_log.setEnabled(True)

        # Sadece statik dosya yüklenmişse bu logu atıyoruz (Canlı izlemede dosya adı olmayabilir)
        if getattr(self, 'current_file', None):
            self.analysis_end_time = datetime.now()
            self.add_audit_log(
                f"ANALİZ TAMAMLANDI | "
                f"Dosya={self.current_file_name} | "
                f"Toplam={total_count}"
            )    

        if scan_mode == "live_security":
            if hasattr(self, 'live_worker') and hasattr(self.live_worker, 'last_seen_record_id'):
                self.last_seen_record_id = self.live_worker.last_seen_record_id
            
        # 🚀 PERFORMANS İYİLEŞTİRMESİ VE BUTON DÜZELTMESİ: 
        # Sadece geçmiş taramalarda butonu sıfırla ve tabloyu boyutlandır. Canlı modda bunlara dokunma!
        if scan_mode != "live_security":
            self.reset_load_button()
            
        self.update_dashboard()
        

        # 1. MEVCUT: FATAL Uyarılar Özeti
        if hasattr(self, 'current_fatal_alerts') and self.current_fatal_alerts and show_popup:
            unique_alerts = list(set(self.current_fatal_alerts))
            unique_alerts.sort(reverse=True)
            html_kayitlar = "<br>".join(unique_alerts)
            html_mesaj = f"<h3>🚨 DİKKAT! Log dosyasında Kritik (FATAL) seviyede tehditler tespit edildi!</h3><b>Bulunan Kayıtlar:</b><br><br>{html_kayitlar}"
            uyari = QMessageBox(self)
            uyari.setWindowTitle("KRİTİK GÜVENLİK UYARISI")
            uyari.setIcon(QMessageBox.Critical)
            uyari.setText(html_mesaj)
            ekran = QApplication.primaryScreen().availableGeometry()
            uyari.move((ekran.width() - 400) // 2, (ekran.height() - 200) // 2)
            uyari.exec()
            self.current_fatal_alerts = []

        # 🎯 2. YENİ EKLENEN: Otomatik Engelleme (IPS) Özeti
        if hasattr(self, 'session_blocked_ips') and self.session_blocked_ips and show_popup:
            ip_listesi_str = "\n".join([f"• {ip}" for ip in self.session_blocked_ips])
            mesaj = f"Tarama Tamamlandı!\n\nAşağıdaki {len(self.session_blocked_ips)} zararlı IP adresi tespit edilip güvenlik duvarında otomatik olarak engellendi:\n\n{ip_listesi_str}"
            QMessageBox.information(self, "🛡️ Otomatik Savunma Raporu", mesaj)
            # Gösterdikten sonra hafızayı sıfırla ki bir sonraki taramada eskileri tekrar göstermesin
            self.session_blocked_ips.clear()

    def on_analysis_error(self, err_msg):
        # 🚀 Hata durumunda canlı izleme (timer) aktifse mutlaka durdurmalıyız
        if hasattr(self, 'security_timer') and self.security_timer.isActive():
            self.security_timer.stop()
            self.is_security_live_active = False

            if hasattr(self, 'btn_live'):
                self.btn_live.setText("▶ Canlı İzlemeyi Başlat (Live Sync)")
                self.btn_live.setStyleSheet("")

        # Yükleme butonunu ve arayüzü güvenli duruma getir
        self.reset_load_button()
        
        # Gerekirse kullanıcıya hata bildirimi
        if hasattr(self, 'statusBar'):
            self.statusBar().showMessage(f"Hata Oluştu: {err_msg}", 5000)


    def handle_worker_error(self, error_message):
        """Arka plan işçisindeki hatayı kullanıcıya görünür şekilde bildirir."""
        print(f"Canlı İzleme Hatası: {error_message}")
        if hasattr(self, "statusBar"):
            self.statusBar().showMessage(f"⚠️ {error_message}", 8000)

    def run_live_file_update(self):
        if hasattr(self, 'live_worker') and self.live_worker.isRunning():
            return

        if not hasattr(self, 'file_read_position'):
            self.file_read_position = 0

        ioc_mode = self.combo_ioc_mode.currentText() if hasattr(self, 'combo_ioc_mode') else "Yerel Veritabanı (Çevrim dışı)"
        malicious_ips = getattr(self, 'known_malicious_ips', set())
        
        # 🚀 Test IP'lerini de güvenle alıyoruz
        current_test_ips = getattr(self, 'test_ips', set())

        # scan_mode parametresini "live_file" olarak veriyoruz ve test_ips'i iletiyoruz
        self.live_worker = LogWorker(
            file_path=self.current_file, 
            ioc_mode=ioc_mode, 
            known_malicious_ips=malicious_ips, 
            scan_mode="live_file",
            last_seen_record_id=self.file_read_position,
            test_ips=current_test_ips  # 🚀 EKSİK OLAN KISIM BURAYA EKLENDİ
        )
        self.live_worker.log_ready.connect(self.add_single_log_row_live)
        self.live_worker.error.connect(self.handle_worker_error)

        # Worker her pozisyon güncellediğinde ana sınıftaki imleci tazele
        self.live_worker.position_updated.connect(lambda pos: setattr(self, 'file_read_position', pos))
        
        self.live_worker.start()

    def run_live_update(self):
        # Eğer hâlâ devam eden bir canlı worker varsa üst üste bindirme
        if hasattr(self, 'live_worker') and self.live_worker.isRunning():
            return

        ioc_mode = self.combo_ioc_mode.currentText() if hasattr(self, 'combo_ioc_mode') else "Yerel Veritabanı (Çevrim dışı)"
        malicious_ips = getattr(self, 'known_malicious_ips', set())
        current_test_ips = getattr(self, 'test_ips', set())
        
        # Güvenli olması için last_seen_record_id'yi ana sınıftan alıyoruz (yoksa varsayılan 0)
        current_last_id = getattr(self, 'last_seen_record_id', 0)

        self.live_worker = LogWorker(
            file_path="", 
            ioc_mode=ioc_mode, 
            known_malicious_ips=malicious_ips, 
            scan_mode="live_security",
            last_seen_record_id=current_last_id,  # 🚀 İŞTE KRİTİK EKSİK BURAYA EKLENDİ
            test_ips=current_test_ips
        )
        
        # Sinyal bağlantıları
        self.live_worker.live_session_token = self.live_session_token
        self.live_worker.shared_vt_state = self._shared_vt_state
        self.live_worker.log_ready.connect(self.receive_security_event)
        self.live_worker.error.connect(self.handle_worker_error)
        self.live_worker.analysis_finished.connect(self.finish_security_read)
        
        # 🚀 KRİTİK BAĞLANTI: Gerçek EventRecordID'yi güncelleyen sinyal
        # İmleç, yalnızca arayüzün kabul ettiği kayıtlardan güncellenir.

        self.live_worker.start()

    def apply_filter(self):
        search_text = self.filter_input.text().lower()
        selected_column = self.filter_column.currentText()
        if selected_column == "Risk Seviyesi":
            search_text = {
                "low": "düşük", "medium": "orta", "high": "yüksek",
                "critical": "kritik", "fatal": "acil/kritik"
            }.get(search_text, search_text)

        # Dropdown isimleri ile tablodaki gerçek sütun indekslerini eşleştiriyoruz
        # (Eğer tabloda Hostname/Process yoksa, "Tümü" filtresi üzerinden arama yapar)
        column_map = {
            "Tarih": 0, 
            "Saat": 1, 
            "Olay Kimliği (Event ID)": 2,
            "Olay Kimliği": 2,
            "Kullanıcı": 3, 
            "IP Adresi": 4, 
            "Hostname": 5, 
            "Process": 6, 
            "Durum": 7, 
            "Kaynak": 8,
            "Olay Türü": 9,
            "Risk Seviyesi": 10, 
            "Tespit Nedeni": 11
        }

        for row in range(self.log_table.rowCount()):
            match = False
            if selected_column == "Tümü":
                for col in range(self.log_table.columnCount()):
                    item = self.log_table.item(row, col)
                    if item and search_text in item.text().lower(): 
                        match = True
                        break
            else:
                col_idx = column_map.get(selected_column, -1)
                if col_idx != -1:
                    item = self.log_table.item(row, col_idx)
                    if item:
                        item_text = item.text().lower()
                        # Şüpheli filtresi: ekranda Türkçe risk adı gösterilir.
                        # Eski kayıtlar için İngilizce adları da destekliyoruz.
                        if selected_column == "Risk Seviyesi":
                            if search_text in {"suspicious", "şüpheli"}:
                                if any(level in item_text for level in [
                                    "orta", "medium", "yüksek", "high",
                                    "kritik", "critical", "acil/kritik", "fatal"
                                ]):
                                    match = True
                            elif search_text in ["kritik", "acil/kritik"]:
                                if "kritik" in item_text or "acil/kritik" in item_text:
                                    match = True
                            elif search_text in item_text:
                                match = True
                        elif search_text in item_text:
                            match = True
                        
            self.log_table.setRowHidden(row, not match)

        # Tablo filtrelendiğinde dashboard istatistiklerini güncel tut
        self.update_dashboard()
            

    def clear_filter(self):
        # Filtre inputlarını temizle
        if hasattr(self, 'filter_input'):
            self.filter_input.clear()
        if hasattr(self, 'filter_column'):
            self.filter_column.setCurrentIndex(0) # "Tümü" seçeneğine sıfırla

        # Tablodaki tüm gizlenmiş satırları yeniden görünür yap
        for row in range(self.log_table.rowCount()):
            self.log_table.setRowHidden(row, False)

        self.update_dashboard()    
            

    def on_ioc_mode_changed(self, mode):
        if "VirusTotal" in mode and not os.getenv("VT_API_KEY", "").strip():
            key, accepted = QInputDialog.getText(self, "VirusTotal API Anahtarı",
                "API anahtarını girin. Yalnızca bu uygulama oturumu için kullanılır; dosyaya kaydedilmez.",
                QLineEdit.EchoMode.Password)
            if not accepted or not key.strip():
                self.combo_ioc_mode.setCurrentIndex(0)
                return
            os.environ["VT_API_KEY"] = key.strip()
        self.statusBar().showMessage(
            "Mod seçildi. Çalışan dosya analizine uygulamak için dosyayı yeniden yükleyin; "
            "canlı izlemede sonraki okuma bu modu kullanır.", 15000)

    def automatic_block_reason(self, event):
        if (not getattr(self, 'is_security_live_active', False)
                or not self.auto_block_checkbox.isChecked()
                or not event.get('_live_session')
                or event.get('_live_session') != self.live_session_token):
            return ''
        return self.auto_policy.evaluate(event, time.time(), self.auto_armed_at,
            self.whitelisted_ips, self.test_ips)

    def on_auto_block_toggled(self, enabled):
        self.auto_policy = AutoBlockPolicy()
        self.auto_armed_at = time.time()
        self.show_defence_notice(
            'Otomatik koruma açık: canlı dış ağ oturumları izlenir.' if enabled else
            'Otomatik koruma kapalı. Mevcut Windows engelleme kuralları korunur.')

    def show_defence_notice(self, text, success=False):
        message = f"{datetime.now():%H:%M:%S} | {text}"
        self.lbl_defence_notice.setText(message)
        self.lbl_defence_notice.setStyleSheet(
            'background:#12372d;color:#d8ffed;padding:9px;border:1px solid #27b782;border-radius:7px;'
            if success else 'background:#17273e;color:#eff6ff;padding:9px;border:1px solid #365a80;border-radius:7px;')
        self.statusBar().showMessage(message, 15000)
        self.add_audit_log(text)
        tray = getattr(self, 'defence_tray', None)
        if tray is not None and success:
            tray.showMessage('WinLogSentinel — Engel doğrulandı', text, QSystemTrayIcon.Information, 10000)

    def request_ip_block(self, ip, reason, automatic=False, event=None):
        ip = normalized_ip(ip)
        if not ip:
            self.show_defence_notice('Engelleme başlatılamadı: geçersiz IP adresi.')
            return False
        if automatic and (ip in {normalized_ip(x) for x in self.whitelisted_ips}
                          or not self.auto_block_checkbox.isChecked()):
            return False
        now = time.monotonic()
        if ip in self.pending_firewall_ips:
            if event is not None:
                event['block_status'] = 'Windows doğrulaması sürüyor'
            return False
        if automatic and now - self.firewall_verified_at.get(ip, -1000) < 60:
            if event is not None:
                event['block_status'] = 'Gelen trafik engeli son 60 saniye içinde doğrulandı'
            return False
        if now < self.firewall_retry_after.get(ip, 0):
            if event is not None:
                event['block_status'] = 'Önceki doğrulama başarısız; yeniden deneme bekleniyor'
            return False
        if len(self.active_firewall_workers) >= 4:
            if event is not None:
                event['block_status'] = 'Engelleme kapasitesi dolu; sonraki eşleşmede yeniden denenecek'
            self.show_defence_notice(f'{ip}: Engelleme kapasitesi dolu; henüz engel doğrulanmadı.')
            return False
        self.pending_firewall_ips.add(ip)
        self.firewall_context[ip] = {'reason':reason, 'automatic':automatic, 'event':event}
        if event is not None:
            event['block_status'] = 'Windows doğrulaması sürüyor'
            event['block_reason'] = reason
        worker = FirewallWorker(ip, self)
        worker.success_signal.connect(self.on_firewall_success)
        worker.already_blocked_signal.connect(self.on_firewall_already_blocked)
        worker.error_signal.connect(self.on_firewall_error)
        worker.finished.connect(self.on_firewall_worker_finished)
        self.active_firewall_workers.append(worker)
        self.show_defence_notice(f'{ip}: Gelen bağlantı engeli uygulanıyor ve Windows üzerinden doğrulanıyor. {reason}')
        worker.start()
        return True

    def on_firewall_worker_finished(self):
        worker = self.sender()
        if worker in self.active_firewall_workers:
            self.active_firewall_workers.remove(worker)
        worker.deleteLater()

    def complete_firewall_verification(self, ip):
        self.pending_firewall_ips.discard(ip)
        self.already_blocked_ips.add(ip)
        self.firewall_verified_at[ip] = time.monotonic()
        self.firewall_retry_after.pop(ip, None)
        context = self.firewall_context.pop(ip, {})
        reason = context.get('reason', 'Kullanıcı isteği')
        event = context.get('event')
        if event is not None:
            event['block_status'] = 'Windows gelen trafik engeli doğrulandı'
        self.session_blocked_ips.add(ip)
        method = 'OTOMATİK' if context.get('automatic') else 'MANUEL'
        self.show_defence_notice(
            f'{method} ENGEL DOĞRULANDI: {ip} | Gelen bağlantılar | {reason}', success=True)

    def on_firewall_success(self, ip):
        self.complete_firewall_verification(ip)

    def on_firewall_already_blocked(self, ip):
        self.complete_firewall_verification(ip)

    def on_firewall_error(self, ip_address, error_msg):
        self.pending_firewall_ips.discard(ip_address)
        self.already_blocked_ips.discard(ip_address)
        self.firewall_verified_at.pop(ip_address, None)
        self.firewall_retry_after[ip_address] = time.monotonic() + 30
        context = self.firewall_context.pop(ip_address, {})
        event = context.get('event')
        if event is not None:
            event['block_status'] = 'Engelleme doğrulanamadı: ' + error_msg
        self.show_defence_notice(f'ENGELLEME DOĞRULANAMADI: {ip_address}. {error_msg}')

    def receive_security_event(self, event, index):
        if (self.sender() is not getattr(self, 'live_worker', None)
                or not getattr(self, 'is_security_live_active', False)
                or event.get('_live_session') != self.live_session_token):
            return
        self.add_single_log_row_live(event, index)
        try:
            self.last_seen_record_id = max(self.last_seen_record_id, int(event['record_id']))
        except (ValueError, KeyError):
            pass
        self.btn_export.setEnabled(bool(self.analyzed_events))

    def finish_security_read(self, count):
        if self.sender() is self.live_worker and self.is_security_live_active:
            self.update_dashboard()


    def show_blocked_ips_manager(self):
        modlar = [
            "⛔ Engellenen IP'leri Listele (Engeli Kaldır)", 
            "✅ Beyaz Liste Yönetimi", 
            "📜 İşlem Geçmişi (Denetim Kaydı)"
        ]
        secilen_mod, ok = QInputDialog.getItem(self, "🛡️ IP Yönetim Paneli", "İşlem:", modlar, 0, False)
        if not ok: return
        
        # 1. MOD: ENGELLENEN IP YÖNETİMİ VE ENGEL KALDIRMA
        if "⛔ Engellenen" in secilen_mod:
            engellenenler = []
            try:
                # 🛡️ GÜVENLİK 1: Tüm kuralları listelerken shell=False ve liste yapısı
                komut_liste = ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"]
                result = subprocess.run(komut_liste, capture_output=True, text=True, encoding='cp857', errors='ignore')
                
                for line in result.stdout.splitlines():
                    if "WinLogSentinel_Block_" in line:
                        ip = line.split("WinLogSentinel_Block_")[1].strip()
                        if ip not in engellenenler: engellenenler.append(ip)
            except Exception: pass
            
            if not engellenenler: QMessageBox.information(self, "Bilgi", "Güvenlik duvarında engellenen IP yok."); return
            
            secilen_ip, ok = QInputDialog.getItem(self, "Engellenenler", "Engelini kaldır:", engellenenler, 0, False)
            if ok and secilen_ip:
                # 🛡️ GÜVENLİK 2: Kuralı silmeden önce IP'yi doğrula
                try:
                    ipaddress.ip_address(secilen_ip)
                except ValueError:
                    QMessageBox.warning(self, "Hata", "Geçersiz IP adresi tespit edildi! İşlem iptal edildi.")
                    return
                
                # 🛡️ GÜVENLİK 3: Silme işleminde shell=False ve liste yapısı
                silme_komutu = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name=WinLogSentinel_Block_{secilen_ip}"]
                
                result = subprocess.run(
                    silme_komutu,
                    capture_output=True,
                    text=True
                )
                
                if result.returncode == 0:
                    self.already_blocked_ips.discard(secilen_ip)
                    self.firewall_verified_at.pop(secilen_ip, None)
                    self.session_blocked_ips.discard(secilen_ip)
                    getattr(self, "firewall_retry_after", {}).pop(secilen_ip, None)
                    # İşlemi merkezileştirilmiş audit log fonksiyonuyla kaydet
                    if hasattr(self, 'add_audit_log'):
                        self.add_audit_log(f"🔓 {secilen_ip} IP adresinin engeli kaldırıldı.")
                        
                    QMessageBox.information(self, "Başarılı", f"{secilen_ip} engeli kaldırıldı ve geçmişe kaydedildi.")
                else:
                    QMessageBox.critical(
                        self,
                        "Hata",
                        f"Firewall kuralı kaldırılamadı. Yetkinizi kontrol edin.\n\nHata: {result.stderr.strip()}"
                    )
                
        # 2. MOD: BEYAZ LİSTE (WHITELIST) YÖNETİMİ
        elif "✅ Beyaz" in secilen_mod:
            
            w_modlar = ["📋 Listele", "➕ Yeni IP Ekle", "➖ IP Çıkar"]
            bilgi_notu = "Ne yapmak istiyorsun?\n\n(ℹ️ Not: Beyaz liste yalnızca güvenlik duvarı engellemesini devre dışı bırakır. Tablodaki risk uyarılarını gizlemez.)"
            w_secim, ok = QInputDialog.getItem(self, "Beyaz Liste", bilgi_notu, w_modlar, 0, False)
            if not ok: return
            
            if "📋 Listele" in w_secim:
                liste_str = "\n".join(self.whitelisted_ips) if self.whitelisted_ips else "Beyaz liste şu an boş."
                QMessageBox.information(self, "Beyaz Liste", f"Güvenilir IP Adresleri:\n\n{liste_str}\n\n* Bu listedeki IP'ler için otomatik firewall savunması devre dışıdır.")
                
            elif "➕ Yeni IP Ekle" in w_secim:
                                yeni_ip, ok = QInputDialog.getText(self, "Beyaz Liste", "Güvenilir IP adresini girin (Örn: 192.168.1.15):")
                                if ok and yeni_ip.strip():
                                    # 🛡️ GÜVENLİK 4: Beyaz listeye eklerken bile hatalı veri girişini engelle
                                    try:
                                        ipaddress.ip_address(yeni_ip.strip())
                                        self.whitelisted_ips.add(yeni_ip.strip())
                                        
                                        if hasattr(self, 'add_audit_log'):
                                            self.add_audit_log(f"WHİTELİST'E EKLEME: {yeni_ip.strip()} adresi beyaz listeye dahil edildi.")
                                        
                                        if hasattr(self, 'save_ioc_data'):
                                            self.save_ioc_data()
                                            
                                        QMessageBox.information(self, "Başarılı", f"{yeni_ip} beyaz listeye eklendi.\nYeni otomatik engelleme isteklerinden hariç tutulacak. Varsa mevcut Windows engelini Engellenen IP yönetiminden ayrıca kaldırın. Risk uyarıları gösterilmeye devam eder.")
                                    except ValueError:
                                        QMessageBox.warning(self, "Hata", "Lütfen geçerli bir IPv4 veya IPv6 adresi girin!")
                    
            elif "➖ IP Çıkar" in w_secim:
                                if not self.whitelisted_ips:
                                    QMessageBox.information(self, "Bilgi", "Beyaz liste zaten boş.")
                                    return
                                silinecek_ip, ok = QInputDialog.getItem(self, "Beyaz Liste", "Çıkarılacak IP:", list(self.whitelisted_ips), 0, False)
                                if ok and silinecek_ip:
                                    self.whitelisted_ips.remove(silinecek_ip)
                                    
                                    if hasattr(self, 'add_audit_log'):
                                            self.add_audit_log(f"WHİTELİST'TEN ÇIKARMA: {silinecek_ip} adresi beyaz listeden kaldırıldı.")
                                        
                                    if hasattr(self, 'save_ioc_data'):
                                            self.save_ioc_data()
                                        
                                    QMessageBox.information(self, "Başarılı", f"{silinecek_ip} beyaz listeden çıkarıldı.")
                    
        # 3. MOD: İŞLEM GEÇMİŞİ (AUDIT LOG)
        elif "📜 İşlem" in secilen_mod:
            try:
                # 🚀 DÜZELTME: Mutlak dosya yolu tanımlandı
                BASE_DIR = os.path.dirname(os.path.abspath(__file__))
                audit_path = os.path.join(BASE_DIR, "denetim_kaydi.txt")

                # "denetim_kaydi.txt" yerine audit_path kullanıldı
                if not os.path.exists(audit_path):
                    QMessageBox.information(self, "İşlem Geçmişi", "Henüz kaydedilmiş bir engel kaldırma işlemi yok.")
                    return
                    
                # "denetim_kaydi.txt" yerine audit_path kullanıldı
                with open(audit_path, "r", encoding="utf-8") as f:
                    satirlar = [satir.strip() for satir in f if satir.strip()]

                satirlar.reverse()
                gecmis = "\n".join(satirlar)
                    
                if not gecmis:
                    QMessageBox.information(self, "İşlem Geçmişi", "Geçmiş kaydı boş.")
                    return
                    
                msg = QMessageBox(self)
                msg.setWindowTitle("📜 İşlem Geçmişi")
                msg.setText("Sistemdeki işlemler geçmişte kayıtlıdır.\nKayıtları görmek için 'Show Details...' (Ayrıntıları Göster) butonuna tıklayın.")
                msg.setDetailedText(gecmis)
                msg.exec()
                
            except Exception as e:
                QMessageBox.warning(self, "Hata", f"Geçmiş okunamadı: {e}")

    def show_timeline(self):
        if not getattr(self, 'analyzed_events', None):
            QMessageBox.information(
                self,
                "Zaman Çizelgesi",
                "Gösterilecek analiz edilmiş olay bulunmuyor."
            )
            return

        dialog = TimelineDialog(
            self.analyzed_events,
            self
        )
        dialog.exec()

    def show_event_details(self, row, column):
        # Tablo son 10.000 kaydı tutsa veya sıralansa da doğru olayı aç.
        item = self.log_table.item(row, 0)
        event_index = item.data(Qt.UserRole) if item is not None else None
        if isinstance(event_index, int) and 0 <= event_index < len(self.analyzed_events):
            event = self.analyzed_events[event_index]
            detay_mesaji = (
                f"Risk Seviyesi: {display_text(event.get('risk', '-'))}\n"
                f"Score: {event.get('score', '0')}\n"
                f"Date / Time: {event.get('date', '-')} {event.get('time', '-')}\n"
                f"Kullanıcı: {event.get('user', '-')}\n"
                f"IP Adresi: {event.get('ip', '-')}\n"
                f"Hostname: {event.get('hostname', '-')}\n"
                f"Olay Kimliği (Event ID): {event.get('event_id', '-')}\n"
                f"Olay Türü: {display_text(event.get('event_type', '-'))}\n"
                f"Process: {event.get('process', '-')}\n"
                f"Kaynak: {event.get('source', '-')}\n\n"
                f"Engelleme: {event.get('block_status', 'Engelleme uygulanmadı')}\n"
                f"Gerekçe: {event.get('block_reason', '-')}\n\n"
                f"📋 Tespit Nedeni:\n{display_text(event.get('detection', '-'))}\n\n"
                f"💡 Önerilen Aksiyon:\n{event.get('recommended_action', 'Sistem incelemesi devam ediyor.')}"
            )
        else:
            # Geçiş aşamasında eski satır (array) sisteminden okuma yedeği (Fallback)
            tarih = self.log_table.item(row, 0).text() if self.log_table.item(row, 0) else "-"
            saat = self.log_table.item(row, 1).text() if self.log_table.item(row, 1) else "-"
            event_id = self.log_table.item(row, 2).text() if self.log_table.item(row, 2) else "-"
            kullanici = self.log_table.item(row, 3).text() if self.log_table.item(row, 3) else "-"
            ip = self.log_table.item(row, 4).text() if self.log_table.item(row, 4) else "-"
            durum = self.log_table.item(row, 5).text() if self.log_table.item(row, 5) else "-"
            risk = self.log_table.item(row, 6).text() if self.log_table.item(row, 6) else "-"
            tespit = self.log_table.item(row, 7).text() if self.log_table.item(row, 7) else "-"

            detay_mesaji = (
                f"Risk Seviyesi: {risk}\n"
                f"Score: 0\n"
                f"Date / Time: {tarih} {saat}\n"
                f"Kullanıcı: {kullanici}\n"
                f"IP Adresi: {ip}\n"
                f"Olay Kimliği (Event ID): {event_id}\n"
                f"Process: {durum}\n\n"
                f"📋 Tespit Nedeni:\n{display_text(tespit)}\n\n"
                f"💡 Önerilen Aksiyon:\nYeni detaylar analiz modunda gösterilecektir."
            )

        uyari = QMessageBox(self)
        uyari.setWindowTitle("Detaylı Olay Analizi")
        uyari.setText(detay_mesaji)
        uyari.exec()

    def export_report(self):
        # 🚀 YENİ: PDF formatı listeye eklendi
        formatlar = ["Excel (.xlsx)", "CSV (.csv)", "JSON (.json)", "PDF (.pdf)"]
        secim, ok = QInputDialog.getItem(self, "Rapor", "Format:", formatlar, 0, False)
        if not ok: return
        
        if not hasattr(self, 'analyzed_events') or not self.analyzed_events:
            QMessageBox.warning(self, "Uyarı", "Dışarı aktarılacak analiz edilmiş kayıt bulunamadı!")
            return

        # 🚀 YENİ: PDF seçildiyse doğrudan yeni fonksiyona yönlendir
        if "PDF" in secim:
            self.export_pdf_report()
            return

        # Artık tabloyu değil, doğrudan arka plandaki büyük veritabanını kullanıyoruz
        df = pd.DataFrame(self.analyzed_events)
        
        # 🚀 YENİ: Yönergedeki sütun sırasına göre güncellendi
        istenen_sutunlar = [
            "date", "time", "event_id", "user", "ip", "hostname", 
            "process", "event_type", "source", "risk", "score", 
            "detection", "recommended_action", "block_status", "block_reason"
        ]
        mevcut_sutunlar = [col for col in istenen_sutunlar if col in df.columns]
        df = df[mevcut_sutunlar]
        
        # 🚀 YENİ: Sütun başlıklarını rapora uygun (Büyük harfli) hale getiriyoruz
        basliklar_map = {
            "date": "Tarih", "time": "Saat", "event_id": "Olay Kimliği", "user": "Kullanıcı",
            "ip": "IP Adresi", "hostname": "Bilgisayar Adı", "process": "İşlem",
            "event_type": "Olay Türü", "source": "Kaynak", "risk": "Risk", "score": "Skor",
            "detection": "Tespit Nedeni", "recommended_action": "Önerilen Aksiyon",
            "block_status": "Engelleme Durumu", "block_reason": "Engelleme Gerekçesi"
        }
        df.columns = [basliklar_map[c] for c in df.columns]

        # Raporlarda kullanıcıya her zaman Türkçe ve okunabilir metin göster.
        for ceviri_sutunu in ["Olay Türü", "Risk", "Tespit Nedeni", "Önerilen Aksiyon"]:
            if ceviri_sutunu in df.columns:
                df[ceviri_sutunu] = df[ceviri_sutunu].fillna("-").map(display_text)

        if "Excel" in secim:
            path, _ = QFileDialog.getSaveFileName(self, "Kaydet", "WinLogSentinel_Report.xlsx", "Excel (*.xlsx)")
            if path:
                # Modern, biçimlendirilmiş iki sayfalı Excel raporu oluştur.
                from openpyxl.styles import Font, PatternFill, Border, Side, Alignment
                from openpyxl.utils import get_column_letter
                from collections import Counter

                def excel_plain_text(value):
                    text = display_text(value if value not in (None, "") else "-")
                    for token in ("🟢 ", "🟡 ", "🟠 ", "🔴 ", "☠️ ", "🚨 ", "⚠️ ", "🛡️ ", "📋 ", "💡 "):
                        text = text.replace(token, "")
                    return text

                for excel_column in ["Olay Türü", "Risk", "Tespit Nedeni", "Önerilen Aksiyon"]:
                    if excel_column in df.columns:
                        df[excel_column] = df[excel_column].map(excel_plain_text)

                stats = self.dashboard_stats
                event_type_counts = Counter(
                    display_text(event.get("event_type", "Diğer"))
                    for event in self.analyzed_events
                )
                top_ip = max(stats.get("ips", {}), key=stats.get("ips", {}).get) if stats.get("ips") else "-"
                top_user = max(stats.get("users", {}), key=stats.get("users", {}).get) if stats.get("users") else "-"
                top_event_id = max(stats.get("events", {}), key=stats.get("events", {}).get) if stats.get("events") else "-"
                top_event_type = event_type_counts.most_common(1)[0][0] if event_type_counts else "-"
                top_detection = max(stats.get("detections", {}), key=stats.get("detections", {}).get) if stats.get("detections") else "-"

                summary_data = {
                    "Gösterge": [
                        "Analiz Tarihi", "Dosya", "SHA256", "Toplam Olay", "Şüpheli Olay",
                        "Kritik Olay", "Acil/Kritik Olay", "Düşük Risk", "Orta Risk",
                        "Yüksek Risk", "Kritik Risk", "Acil/Kritik Risk",
                        "En Aktif IP", "En Aktif Kullanıcı", "En Sık Olay Kimliği",
                        "En Sık Olay Türü", "En Sık Tespit Nedeni", "Olay Ayrıntıları"
                    ],
                    "Değer": [
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        getattr(self, 'current_file_name', '-'),
                        getattr(self, 'current_file_hash', '-'),
                        stats.get("total", 0),
                        stats.get("suspicious", 0),
                        stats.get("risk", {}).get("Critical", 0),
                        stats.get("risk", {}).get("Fatal", 0),
                        stats.get("risk", {}).get("Low", 0),
                        stats.get("risk", {}).get("Medium", 0),
                        stats.get("risk", {}).get("High", 0),
                        stats.get("risk", {}).get("Critical", 0),
                        stats.get("risk", {}).get("Fatal", 0),
                        top_ip,
                        top_user,
                        top_event_id,
                        top_event_type,
                        excel_plain_text(top_detection),
                        "Tüm kayıtlar aşağıdaki Olaylar sekmesindedir."
                    ]
                }
                df_summary = pd.DataFrame(summary_data)

                detection_rows = [
                    [excel_plain_text(name), count]
                    for name, count in sorted(
                        stats.get("detections", {}).items(),
                        key=lambda item: item[1], reverse=True
                    )[:15]
                ] or [["Tespit yok", 0]]
                df_detections = pd.DataFrame(detection_rows, columns=["Tespit Nedeni", "Adet"])

                type_rows = [[name, count] for name, count in event_type_counts.most_common(15)] or [["Olay yok", 0]]
                df_types = pd.DataFrame(type_rows, columns=["Olay Türü", "Adet"])

                risk_rows = [
                    ["Düşük", stats.get("risk", {}).get("Low", 0), "Normal"],
                    ["Orta", stats.get("risk", {}).get("Medium", 0), "İncelenmeli"],
                    ["Yüksek", stats.get("risk", {}).get("High", 0), "İncelenmeli"],
                    ["Kritik", stats.get("risk", {}).get("Critical", 0), "İncelenmeli"],
                    ["Acil/Kritik", stats.get("risk", {}).get("Fatal", 0), "İncelenmeli"],
                ]
                df_risk = pd.DataFrame(risk_rows, columns=["Risk Seviyesi", "Olay Sayısı", "Durum"])

                important_events = [
                    event for event in self.analyzed_events
                    if "Low" not in str(event.get("risk", ""))
                ][-20:]
                if not important_events:
                    important_events = self.analyzed_events[-20:]
                recent_rows = [[
                    event.get("date", "-"), event.get("time", "-"), event.get("event_id", "-"),
                    event.get("user", "-"), event.get("ip", "-"), excel_plain_text(event.get("risk", "-")),
                    excel_plain_text(event.get("detection") or "Normal Aktivite")
                ] for event in important_events]
                df_recent = pd.DataFrame(
                    recent_rows,
                    columns=["Tarih", "Saat", "Olay Kimliği", "Kullanıcı", "IP", "Risk", "Tespit Nedeni"]
                )

                with pd.ExcelWriter(path, engine='openpyxl') as writer:
                    # Ayrıntılı olaylar ayrı sekmede tutulur; özet sayfası PDF ile aynı
                    # düzeni kullanır ve Excel açıldığında ilk görünen sayfadır.
                    df.to_excel(writer, index=False, sheet_name='Olaylar')
                    workbook = writer.book
                    ws_events = writer.sheets['Olaylar']
                    ws_summary = workbook.create_sheet('Özet', 0)
                    ws_stats = workbook.create_sheet('İstatistikler')

                    navy = "17365D"
                    light_blue = "EAF3FF"
                    white_font = Font(name="Calibri", color="FFFFFF", bold=True, size=11)
                    header_fill = PatternFill("solid", fgColor=navy)
                    title_fill = PatternFill("solid", fgColor="0B1F3A")
                    thin_blue = Side(style="thin", color="B8CBE3")
                    border = Border(left=thin_blue, right=thin_blue, top=thin_blue, bottom=thin_blue)

                    def style_header_row(sheet, row_number, first_col, last_col):
                        for col_number in range(first_col, last_col + 1):
                            cell = sheet.cell(row_number, col_number)
                            cell.font = white_font
                            cell.fill = header_fill
                            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
                            cell.border = border

                    def style_value_cell(cell, fill=light_blue, color="17365D", bold=False):
                        cell.fill = PatternFill("solid", fgColor=fill)
                        cell.font = Font(name="Calibri", color=color, bold=bold)
                        cell.alignment = Alignment(vertical="center", wrap_text=True)
                        cell.border = border

                    # PDF'deki üst bilgi tablosu: A-B ve D-E çiftleri.
                    ws_summary.merge_cells("A1:F1")
                    ws_summary["A1"] = "WinLogSentinel - Güvenlik Log Analiz Raporu"
                    ws_summary["A1"].font = Font(name="Calibri", size=18, bold=True, color="FFFFFF")
                    ws_summary["A1"].fill = title_fill
                    ws_summary["A1"].alignment = Alignment(horizontal="center", vertical="center")
                    ws_summary.row_dimensions[1].height = 36

                    meta_rows = [
                        ("RAPOR TARİHİ", datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "DOSYA", getattr(self, "current_file_name", "-")),
                        ("TOPLAM OLAY", stats.get("total", 0), "ŞÜPHELİ OLAY", stats.get("suspicious", 0)),
                        ("KRİTİK OLAY", stats.get("risk", {}).get("Critical", 0), "SHA256", getattr(self, "current_file_hash", "-")),
                    ]
                    for row_number, row_values in enumerate(meta_rows, start=3):
                        for col_number, value in ((1, row_values[0]), (2, row_values[1]), (4, row_values[2]), (5, row_values[3])):
                            cell = ws_summary.cell(row_number, col_number, value)
                            if col_number in (1, 4):
                                cell.fill = header_fill
                                cell.font = white_font
                                cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
                                cell.border = border
                            else:
                                style_value_cell(cell)
                        ws_summary.cell(row_number, 3).border = border
                        ws_summary.cell(row_number, 6).border = border

                    # PDF'deki risk özeti.
                    ws_summary.merge_cells("A8:C8")
                    ws_summary["A8"] = "Risk Dağılımı"
                    ws_summary["A8"].font = Font(name="Calibri", size=14, bold=True, color=navy)
                    ws_summary["A8"].alignment = Alignment(horizontal="left")
                    risk_table = [
                        ("Düşük", stats.get("risk", {}).get("Low", 0), "Normal"),
                        ("Orta", stats.get("risk", {}).get("Medium", 0), "İncelenmeli"),
                        ("Yüksek", stats.get("risk", {}).get("High", 0), "İncelenmeli"),
                        ("Kritik", stats.get("risk", {}).get("Critical", 0), "İncelenmeli"),
                        ("Acil/Kritik", stats.get("risk", {}).get("Fatal", 0), "İncelenmeli"),
                    ]
                    for col_number, value in enumerate(("Risk Seviyesi", "Olay Sayısı", "Durum"), start=1):
                        ws_summary.cell(9, col_number, value)
                    style_header_row(ws_summary, 9, 1, 3)
                    excel_risk_colors = {
                        "Düşük": ("D9FBE0", "073B20"), "Orta": ("FFF4B8", "493B00"),
                        "Yüksek": ("FFD6A1", "4A2500"), "Kritik": ("FFC7CE", "7F1D1D"),
                        "Acil/Kritik": ("333333", "FFFFFF")
                    }
                    for row_number, row_values in enumerate(risk_table, start=10):
                        fill_color, text_color = excel_risk_colors[row_values[0]]
                        for col_number, value in enumerate(row_values, start=1):
                            cell = ws_summary.cell(row_number, col_number, value)
                            style_value_cell(cell, fill_color, text_color, True)

                    # PDF'deki öne çıkan bilgiler.
                    ws_summary.merge_cells("D8:F8")
                    ws_summary["D8"] = "Öne Çıkan Göstergeler"
                    ws_summary["D8"].font = Font(name="Calibri", size=14, bold=True, color=navy)
                    highlights = [
                        ("En Aktif IP", top_ip), ("En Aktif Kullanıcı", top_user),
                        ("En Sık Olay Kimliği", top_event_id), ("En Sık Olay Türü", top_event_type),
                        ("En Sık Tespit Nedeni", excel_plain_text(top_detection)),
                    ]
                    for row_number, (label, value) in enumerate(highlights, start=9):
                        ws_summary.cell(row_number, 4, label)
                        ws_summary.cell(row_number, 5, value)
                        ws_summary.merge_cells(start_row=row_number, start_column=5, end_row=row_number, end_column=6)
                        style_value_cell(ws_summary.cell(row_number, 4), navy, "FFFFFF", True)
                        style_value_cell(ws_summary.cell(row_number, 5))

                    # Önemli olayların kısa özeti.
                    ws_summary.merge_cells("A17:G17")
                    ws_summary["A17"] = f"Son Önemli Olaylar ({len(df_recent)} kayıt)"
                    ws_summary["A17"].font = Font(name="Calibri", size=14, bold=True, color=navy)
                    recent_headers = list(df_recent.columns)
                    for col_number, value in enumerate(recent_headers, start=1):
                        ws_summary.cell(18, col_number, value)
                    style_header_row(ws_summary, 18, 1, len(recent_headers))
                    for row_number, values in enumerate(df_recent.head(20).itertuples(index=False, name=None), start=19):
                        for col_number, value in enumerate(values, start=1):
                            style_value_cell(ws_summary.cell(row_number, col_number, value))

                    # İstatistikler sekmesi: tespit ve olay türü dağılımları.
                    ws_stats.sheet_view.showGridLines = False
                    ws_stats["A1"] = "Tespit Nedenleri"
                    ws_stats["D1"] = "Olay Türleri"
                    style_header_row(ws_stats, 1, 1, 2)
                    style_header_row(ws_stats, 1, 4, 5)
                    for row_number, values in enumerate(df_detections.itertuples(index=False, name=None), start=2):
                        for col_number, value in enumerate(values, start=1):
                            style_value_cell(ws_stats.cell(row_number, col_number, value))
                    for row_number, values in enumerate(df_types.itertuples(index=False, name=None), start=2):
                        for col_number, value in enumerate(values, start=4):
                            style_value_cell(ws_stats.cell(row_number, col_number, value))
                    ws_stats.column_dimensions["A"].width = 55
                    ws_stats.column_dimensions["B"].width = 12
                    ws_stats.column_dimensions["D"].width = 32
                    ws_stats.column_dimensions["E"].width = 12

                    ws_summary.freeze_panes = "A9"
                    ws_summary.sheet_view.showGridLines = False
                    ws_summary.sheet_view.zoomScale = 90
                    ws_summary.sheet_properties.pageSetUpPr.fitToPage = True
                    ws_summary.page_setup.orientation = "landscape"
                    ws_summary.page_setup.paperSize = ws_summary.PAPERSIZE_A4
                    ws_summary.page_setup.fitToWidth = 1
                    ws_summary.page_setup.fitToHeight = 0
                    ws_summary.page_margins.left = 0.25
                    ws_summary.page_margins.right = 0.25
                    ws_summary.page_margins.top = 0.35
                    ws_summary.page_margins.bottom = 0.35
                    ws_summary.print_area = f"A1:G{max(19, 18 + len(df_recent.head(20)))}"
                    ws_summary.sheet_properties.outlinePr.summaryBelow = True
                    for col, width in {"A": 22, "B": 18, "C": 18, "D": 24, "E": 22, "F": 22, "G": 42}.items():
                        ws_summary.column_dimensions[col].width = width
                    for row_number in (3, 4, 5, 9, 18):
                        ws_summary.row_dimensions[row_number].height = 26

                    # Olaylar sayfası: filtre, sabit başlık, satır kaydırma ve risk rengi.
                    ws_events.freeze_panes = "A2"
                    ws_events.auto_filter.ref = ws_events.dimensions
                    ws_events.sheet_view.showGridLines = False
                    ws_events.sheet_view.zoomScale = 85
                    ws_events.sheet_properties.pageSetUpPr.fitToPage = True
                    ws_events.page_setup.orientation = "landscape"
                    ws_events.page_setup.paperSize = ws_events.PAPERSIZE_A4
                    ws_events.page_setup.fitToWidth = 1
                    ws_events.page_setup.fitToHeight = 0
                    ws_events.page_margins.left = 0.2
                    ws_events.page_margins.right = 0.2
                    ws_events.page_margins.top = 0.35
                    ws_events.page_margins.bottom = 0.35
                    ws_events.print_title_rows = "1:1"
                    ws_events.row_dimensions[1].height = 30
                    for cell in ws_events[1]:
                        cell.font = white_font
                        cell.fill = header_fill
                        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
                        cell.border = border
                    risk_fills = {
                        "Düşük": ("D9FBE0", "073B20"), "Orta": ("FFF4B8", "493B00"),
                        "Yüksek": ("FFD6A1", "4A2500"), "Acil/Kritik": ("333333", "FFFFFF"),
                        "Kritik": ("FFC7CE", "7F1D1D")
                    }
                    risk_col = next((idx + 1 for idx, cell in enumerate(ws_events[1]) if cell.value == "Risk"), None)
                    for row in range(2, ws_events.max_row + 1):
                        risk_value = str(ws_events.cell(row, risk_col).value or "") if risk_col else ""
                        risk_key = next((key for key in risk_fills if key in risk_value), None)
                        for col in range(1, ws_events.max_column + 1):
                            cell = ws_events.cell(row, col)
                            cell.border = border
                            cell.alignment = Alignment(vertical="top", wrap_text=col in (10, 13))
                            if risk_key:
                                cell.fill = PatternFill("solid", fgColor=risk_fills[risk_key][0])
                                cell.font = Font(name="Calibri", color=risk_fills[risk_key][1])
                    for col_idx in range(1, ws_events.max_column + 1):
                        col_letter = get_column_letter(col_idx)
                        max_len = max(len(str(ws_events.cell(row, col_idx).value or "")) for row in range(1, min(ws_events.max_row, 200) + 1))
                        ws_events.column_dimensions[col_letter].width = min(max(max_len + 3, 12), 42)
                    for col_name in ("J", "M"):
                        ws_events.column_dimensions[col_name].width = 42

                    workbook.active = workbook.index(ws_summary)

                QMessageBox.information(self, "Başarılı", "Biçimlendirilmiş Excel raporu hazırlandı. Özet ve Olaylar sekmelerini inceleyebilirsin.")

        elif "CSV" in secim:
            path, _ = QFileDialog.getSaveFileName(self, "Kaydet", "WinLogSentinel_Report.csv", "CSV (*.csv)")
            if path:
                df.to_csv(path, index=False, sep=';', encoding='utf-8-sig')
                QMessageBox.information(self, "Başarılı", f"CSV raporu ({len(self.analyzed_events)} olay) başarıyla kaydedildi.")

        elif "JSON" in secim:
            path, _ = QFileDialog.getSaveFileName(self, "Kaydet", "WinLogSentinel_Report.json", "JSON (*.json)")
            if path:
                json_events = []
                for ev in self.analyzed_events:
                    ev_copy = ev.copy()
                    if 'datetime' in ev_copy and isinstance(ev_copy['datetime'], datetime):
                        ev_copy['datetime'] = ev_copy['datetime'].isoformat()
                    json_events.append(ev_copy)
                
                with open(path, 'w', encoding='utf-8') as jf:
                    json.dump(json_events, jf, ensure_ascii=False, indent=4)
                QMessageBox.information(self, "Başarılı", f"JSON raporu ({len(self.analyzed_events)} olay) başarıyla kaydedildi.")

    def export_pdf_report(self):
        path, _ = QFileDialog.getSaveFileName(self, "Kaydet", "WinLogSentinel_Report.pdf", "PDF (*.pdf)")
        if not path: return
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4, landscape
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.enums import TA_CENTER, TA_LEFT
            from reportlab.pdfbase import pdfmetrics
            from reportlab.pdfbase.ttfonts import TTFont
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table as PdfTable, LongTable, TableStyle
            from xml.sax.saxutils import escape

            # Windows'ta Helvetica Türkçe karakterleri desteklemediği için
            # Unicode destekli Segoe UI/Arial fontunu kullan.
            font_candidates = [
                os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", "segoeui.ttf"),
                os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", "arial.ttf"),
            ]
            pdf_font = "Helvetica"
            pdf_bold = "Helvetica-Bold"
            for font_path in font_candidates:
                if os.path.exists(font_path):
                    try:
                        pdfmetrics.registerFont(TTFont("WinLogSegoe", font_path))
                        bold_path = font_path.replace("segoeui.ttf", "segoeuib.ttf").replace("arial.ttf", "arialbd.ttf")
                        if os.path.exists(bold_path):
                            pdfmetrics.registerFont(TTFont("WinLogSegoeBold", bold_path))
                            pdf_bold = "WinLogSegoeBold"
                        pdf_font = "WinLogSegoe"
                        break
                    except Exception:
                        continue

            def pdf_text(value):
                """Türkçe metni PDF'e güvenli aktarır; emoji karelerini kaldırır."""
                text = display_text(value if value not in (None, "") else "-")
                for token in ("🟢 ", "🟡 ", "🟠 ", "🔴 ", "☠️ ", "🚨 ", "⚠️ ", "🛡️ ", "📋 ", "💡 "):
                    text = text.replace(token, "")
                return escape(str(text)).replace("\n", "<br/>")

            events = getattr(self, "analyzed_events", [])
            stats = self.dashboard_stats
            page_size = landscape(A4)
            doc = SimpleDocTemplate(
                path, pagesize=page_size, leftMargin=28, rightMargin=28,
                topMargin=30, bottomMargin=30, title="WinLogSentinel Güvenlik Log Raporu",
                author="WinLogSentinel"
            )

            styles = getSampleStyleSheet()
            title_style = ParagraphStyle(
                "WinLogTitle", parent=styles["Title"], fontName=pdf_bold,
                fontSize=22, leading=27, textColor=colors.HexColor("#17365D"),
                alignment=TA_CENTER, spaceAfter=14
            )
            section_style = ParagraphStyle(
                "WinLogSection", parent=styles["Heading2"], fontName=pdf_bold,
                fontSize=13, leading=16, textColor=colors.HexColor("#17365D"),
                spaceBefore=12, spaceAfter=7
            )
            normal_style = ParagraphStyle(
                "WinLogNormal", parent=styles["Normal"], fontName=pdf_font,
                fontSize=9, leading=12, textColor=colors.HexColor("#263238")
            )
            cell_style = ParagraphStyle(
                "WinLogCell", parent=normal_style, fontSize=7.4, leading=9,
                wordWrap="CJK"
            )
            header_style = ParagraphStyle(
                "WinLogHeader", parent=normal_style, fontName=pdf_bold,
                fontSize=8, leading=10, textColor=colors.white, alignment=TA_CENTER
            )
            fatal_cell_style = ParagraphStyle(
                "WinLogFatalCell", parent=normal_style, fontName=pdf_font,
                fontSize=9, leading=11, textColor=colors.white
            )

            story = [
                Paragraph("WinLogSentinel - Güvenlik Log Analiz Raporu", title_style),
                Paragraph("Windows güvenlik olaylarının otomatik analiz özeti", normal_style),
                Spacer(1, 12)
            ]

            metadata = [
                [Paragraph("RAPOR TARİHİ", header_style), Paragraph(pdf_text(datetime.now().strftime("%Y-%m-%d %H:%M:%S")), normal_style),
                 Paragraph("DOSYA", header_style), Paragraph(pdf_text(getattr(self, "current_file_name", "-")), normal_style)],
                [Paragraph("TOPLAM OLAY", header_style), Paragraph(pdf_text(stats.get("total", len(events))), normal_style),
                 Paragraph("ŞÜPHELİ OLAY", header_style), Paragraph(pdf_text(stats.get("suspicious", 0)), normal_style)],
                [Paragraph("KRİTİK OLAY", header_style), Paragraph(pdf_text(stats.get("risk", {}).get("Critical", 0)), normal_style),
                 Paragraph("SHA256", header_style), Paragraph(pdf_text(getattr(self, "current_file_hash", "-")), cell_style)]
            ]
            meta_table = PdfTable(metadata, colWidths=[90, 230, 90, 320], hAlign="LEFT")
            meta_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#17365D")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#17365D")),
                ("BACKGROUND", (1, 0), (1, -1), colors.HexColor("#EAF3FF")),
                ("BACKGROUND", (3, 0), (3, -1), colors.HexColor("#EAF3FF")),
                ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#AFC7E3")),
                ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#C7D6E8")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 7), ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]))
            story.extend([meta_table, Spacer(1, 14)])

            story.append(Paragraph("Risk Dağılımı", section_style))
            risk = stats.get("risk", {})
            risk_rows = [[Paragraph("Risk Seviyesi", header_style), Paragraph("Olay Sayısı", header_style), Paragraph("Durum", header_style)]]
            for label, key in [("Düşük", "Low"), ("Orta", "Medium"), ("Yüksek", "High"), ("Kritik", "Critical"), ("Acil/Kritik", "Fatal")]:
                cell_style_for_row = fatal_cell_style if key == "Fatal" else normal_style
                risk_rows.append([
                    Paragraph(label, cell_style_for_row),
                    Paragraph(str(risk.get(key, 0)), cell_style_for_row),
                    Paragraph("Normal" if key == "Low" else "İncelenmeli", cell_style_for_row)
                ])
            risk_table = PdfTable(risk_rows, colWidths=[150, 110, 170], hAlign="LEFT")
            risk_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#B8CBE3")),
                ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#D9FBE0")),
                ("BACKGROUND", (0, 2), (-1, 2), colors.HexColor("#FFF4B8")),
                ("BACKGROUND", (0, 3), (-1, 3), colors.HexColor("#FFD6A1")),
                ("BACKGROUND", (0, 4), (-1, 4), colors.HexColor("#FFC7CE")),
                ("BACKGROUND", (0, 5), (-1, 5), colors.HexColor("#333333")),
                ("TEXTCOLOR", (0, 5), (-1, 5), colors.white),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.extend([risk_table, Spacer(1, 12)])

            # Excel raporunun mevcut son 20 kayit secimiyle ayni liste.
            important_events = [
                event for event in events
                if "Low" not in str(event.get("risk", ""))
            ][-20:]
            if not important_events:
                important_events = events[-20:]
            story.append(Paragraph(
                f"Son Önemli Olaylar ({len(important_events)} kayıt)", section_style
            ))
            if important_events:
                recent_headers = ["Tarih", "Saat", "Olay Kimliği", "Kullanıcı", "IP", "Risk", "Tespit Nedeni"]
                recent_rows = [[Paragraph(label, header_style) for label in recent_headers]]
                for event in important_events:
                    recent_rows.append([
                        Paragraph(pdf_text(event.get("date", "-")), cell_style),
                        Paragraph(pdf_text(event.get("time", "-")), cell_style),
                        Paragraph(pdf_text(event.get("event_id", "-")), cell_style),
                        Paragraph(pdf_text(event.get("user", "-")), cell_style),
                        Paragraph(pdf_text(event.get("ip", "-")), cell_style),
                        Paragraph(pdf_text(event.get("risk", "-")), cell_style),
                        Paragraph(pdf_text(event.get("detection") or "Normal Aktivite"), cell_style),
                    ])
                recent_table = LongTable(
                    recent_rows, repeatRows=1, hAlign="LEFT",
                    colWidths=[doc.width * weight / 100 for weight in (9, 8, 10, 13, 15, 10, 35)]
                )
                recent_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#EAF3FF"), colors.white]),
                    ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#AFC7E3")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]))
                story.append(recent_table)
            else:
                story.append(Paragraph("Gösterilecek olay bulunamadı.", normal_style))

            story.extend([Spacer(1, 12), Paragraph(f"Olay Listesi ({len(events)} kayıt)", section_style)])

            event_rows = [[
                Paragraph("Tarih", header_style), Paragraph("Saat", header_style), Paragraph("Olay ID", header_style),
                Paragraph("Kullanıcı", header_style), Paragraph("IP", header_style), Paragraph("Olay Türü", header_style),
                Paragraph("Risk", header_style), Paragraph("Tespit Nedeni", header_style)
            ]]
            for event in events:
                event_rows.append([
                    Paragraph(pdf_text(event.get("date", "-")), cell_style),
                    Paragraph(pdf_text(event.get("time", "-")), cell_style),
                    Paragraph(pdf_text(event.get("event_id", "-")), cell_style),
                    Paragraph(pdf_text(event.get("user", "-")), cell_style),
                    Paragraph(pdf_text(event.get("ip", "-")), cell_style),
                    Paragraph(pdf_text(event.get("event_type", "-")), cell_style),
                    Paragraph(pdf_text(event.get("risk", "-")), cell_style),
                    Paragraph(pdf_text(event.get("detection") or "Normal Aktivite"), cell_style),
                ])

            events_table = LongTable(
                event_rows, repeatRows=1,
                colWidths=[62, 52, 52, 82, 82, 108, 65, 285],
                hAlign="LEFT"
            )
            events_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#AFC7E3")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]))
            story.append(events_table)

            def draw_footer(canvas, document):
                canvas.saveState()
                canvas.setFont(pdf_font, 8)
                canvas.setFillColor(colors.HexColor("#61758A"))
                canvas.drawString(28, 16, "WinLogSentinel - Gizlilik ve güvenlik analiz raporu")
                canvas.drawRightString(page_size[0] - 28, 16, f"Sayfa {document.page}")
                canvas.restoreState()

            doc.build(story, onFirstPage=draw_footer, onLaterPages=draw_footer)
            QMessageBox.information(self, "Başarılı", "Türkçe karakter destekli, biçimlendirilmiş PDF raporu hazırlandı.")
        except Exception as exc:
            QMessageBox.critical(self, "PDF hatası", f"PDF oluşturulamadı: {exc}")

    def closeEvent(self, event):
        """İptal sonrası çalışan işçiler bitmeden QThread nesnelerini yok etmez."""
        self.cancel_file_stream()
        self.timer.stop()
        self.security_timer.stop()
        workers = list(self._retired_file_workers) + list(self.active_firewall_workers)
        workers += [getattr(self, "worker", None), getattr(self, "live_worker", None)]
        running = [w for w in workers if w is not None and w.isRunning()]
        if running:
            for worker in running:
                worker.requestInterruption()
            event.ignore()
            self.statusBar().showMessage("Arka plan işlemleri kapatılıyor…")
            QTimer.singleShot(100, self.close)
            return
        event.accept()


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyleSheet("""
        QMainWindow, QWidget { background:#0b1220; color:#e8f0fb; font-family:'Segoe UI'; font-size:13px; }
        QGroupBox { background:#0f1b2d; border:1px solid #203b5c; border-radius:14px; margin-top:16px; padding:16px; color:#91c8ff; font-weight:700; }
        QGroupBox::title { subcontrol-origin:margin; left:18px; padding:0 10px; color:#8fc7ff; }
        QPushButton { background:#142b49; border:1px solid #2e5d91; border-radius:9px; padding:11px 16px; color:#eaf4ff; font-weight:600; }
        QPushButton:hover { background:#1d4774; border-color:#4ca8ff; } QPushButton:pressed { background:#0d223c; } QPushButton:disabled { background:#172334; color:#62738b; border-color:#253247; }
        QLineEdit, QComboBox { background:#101f34; border:1px solid #294a70; border-radius:9px; padding:10px; color:#edf6ff; selection-background-color:#2467a6; }
        QLineEdit:focus, QComboBox:focus { border:1px solid #40a9ff; }
        QTableWidget { background:#0d192a; alternate-background-color:#101f34; border:1px solid #244263; gridline-color:#1c3552; selection-background-color:#245b8c; selection-color:#ffffff; }
        QTableCornerButton::section { background:#142b49; border:0; }
        QHeaderView::section { background:#142f50; color:#dff0ff; padding:11px 9px; border:0; border-bottom:2px solid #2d80c9; font-weight:700; }
        QListWidget, QTextEdit { background:#0d192a; border:1px solid #244263; border-radius:8px; color:#e8f0fb; padding:6px; }
        QTabWidget::pane { border:1px solid #244263; border-radius:8px; background:#0d192a; }
        QTabBar::tab { background:#101f34; color:#8ea8c3; padding:11px 18px; margin-right:3px; border-top-left-radius:7px; border-top-right-radius:7px; }
        QTabBar::tab:selected { background:#1b4f7e; color:#ffffff; }
        QStatusBar { background:#0e2138; color:#8fd0ff; border-top:1px solid #23476c; font-weight:600; }
    """)
    window = MainWindow()
    window.showMaximized()
    sys.exit(app.exec())