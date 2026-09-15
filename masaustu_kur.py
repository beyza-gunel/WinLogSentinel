"""Windows'ta mevcut WinLogSentinel projesini paketler ve iki kisayol kurar."""
import ast
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime

PACKAGES = ['pyinstaller==6.22.3', 'PySide6>=6.6', 'python-evtx>=0.7.4',
            'reportlab>=4.0', 'pandas>=2.0', 'openpyxl>=3.1', 'requests>=2.31']
OLD_BASE = 'os.path.dirname(os.path.abspath(__file__))'
NEW_BASE = 'os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))'


def run(args, **kwargs):
    subprocess.run([str(x) for x in args], check=True, **kwargs)


def ps_string(value):
    return "'" + str(value).replace("'", "''") + "'"


def encoded_command(script):
    return base64.b64encode(script.encode('utf-16-le')).decode('ascii')


def staged_source(text):
    # Yalnizca derleme kopyasinda, IOC ve kayit dosyalarini EXE'nin yaninda tut.
    # Projedeki main.py degismez. Beklenmeyen surumde sessizce devam etme.
    count = text.count(OLD_BASE)
    if count != 4 or 'class MainWindow' not in text or 'WinLogSentinel' not in text:
        raise RuntimeError('main.py beklenen surumle uyusmuyor. Guncel main.py dosyasini paylasin; dosyaniz degistirilmedi.')
    result = text.replace(OLD_BASE, NEW_BASE)
    ast.parse(result)
    return result


def powershell_path():
    return Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'


def shortcut_script(project, exe, dev_python):
    # Kullanici yollarini PowerShell koduna yalnizca literal string olarak ekle.
    launch = (
        "$ErrorActionPreference='Stop'; Start-Process -FilePath " + ps_string(dev_python)
        + ' -ArgumentList ' + ps_string('"' + str(project / 'main.py') + '"')
        + ' -WorkingDirectory ' + ps_string(project) + ' -Verb RunAs'
    )
    dev_args = '-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand ' + encoded_command(launch)
    return r'''
$ErrorActionPreference = 'Stop'
$desktop = [Environment]::GetFolderPath('DesktopDirectory')
if (-not (Test-Path -LiteralPath $desktop)) { throw 'Masaustu klasoru bulunamadi.' }
$shell = New-Object -ComObject WScript.Shell
function Save-Link($name, $target, $arguments, $workdir, $icon, $description) {
    if (-not (Test-Path -LiteralPath $target)) { throw "Hedef bulunamadi: $target" }
    $path = Join-Path $desktop ($name + '.lnk')
    if (Test-Path -LiteralPath $path) {
        $backup = $path + '.' + [Guid]::NewGuid().ToString('N') + '.bak'
        Copy-Item -LiteralPath $path -Destination $backup
    }
    $link = $shell.CreateShortcut($path)
    $link.TargetPath = $target
    $link.Arguments = $arguments
    $link.WorkingDirectory = $workdir
    $link.IconLocation = $icon + ',0'
    $link.Description = $description
    $link.Save()
    if (-not (Test-Path -LiteralPath $path)) { throw "Kisayol kaydedilemedi: $name" }
    Write-Host "Kisayol olusturuldu: $name"
}
''' + '\n'.join([
        'Save-Link ' + ' '.join(ps_string(x) for x in (
            'WinLogSentinel', exe, '', exe.parent, exe,
            'Paketlenmis uygulama. Kod degisince yeniden paketleyin.')),
        'Save-Link ' + ' '.join(ps_string(x) for x in (
            'WinLogSentinel - Geliştirme', powershell_path(), dev_args, project, dev_python,
            'Proje klasorundeki main.py dosyasini yonetici olarak calistirir.')),
    ])


def main():
    if os.name != 'nt':
        raise RuntimeError('Bu kurulum yalnizca Windows bilgisayarda calistirilir.')
    if not sys.executable:
        raise RuntimeError('Python yolu bulunamadi.')
    project = Path(__file__).resolve().parent
    source = project / 'main.py'
    ioc = project / 'ioc_list.json'
    if not source.is_file() or not ioc.is_file():
        raise RuntimeError('Bu iki kurulum dosyasini main.py ve ioc_list.json ile AYNI klasore koyun.')
    code = staged_source(source.read_text(encoding='utf-8-sig'))
    json.loads(ioc.read_text(encoding='utf-8-sig'))
    root = Path(os.environ['LOCALAPPDATA']) / 'WinLogSentinelDesktop'
    root.mkdir(parents=True, exist_ok=True)
    # Farkli projelerin/kurulumlarin paketlenmis verilerini karistirma.
    import hashlib
    project_key = hashlib.sha256(str(project).casefold().encode('utf-8')).hexdigest()[:10]
    root = root / project_key
    root.mkdir(exist_ok=True)
    env_dir = root / ('python-' + str(sys.version_info.major) + '.' + str(sys.version_info.minor))
    python = env_dir / 'Scripts/python.exe'
    if not python.is_file():
        print('1/4 - Paketleme icin ayri Python ortami hazirlaniyor...', flush=True)
        run([sys.executable, '-m', 'venv', env_dir])
    print('2/4 - Gerekli kutuphaneler kontrol ediliyor (internet gerekir)...', flush=True)
    run([python, '-m', 'pip', 'install', '--upgrade', 'pip'])
    run([python, '-m', 'pip', 'install', *PACKAGES])
    # Eksik temel bagimlilik varsa kisa hata ile derlemeden once dur.
    run([python, '-c', 'import PySide6.QtWidgets, Evtx.Evtx, pandas, openpyxl, reportlab, requests'])
    state_path = root / 'son_kurulum.json'
    data_source = project
    if state_path.is_file():
        state = json.loads(state_path.read_text(encoding='utf-8'))
        previous = Path(state['exe']).parent.resolve()
        if previous.is_relative_to(root.resolve()) and (previous / 'ioc_list.json').is_file():
            # Onceki EXE'de degistirilen guvenilir listeyi tekrar kurulumda koru.
            data_source = previous
    version = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
    deployment = root / 'versions' / version
    deployment.mkdir(parents=True)
    print('3/4 - Windows uygulamasi paketleniyor. Bu islem birkac dakika surebilir...', flush=True)
    with tempfile.TemporaryDirectory(prefix='wls_build_') as temp:
        build_dir = Path(temp)
        entry = build_dir / 'main.py'
        entry.write_text(code, encoding='utf-8')
        run([python, '-m', 'PyInstaller', '--noconfirm', '--clean', '--onedir',
             '--windowed', '--uac-admin', '--noupx', '--name', 'WinLogSentinel',
             '--distpath', deployment, '--workpath', build_dir/'build',
             '--specpath', build_dir, '--paths', project,
             '--exclude-module', 'PyQt5', '--exclude-module', 'PyQt6',
             '--exclude-module', 'PySide2', '--collect-all', 'Evtx',
             '--collect-data', 'reportlab', '--collect-data', 'certifi', entry], cwd=project)
    exe = deployment / 'WinLogSentinel/WinLogSentinel.exe'
    if not exe.is_file():
        raise RuntimeError('Paketleme tamamlanmadi; EXE bulunamadi.')
    json.loads((data_source / 'ioc_list.json').read_text(encoding='utf-8-sig'))
    shutil.copy2(data_source / 'ioc_list.json', exe.parent / 'ioc_list.json')
    audit = data_source / 'denetim_kaydi.txt'
    if audit.is_file():
        shutil.copy2(audit, exe.parent / audit.name)
    print('4/4 - Masaustune iki kisayol ekleniyor...', flush=True)
    script = shortcut_script(project, exe, env_dir/'Scripts/pythonw.exe')
    run([powershell_path(), '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded_command(script)])
    state_path.write_text(json.dumps({'exe':str(exe),'project':str(project)}, ensure_ascii=False, indent=2), encoding='utf-8')
    print('\nTAMAMLANDI. Masaustunde iki simge var:')
    print('  WinLogSentinel              : EXE surumu')
    print('  WinLogSentinel - Gelistirme : main.py surumu')
    print('\nAcarken Windows yonetici izni isteyebilir.')
    print('Simdi masaustundeki simgelere TEK TEK cift tiklayarak deneyin.')
    print('EXE klasoru:', exe.parent)
    print('Kod degisikliklerini EXEye aktarmak icin bu kurulumu tekrar calistirin.')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print('\nKURULUM TAMAMLANAMADI:', exc, file=sys.stderr)
        print('Bu pencerenin ekran goruntusunu paylasin. Proje kaynak dosyalari degistirilmedi.', file=sys.stderr)
        sys.exit(1)
