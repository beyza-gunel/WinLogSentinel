@echo off
setlocal
cd /d "%~dp0"
echo WinLogSentinel - Iki Masaustu Kisayolu
echo Lutfen acik WinLogSentinel pencerelerini kapatin.
echo Bu islem internetten gerekli Python kutuphanelerini indirir.
echo.
where py >nul 2>nul
if errorlevel 1 goto no_python
py -3 "%~dp0masaustu_kur.py"
if errorlevel 1 goto failed
echo.
echo Kurulum tamamlandi. Masaustundeki iki simgeyi deneyebilirsiniz.
pause
exit /b 0
:no_python
echo Python baslaticisi bulunamadi. Bu pencerenin ekran goruntusunu paylasin.
pause
exit /b 1
:failed
echo.
echo Kurulum durdu. Yukaridaki hata mesajinin ekran goruntusunu paylasin.
pause
exit /b 1
