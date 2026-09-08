# WinLogSentinel

Windows Security log analyzer and live monitoring application.

## Run

```powershell
py -m pip install -r requirements.txt
py main.py
```

The application entry point is `main.py`. Keep `ioc_list.json` in the same folder.

## Included files

- `main.py` — application
- `ioc_list.json` — local IOC and whitelist data
- `Engelleme_Testi.py` — controlled Windows Firewall rule test
- `WinLogSentinel_Kontrol.py` — read-only diagnostic tests
- `requirements.txt` — Python dependencies

Automatic protection operates only during Windows Security live monitoring for verified external IPs. Historical CSV/EVTX analysis does not change Windows Firewall rules.
