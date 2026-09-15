# WinLogSentinel

WinLogSentinel, Windows Güvenlik günlüğünü analiz eden ve yeni olayları canlı
olarak izleyebilen Türkçe bir masaüstü güvenlik uygulamasıdır. Olayları filtreler,
risk seviyesine ayırır, IOC listeleriyle karşılaştırır ve PDF/Excel/CSV/JSON
raporları oluşturur.

> **Uyarı:** Proje savunma ve kontrollü test amacıyla hazırlanmıştır. Yalnızca
> kendi bilgisayarınızda veya izin verilen sistemlerde kullanın. Otomatik
> engelleme Windows Güvenlik Duvarı'na kural ekler.

## Kurulum ve çalıştırma

Windows PowerShell'de proje klasöründe:

```powershell
py -m pip install -r requirements.txt
py main.py
```

`main.py` ana giriş dosyasıdır. `ioc_list.json` aynı klasörde bulunmalıdır.

## Masaüstünden çalıştırma

Kodla uğraşmadan masaüstünden açmak için proje klasöründeki
`MASAUSTUNE_KUR.bat` dosyasını Windows PowerShell'i **Yönetici olarak** açarak
bir kez çalıştırın. Kurulum tamamlandığında iki kısayol oluşturulur:

- **WinLogSentinel:** Paketlenmiş EXE sürümünü açar.
- **WinLogSentinel - Geliştirme:** Klasördeki güncel `main.py` dosyasını açar.

Kod değişikliğini EXE sürümüne geçirmek için `MASAUSTUNE_KUR.bat` dosyasını
yeniden çalıştırmak gerekir. Geliştirme kısayolu ise `main.py` değişikliklerini
doğrudan kullanır. Firewall işlemleri için uygulama yönetici izniyle
çalıştırılmalıdır.

## Uygulamadaki özellikler

- CSV ve `.evtx` dosyalarını analiz etme (`python-evtx` gerekir).
- Windows Security günlüğünü `wevtutil` ile canlı izleme.
- Canlı izlemeyi durdurup yeniden başlatınca mevcut oturumu koruma.
- Dosya analizini durdurunca işlenen olayları ve rapor sayaçlarını koruma.
- Toplam, şüpheli, kritik olay ve risk dağılımı göstergeleri.
- Tarih, kullanıcı, IP, Event ID, risk ve metin filtreleri.
- Satıra tıklayarak ayrıntılı olay penceresi açma.
- Yerel IOC/whitelist ve isteğe bağlı VirusTotal sorgusu.
- Yönetici onayıyla Windows Güvenlik Duvarı'nda gelen bağlantı engelleme.
- Özet tablosu içeren PDF ve Excel; ayrıca CSV/JSON dışa aktarımı.
- Savunma ve analiz işlemlerini `denetim_kaydi.txt` dosyasına yazma.

## Veri kaynakları

1. **Dosya analizi:** CSV/EVTX geçmiş kayıtlarını inceler; otomatik firewall
   kuralı eklemez.
2. **Windows canlı izleme:** Security günlüğüne gelen yeni olayları izler;
   otomatik koruma yalnızca bu modda çalışır.
3. **Yerel IOC:** `ioc_list.json` içindeki zararlı, güvenilir ve doğrulama
   bekleyen adresleri kullanır.
4. **VirusTotal canlı sorgu:** API anahtarı varsa dış IP'leri ek olarak sorar.

CSV temel başlıkları:

```text
Tarih,Saat,Event ID,Kullanıcı,IP Adresi,Process
```

`Hostname`, `Durum` ve `Kaynak` alanları isteğe bağlıdır. Olayda IP bilgisi
yoksa `-` gösterilir; yerel SYSTEM servis oturumlarında bu normaldir.

## Olay ve risk kuralları

| Olay | Açıklama |
|---|---|
| 4624 | Başarılı oturum açma |
| 4625 | Başarısız oturum açma |
| 4672 | Özel yetki ataması; tek başına saldırı değildir, incelenebilir |
| 4688 | Yeni işlem |
| 4720 | Kullanıcı oluşturma |
| 4740 | Hesap kilitleme |
| 1102 | Güvenlik günlüğü temizleme |
| 5379 | Kimlik bilgisi erişimi |

Risk skorları: **Düşük 0–4**, **Orta 5–9**, **Yüksek 10–19**, **Kritik 20+**.

Başarısız girişlerde renkler zaman penceresindeki sayıya göre değişir:

- 1–2: Düşük (yeşil)
- 3–5: Orta (sarı)
- 6–9: Yüksek (turuncu)
- 10+: Kritik (kırmızı)

Başarılı 4624 olayı aynı kullanıcı/IP başarısız giriş serisini sıfırlar. Beş
dakikadan eski başarısız girişler yeni seriye dahil edilmez.

## Otomatik koruma ve firewall

- Yalnızca Windows Security canlı izleme oturumunda çalışır.
- Yalnızca doğrulanmış dış IP'leri değerlendirir.
- Aynı dış IP'den beş dakika içinde 10 farklı başarısız ağ/uzak masaüstü
  oturumu engelleme adayıdır.
- VirusTotal raporunda en az 3 zararlı tespit bulunan dış IP engelleme adayıdır.
- Yerel/özel IP'ler, `-` IP alanı, CSV/EVTX geçmişi, test IP'leri, whitelist
  adresleri ve VT bağlantı/kota hataları otomatik engelleme başlatmaz.
- Kural gelen bağlantılar (`Inbound`) için ve yönetici yetkisiyle oluşturulur.
- Bildirim, firewall kuralı yeniden okunup doğrulanmadan “engellendi” demez.

Bu özellik bütün saldırıları garanti etmez; yalnızca uygulamanın tanımladığı
canlı olayları kapsar. Windows Defender Güvenlik Duvarı açık tutulmalıdır.

## VirusTotal anahtarı

API anahtarını kaynak koda veya GitHub'a yazmayın. PowerShell oturumunda:

```powershell
$env:VT_API_KEY = "BURAYA_VIRUSTOTAL_API_ANAHTARI"
py main.py
```

Anahtar yoksa yerel IOC modu kullanılabilir. VT hatası otomatik olarak zararlı
kabul edilmez.

## Raporlar

**Analiz Raporunu Dışa Aktar** düğmesi şunları üretir:

- **PDF:** rapor bilgileri, toplam/şüpheli/kritik sayılar, risk dağılımı,
  özet göstergeler, **Son Önemli Olaylar** bölümü ve tüm olay listesi.
- **Excel:** `Özet`, `Olaylar` ve varsa `İstatistikler` sayfaları; renkli risk
  tablosu ve filtrelenebilir ayrıntılı olaylar.
- **CSV/JSON:** ayrıntılı olay verileri.

PDF'deki **Son Önemli Olaylar** bölümü, riskli olayların en fazla son 20
kaydını gösterir. Riskli kayıt yoksa son olaylar gösterilir; devamında tüm
olayların tam listesi ayrıca yer alır.

Ekranda performans için en fazla 10.000 satır gösterilir; sayaçlar ve raporlar
işlenen tüm olayları kapsar.

## Kontrollü testler

PowerShell'i **Yönetici olarak** açıp firewall yolunu TEST-NET IP'siyle deneyin:

```powershell
py Engelleme_Testi.py
```

Test, etkin gelen yönlü `Block` kuralını doğrular ve sonunda test kuralını
temizler; gerçek ağ paketi veya gerçek saldırı üretmez.

Salt-okunur tanı:

```powershell
py WinLogSentinel_Kontrol.py --source main.py
```

Regresyon testleri:

```powershell
py tests/test_stream_regression.py
py tests/test_auto_defence.py
```

## Proje dosyaları

```text
main.py                    Ana PySide6 uygulaması
ioc_list.json              Yerel IOC ve whitelist verileri
requirements.txt           Python bağımlılıkları
Engelleme_Testi.py         Kontrollü firewall kuralı testi
WinLogSentinel_Kontrol.py  Salt-okunur tanı ve bağlantı kontrolleri
masaustu_kur.py            Masaüstü kısayolu ve EXE kurulum aracı
MASAUSTUNE_KUR.bat         Kurulumu başlatan Windows toplu iş dosyası
tests/                     Akış ve otomatik savunma testleri
denetim_kaydi.txt          Yerel denetim kaydı; commit edilmemelidir
```

## Güvenlik sınırları

- VirusTotal API anahtarını paylaşmayın ve kaynak koda koymayın.
- `denetim_kaydi.txt` makineye özel olduğu için GitHub'a eklemeyin.
- Uygulama dosya analizi sırasında shell komutu çalıştırmaz.
- Hatalı satırlar güvenli şekilde atlanır; dosya ve olay sayısı sınırları vardır.
- Firewall kuralı eklemek sistem ağ davranışını etkiler; yalnızca kontrollü
  IP'lerde ve yönetici onayıyla test edin.

## Lisans

Bu depo eğitim, staj ve kontrollü savunma testi amacıyla kullanılmaktadır.
