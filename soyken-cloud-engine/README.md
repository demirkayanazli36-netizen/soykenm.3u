# SOYKEN AUTO REFRESH 2.0 — M3U Bulucu Cloud Engine

**M3U Bulucu** Android uygulamasından tamamen bağımsız, Python 3.12 + Playwright Chromium + HTTPX tabanlı bulut M3U/HLS doğrulama ve yapı-koruyucu güncelleme motorudur. Telefon kapalıyken GitHub Actions Ubuntu ortamında zamanlanmış görevlerle çalışacak şekilde tasarlanmıştır.

---

## 1. Mimari ve Dosya Yapısı

```text
soyken-cloud-engine/
├── __init__.py
├── url_validator.py          # Şema doğrulama, alan adı izin listesi ve SSRF/DNS koruması
├── manifest_inspector.py     # HTTPX manifest çözümleyici, ses+görüntü sınıflandırıcı, segment oynatılabilirlik testi
├── browser_engine.py         # Playwright Chromium headless akış yakalayıcı + SSRF route koruması
├── episode_matcher.py        # Türkçe uyumlu dizi adı, sezon ve bölüm kesin eşleştirme motoru
├── playlist_updater.py       # Yapı-koruyucu M3U ayrıştırıcı, mükerrer koruması, ön-doğrulama kapısı ve dry-run/atomik yazıcı
├── auto_refresh.py           # CLI orkestratör, JSON/Markdown değişiklik raporu ve yedekleme
├── sources.json              # JSON tabanlı izinli kaynak yapılandırması (yalnızca açık test kaynakları)
├── requirements.txt          # Python 3.12 bağımlılıkları (ücretli API yok)
├── soyken-auto-refresh.yml   # GitHub Actions iş akışı (3 saatlik cron, concurrency, contents: read, dry-run)
├── README.md
└── tests/
    ├── fixtures/
    │   └── sample_series.m3u # Yapı-koruyucu yerel test M3U dosyası
    ├── test_episode_matcher.py
    ├── test_manifest_inspector.py
    ├── test_playlist_updater.py
    ├── test_ssrf_and_validator.py
    └── test_auto_refresh_integration.py
```

---

## 2. Güvenlik ve Doğrulama İlkeleri

- **SSRF & DNS Koruması (`url_validator.py`):** Yalnızca `http://` ve `https://` şemaları kabul edilir; gömülü kimlik bilgileri (`user:pass@`), `localhost`, `*.local`, `*.internal`, RFC1918 özel ağlar, CGNAT (`100.64.0.0/10`), link-local / bulut metadata (`169.254.169.254`) ve IPv4-eşlemeli IPv6 (`::ffff:127.0.0.1`) adresleri başlangıçta ve her yönlendirme adımında engellenir.
- **Alan Adı İzin Listesi (`allowed_domains`):** Her kaynak için izin verilen alan adları zorunludur; liste dışına çıkan istekler ve yönlendirmeler reddedilir.
- **İki Kademeli Manifest & Oynatılabilirlik Doğrulaması (`manifest_inspector.py`):**
  1. **Manifest Erişilebilirliği:** `follow_redirects=False` (en fazla 4 güvenli adım), 8 sn zaman aşımı, 256 KB yanıt boyutu sınırı ve `#EXTM3U`/`#EXT-X-` doğrulaması.
  2. **Gerçek Medya Oynatılabilirliği:** Master manifestlerde en yüksek bit hızlı varyant listesi (+ varsa ayrı ses kanalı) ve ilk medya segmenti (`Range: bytes=0-65535`) sorgulanarak HTTP 200/206, 0-bayt olmayan ve HTML hata sayfası dönmeyen gerçek medya yükü doğrulanır.
- **Ses + Görüntü Birleşik Akış Filtresi:** Ayrı ses (`AUDIO_ONLY`), yalnızca görüntü (`VIDEO_ONLY`) ve altyazı (`SUBTITLE_ONLY`) alt oynatma listeleri hem URL kalıpları hem `#EXT-X-MEDIA` / segment uzantıları / `CODECS` incelemesiyle elenir.
- **Kesin Sezon & Bölüm Eşleştirme (`episode_matcher.py`):** Türkçe karakter normalize etme (`İ/ı/Ş/Ğ/Ü/Ö/Ç`), `S01E05`, `1x05`, `1. Sezon 5. Bölüm` kalıpları; yanlış sezon, yanlış bölüm veya belirsiz eşleşmelerde güncelleme kesinlikle engellenir.
- **Yapı-Koruyucu M3U Güncelleme (`playlist_updater.py`):** `#EXTM3U`, `x-tvg-url`, `#EXTINF` (`tvg-id`, `tvg-name`, `tvg-logo`, `group-title`), içerik sıralaması, `#EXTVLCOPT` ve `#KODIPROP` satırları bayt düzeyinde korunur. Yalnızca `publishing_allowed=true` ve doğrulanmış yeni URL satırı değiştirilir. Mükerrer kayıt oluşturulmaz, içerik silinmez.
- **Dry-Run & Salt-Okunur İlk Sürüm:** Varsayılan çalışma modu `--dry-run` şeklindedir. `soyken-auto-refresh.yml` yalnızca `permissions: contents: read` ile çalışır ve hiçbir GitHub dosyasına yazma yapmaz.

---

## 3. Kurulum Adımları (Linux / Ubuntu / Python 3.12)

```bash
cd soyken-cloud-engine
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m playwright install --with-deps chromium
```

### Testleri Çalıştırma

```bash
# pytest ile (önerilen)
pytest -v tests/

# veya standart kütüphane unittest ile (ek paket olmadan)
python3 -m unittest discover -s tests -v
```

### Dry-Run Çalıştırma Örneği

```bash
python auto_refresh.py \
  --playlist tests/fixtures/sample_series.m3u \
  --sources sources.json \
  --dry-run \
  --backup-dir ./out/backups \
  --report-dir ./out/reports
```

### GitHub Actions Kurulumu (Hazır Olduğunuzda)

1. `soyken-cloud-engine/` klasörünü hedef deponuza ekleyin.
2. `soyken-cloud-engine/soyken-auto-refresh.yml` dosyasını `.github/workflows/soyken-auto-refresh.yml` konumuna kopyalayın.
3. İlk aşamada `permissions: contents: read` ve `--dry-run` ayarını koruyarak **Actions** sekmesinden manuel (`workflow_dispatch`) çalıştırıp üretilen `change-report.md`, `change-report.json` ve `dryrun-preview.m3u` çıktılarını doğrulayın.

---

## 4. Mevcut Teknik Kısıtlar

1. **DRM / Şifreli Akışlar:** Widevine/FairPlay/PlayReady DRM korumalı veya oturum çerezi/CAPTCHAsı gerektiren yayınlar headless tarayıcıda çözümlenemez ve kapsam dışıdır.
2. **Kısa Ömürlü Token / IP Kısıtlı Linkler:** İstek atan runner IP'sine veya birkaç dakikalık token süresine bağlı akış URL'leri, 3 saatlik zamanlama aralığında süresi dolmuş olabilir.
3. **GitHub Actions Cron Hassasiyeti:** GitHub Actions zamanlanmış görevleri (`0 */3 * * *`) yoğun saatlerde 5–20 dakika gecikmeyle başlayabilir.
4. **Sezon Numarası Eksik Başlıklar:** Bir M3U kaydında sezon bilgisi yoksa (`12. Bölüm`) ve kaynak sezon belirtiyorsa (`S02E12`), yanlış sezona yazmayı önlemek için eşleşme bilerek `AMBIGUOUS` olarak reddedilir.
5. **İlk Sürüm Salt-Okunur Kısıtı:** `soyken-auto-refresh.yml` kasıtlı olarak `contents: read` ve `--dry-run` ile sınırlandırılmıştır; canlı dosya güncellemesi için ayrı bir gözden geçirme ve yetki onayı gerekir.
