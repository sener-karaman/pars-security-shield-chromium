# PARS Security Shield

> Güçlü gizlilik koruması, reklam engelleyici, dosya tarama motoru ve yerel güvenlik ajanı.
> Chrome MV3 uzantısı + Python yerel ajan — tamamı ücretsiz kaynaklarla.

[![Version](https://img.shields.io/badge/version-5.3.3-blue)](https://github.com/sener-karaman/pars-security-shield)
[![Rules](https://img.shields.io/badge/filters-116K%2B-green)](https://github.com/sener-karaman/pars-security-shield/tree/main/rules)
[![Manifest](https://img.shields.io/badge/manifest-v3-purple)](https://developer.chrome.com/docs/extensions/mv3/)
[![Browsers](https://img.shields.io/badge/browsers-Chrome%20%7C%20Edge%20%7C%20Brave%20%7C%20Opera%20%7C%20Vivaldi%20%7C%20Firefox-informational)](#-tarayıcı-desteği)

Bu sürüm, geliştirme sürecinde bildirilen **tüm sorunları** çözer ve **tüm özellik taleplerini** içerir.

---

## ✅ Çözülen Sorunlar

| Sorun | Çözüm |
|---|---|
| YouTube arama kırılıyordu | `content.js` / `cosmetic.js` içine güvenilir site listesi eklendi — YouTube, Google, Bing, Wikipedia vb. hiç dokunulmuyor |
| Logo görünmüyordu | İkonlar `icons/` altında 16/48/128px, popup ve options'ta doğru yoldan referanslanıyor |
| Toggle'lar çalışmıyordu | Her toggle artık `chrome.declarativeNetRequest.updateEnabledRulesets` ile gerçek ruleset açıp kapatıyor |
| Google/Microsoft login bozuluyordu | `identity.json` **main_frame'i asla bloklamaz** — sadece 3. taraf sitelerin `sub_frame` (iframe) embed girişimini engeller |
| RAM/CPU sürekli artıyordu | `background.js`: debounced stat batching (150ms), throttled badge (800ms), bounded `tabStats` Map (max 50 sekme). `cosmetic.js`: MutationObserver 250ms throttle |
| JSON `rules.json` parse hatası | Tüm dosyalarda yorum satırları temizlendi, JSON.parse ile doğrulandı |

---

## 📁 Proje Yapısı

```
pars-security-shield/
├── background.js          # Service Worker — performans optimize edilmiş merkezi kontrol
├── manifest.json           # Manifest v3
├── .gitignore
├── README.md
│
├── _locales/
│   ├── tr/messages.json
│   └── en/messages.json
│
├── content/
│   ├── content.js          # Phishing + popup blocker + clickjacking (trusted-site listeli)
│   ├── cosmetic-engine.js  # uBlock tarzı token tabanlı kozmetik filtre (EasyList/Türkçe)
│   └── email-scanner.js    # Gmail/Outlook link tarayıcı
│
├── filters/                 # Derlenmiş kozmetik veriler + eski mega listeler
│   ├── cosmetic-easylist.json / cosmetic-turkish.json / …
│   ├── lists-meta.json          # liste sürümleri, lisanslar, sayılar
│   ├── megalist_ads.json        # 434 kural
│   └── megalist_trackers.json   # 362 kural
│
├── icons/
│   ├── icon16.png / icon48.png / icon128.png
│
├── pages/
│   ├── options.html         # Tam ayarlar paneli
│   ├── options.js
│   └── blocked.html         # Engelleme bilgi sayfası
│
├── popup/
│   ├── popup.html           # Anlık sekme istatistiği + toggle paneli
│   └── popup.js
│
├── tools/
│   └── build-filters.py     # ABP/AdGuard listelerini DNR kurallarına derler
│
└── rules/
    ├── exceptions.json      # İzin verilenler (priority 100) — 19
    ├── ads.json              # 613
    ├── adult.json            # 300
    ├── annoyances.json       # 200 — Cookie banner/popup
    ├── betting.json          # 75 — bahis/kumar
    ├── identity.json         # 9 — 3. taraf auth embed (login'i bozmaz)
    ├── malware.json          # 99 — drainer + sahte banka (priority:20) + phishing kit
    ├── mining.json           # 209
    ├── privacy.json          # 200 — GPC/DNT/fingerprint
    ├── social.json           # 302 — IG, VK, Mail.ru, Pinterest, WhatsApp dahil
    ├── streaming.json        # 197 — Netflix/Spotify/Disney+ tracker (servis bozulmaz)
    ├── surveillance.json     # 33 — devlet gözetleme (RU/CN/İran/telecom)
    ├── trackers.json         # 604 — analytics + CNAME cloaking
    ├── hosting-abuse.json    # 80 — ücretsiz hosting kötüye kullanım
    ├── list-easylist.json    # EasyList (derlenmiş) — 3.724 kural / 51K+ alan adı
    ├── list-easyprivacy.json # EasyPrivacy (derlenmiş) — 9.030 kural / 47K+ alan adı
    ├── list-turkish.json     # AdGuard Türkçe (derlenmiş) — 1.418 kural
    ├── url-clean.json        # İzleme parametresi temizliği (DNR removeParams)
    ├── safesearch.json / yt-restrict.json  # Güvenli Arama (kapatılamaz)
    └── youtube-ads.json
```

**Toplam: 17.168 statik kural, 23 ruleset** — `requestDomains` gruplamasıyla **116.000+ ağ filtresi** (Chrome'un 30.000 garantili statik kural sınırının altında). Ek olarak **40.000+ kozmetik gizleme kuralı**.

---

## 🛡️ Öne Çıkan Özellikler

- **🎣 Phishing Koruması** — Sahte login sayfaları, güvenilir sitelerde devre dışı
- **📧 E-posta Tarama** — Gmail/Outlook link risk analizi, otomatik engelleme veya onay isteme
- **🎰 Bahis/Kumar Engeli** — 75+ domain
- **🪪 Kimlik Embed Koruması** — Sadece 3. taraf embed engellenir, **doğrudan login her zaman çalışır**
- **☠️ Kritik Tehdit Engeli** — Kripto cüzdan drainer'ları + sahte banka sayfaları `priority:20` ile
- **🔞 Adult İçerik Engeli** — 300 kural
- **🏛️ Gözetleme Engeli** — Rusya, Çin, İran kaynaklı izleme scriptleri
- **📊 Reklam + Tracker** — 1.400+ kural, CNAME cloaking dahil
- **📱 Sosyal Tracker** — Instagram, VK, Mail.ru, Pinterest, WhatsApp
- **📺 Streaming Tracker** — Netflix, Spotify, Disney+ (servisler bozulmadan)
- **📍 Anlık Sekme İstatistiği** — Popup açılır açılmaz o an bulunulan sayfada kaç tehdit engellendiğini gösterir

---

## 🌐 Tarayıcı Desteği

| Tarayıcı | Paket | Durum |
|---|---|---|
| Chrome, Chromium, Edge, Brave, Opera, Vivaldi | `pars-security-shield-chromium-*.zip` (depo kökü) | Tam |
| Firefox, LibreWolf, Waterfox (140+) | `pars-security-shield-firefox-*.zip` (`dist/firefox`) | Tam — aşağıdaki farklarla |
| Firefox for Android (142+) | aynı Firefox paketi | Çalışır, arayüz telefon için ayrıca uyarlanmadı |
| Safari | — | Kapsam dışı: Xcode ile dönüştürme ve Apple geliştirici imzası gerekir (macOS) |

Her iki paket de tek kaynaktan üretilir: `python3 tools/build-all.py`.
Firefox derlemesi `tools/build-firefox.py` ile türetilir (elle düzenlenmez).

**Firefox'taki farklar ve nedenleri**

| Konu | Chromium | Firefox | Nasıl çözüldü |
|---|---|---|---|
| Arka plan | service worker | service worker yok, event page var | `importScripts` kaldırılıp betikler `background.scripts` dizisine alınır |
| API biçimi | `chrome.*` hem callback hem Promise | `chrome.*` yalnız callback, `browser.*` yalnız Promise | `compat/browser-shim.js` ikisini de destekleyen tek bir `chrome` sunar |
| Açık ruleset sınırı | pratikte yüksek | **en fazla 20** | Küçük listeler ana listelere katılır (kural sayısı birebir korunur: 17.992) |
| Engellenen istek sayımı | `onRuleMatchedDebug` | yok | `webRequest.onErrorOccurred` ile "Filtre" kovasında sayılır (kategori kırılımı daha kaba) |
| Bildirim düğmeleri | var | yok | Shim desteklenmeyen alanları ayıklar, uyarı düğmesiz gösterilir |
| Eklenti kaldırma | `management.uninstall` | yok | Eklenti devre dışı bırakılır, kullanıcı yönlendirilir |
| Site erişimi | kurulumda verilir | **kullanıcı onayı ister** | Panelde "Tüm sitelerde çalışmasına izin ver" düğmesi |
| İmzasız kurulum | geliştirici modu | Release/Beta'da yok | AMO'ya "unlisted" yükleyip ücretsiz imzalatmak veya Developer Edition/ESR |

Firefox'ta site erişimi onaylanmazsa **engelleme çalışmaya devam eder**; ancak güvenli arama
yönlendirmesi, URL temizliği, GPC/DNT başlıkları, kozmetik filtre ve pano koruması çalışmaz.

---

## 🚀 Kurulum

```bash
git clone https://github.com/sener-karaman/pars-security-shield.git
cd pars-security-shield
python3 tools/build-all.py          # dist/ altında iki paket üretir
```

**Chromium ailesi** (Chrome, Edge, Brave, Opera, Vivaldi)
1. `chrome://extensions` (Edge'de `edge://extensions`) → **Geliştirici modu** aç
2. **"Paketlenmemiş uzantı yükle"** → klonlanan klasörü seç

**Firefox**
1. `about:debugging#/runtime/this-firefox` → **Geçici Eklenti Yükle** → `dist/firefox/manifest.json`
   (kalıcı kurulum için `dist/firefox/FIREFOX.txt` içindeki imzalama yollarına bakın)
2. Eklenti düğmesi → PARS → dişli → **"Her zaman tüm sitelerde çalışsın"**
   (veya Dosya Tarayıcı panelindeki *Site erişimi ver* düğmesi)

**Yerel ajan** (her iki tarayıcı ailesi için aynı ajan)
```bash
python3 agent/pars_agent.py install <chromium-eklenti-kimliği> --firefox pars-security-shield@sener-karaman
```

---

## ⚡ Performans Notları

`background.js` üç katmanlı optimizasyon kullanır:
1. **Debounced stat writes** — İstatistikler 150ms biriktirilip tek `storage.set` ile yazılır (yüzlerce ayrı yazma yerine)
2. **Throttled badge updates** — Badge en fazla 800ms'de bir güncellenir
3. **Bounded tab memory** — `tabStats` en fazla 50 sekme tutar, dolunca en eski silinir (LRU)

`cosmetic-engine.js` filtre verisini sayfaya **hiç yüklemez**: sayfadaki id/class token'larını toplayıp arka plana yollar, yalnız eşleşen seçiciler `insertCSS` ile eklenir (uBlock'un generic cosmetic yöntemi). MutationObserver yalnız `childList` izler ve 150ms'de bir toplu çalışır. Kozmetik veritabanı servis worker'da ~40ms'de yüklenir.

---

## 🧱 Mimari

```
Tarayıcı katmanı (eklenti)            Sistem katmanı (yerel ajan)
├── declarativeNetRequest             ├── klasör izleme + karantina
│   116K+ ağ filtresi                 ├── fidye tuzağı (canary)
├── kozmetik motor (40K kural)        ├── kalıcılık (autostart) denetimi
├── dosya tarama motoru (scanner/)    ├── süreç denetimi
│   hash + imza + statik analiz       ├── YARA / ClamAV / Defender
├── pano koruması (ClickFix)          └── SQLite günlük + HTML rapor
└── eklenti hijyeni                        ▲
          │                                │
          └──────── native messaging ──────┘
                 (rules/sig-*.json ortak)
```

---

## 📄 Lisans

MIT License · [sener-karaman](https://github.com/sener-karaman) — eklentinin kendi kodu.

Derlenmiş üçüncü taraf filtre listeleri kendi lisanslarıyla dağıtılır:

| Liste | Kaynak | Lisans |
|---|---|---|
| EasyList, EasyPrivacy | https://easylist.to | GPLv3 / CC BY-SA 3.0 (çift lisans) |
| AdGuard Turkish filter | https://github.com/AdguardTeam/AdguardFilters | GPLv3 |

`rules/list-*.json` ve `filters/cosmetic-*.json` dosyaları bu listelerden türetilmiştir; sürüm bilgisi `filters/lists-meta.json` içindedir.

---

## 📜 Sürüm Geçmişi

### 5.3.3 — Ajanı kaldırma komutu

`python3 agent/pars_agent.py uninstall` eklendi. Kaldırdıkları: çalışan ajan
süreçleri, tüm tarayıcı köprüleri (Chromium ailesi + Firefox ailesi, Windows'ta
kayıt defteri anahtarları), oturum açılışındaki zamanlanmış görev / systemd
birimi, `pars-agent.bat` ve host manifestleri, kullanıcı klasörlerindeki fidye
tuzağı dosyaları. Karantina, olay günlüğü ve ayarlar korunur; onları da silmek
için `uninstall --purge`.

### 5.3.2 — Windows'ta konsol penceresi sorunu

Tarama sırasında ekranda sürekli cmd pencereleri açılıyordu: ajan her dosya için
Windows Defender'ı (`MpCmdRun.exe`), süreç denetimi için PowerShell'i, kalıcılık
denetimi için `schtasks`'i dış program olarak çağırıyor ve Windows bunların her
birine bir konsol penceresi açıyordu.

- Tüm dış çağrılar `pars/proc.py` üzerinden geçiyor: Windows'ta `CREATE_NO_WINDOW`
  + `SW_HIDE` ile pencere hiç oluşmuyor.
- Oturum açılışındaki zamanlanmış görev artık `.bat` yerine doğrudan `pythonw.exe`
  çalıştırıyor — açılışta ekranda kalan konsol penceresi de kalktı. (Bu düzeltmenin
  geçerli olması için `install` komutunu bir kez daha çalıştırın.)
- **Hız:** Defender artık her dosyada değil, yalnız ikili/taşıyıcı dosyalarda
  (exe, dll, ofis belgesi, arşiv, kısayol) ya da kendi analizimiz şüpheli bir şey
  bulduğunda çağrılıyor. Metin ve belge yığınlarında tarama belirgin biçimde
  hızlandı, süreç sayısı düştü.
- Testlere kalıcı denetim eklendi: ajan kodunda doğrudan `subprocess` çağrısı
  kalırsa test düşer.

### 5.3.1 — Kopya siteler, canlı liste ve tek tıkla engelleme

Kullanıcı bildirimi: engellenen bir sitenin başka uzantılı kopyası (`xhit.com` →
`xhit.blog`) açılıyordu. Bu alan adı hiçbir kamu listesinde yok; çözüm üç katmanlı:

- **Liste 69.327 → 156.285 alan adı.** HaGeZi NSFW listesi (GPL-3.0, günde birkaç
  kez güncellenir) eklendi.
- **Marka katmanı (4.669 marka):** listede en az üç farklı uzantıyla geçen —ya da
  iki uzantıyla geçip adında yetişkin sözcüğü taşıyan— markalar **tüm uzantılarda**
  engelleniyor (`||marka^`). Böylece `marka.com` kapandığında `marka.blog` de kapalı.
  Meşru markalar (reddit, yandex, 4chan, imgur…) için açık izin listesi var.
- **Kendini güncelleyen canlı liste:** HaGeZi NSFW artık 6 saatte bir indirilip
  dinamik kurallara dönüştürülüyor; yeni açılan kopya siteler paket güncellemesi
  beklemeden engelleniyor. Yetişkin engeli kapatılınca bu kurallar da kalkıyor.
- **Tek tıkla engelleme:** popup'a "🚫 Bu Siteyi Engelle" düğmesi eklendi — uzun
  kuyruktaki siteyi anında özel kara listeye alır ve sekmeyi yeniler.
- **Düzeltme:** özel kara liste kuralları `resourceTypes` taşımadığı için ana sayfa
  gezinmelerini engellemiyordu; "engelle" dediğiniz site yine açılıyordu.
- **Düzeltme:** marka kuralları anahtar kelime kurallarıyla aynı kimlik aralığını
  kullandığı için eklenti hiç yüklenmiyordu. Derleyiciye kimlik çakışması ve
  ASCII denetimi eklendi.

### 5.3.0 — Yetişkin içerik: gerçek liste + zorunlu güvenli adresler

Güvenli arama parametreleri görsel sekmesinde sonuçları süzüyor ama sonuçtan siteye
gidilince iş bitiyordu: yetişkin listesinde yalnız **300** alan adı vardı.

- **Yetişkin alan adı listesi 300 → 69.327.** `tools/build-adult.py` ücretsiz açık
  kaynak listeleri (Sinfonietta/hostfiles · MIT, chadmayfield top-1m · GPL-3.0)
  derliyor; `--full` ile blocklistproject (≈950 bin) de eklenebiliyor.
  Engelleme ana sayfa, iframe, görsel, video ve script isteklerini kapsıyor.
- **Anahtar kelime katmanı:** listede olmayan siteler için ana makine adında
  etiket başında geçen 34 sözcük (porn, xxx, sikis, hentai, escort…) regex ile
  engelleniyor. "popcorn", "sussex", "essex", "xxxtentacion" gibi yanlış pozitifler
  test altında. Ayrı anahtarla kapatılabiliyor.
- **Zorunlu güvenli adresler (Katı seviyede):** Google, Bing, DuckDuckGo ve Ecosia
  aramaları satıcının kendi zorunlu filtre adresine yönlendiriliyor
  (`forcesafesearch.google.com`, `strict.bing.com`, `safe.duckduckgo.com`,
  `strict-safe-search.ecosia.org`). Böylece motor parametreyi yok saysa bile
  görsel/video sonuçları sunucu tarafında süzülüyor. Yalnız arama yolları
  yönlendirilir — hesap/oturum adresleri etkilenmez. Bedeli: arama sayfasında
  oturum kapalı görünür, bu yüzden ayrı anahtarla (varsayılan açık) kapatılabiliyor.
- Firefox derlemesinde yeni katmanlar 20 ruleset sınırına sığsın diye `rs_adult`
  ve `rs_safesearch` içine katılıyor (ayrı anahtarları Firefox'ta yoktur).
- Yeni testler: `tools/tests/adult-e2e.py` (13), `firefox-load.mjs` (11).

### 5.2.1 — Yanlış pozitif ve Python 3.13 düzeltmeleri

- **Ajan kendi dosyalarını tehdit sanmıyordu artık sanmıyor.** Eklenti klasörü
  İndirilenler altında duruyorsa izleyici PARS'ın kendi imza kurallarını ve ajan
  kaynak kodunu tarıyordu; bunlar tanım gereği kötücül desen içerdiği için
  "kötücül" çıkıyordu. Artık ajanın kendi klasörü, üst klasörü ve `~/.pars-shield`
  taramadan muaf; `config.json` içindeki `exclude_paths` ile kendi klasörlerinizi
  de ekleyebilirsiniz.
- **EICAR imzası kural dosyalarında ikiye bölündü.** Tam dizgeyi taşıyan bir kural
  dosyası hem PARS hem de başka antivirüsler tarafından "virüs" sanılıyordu.
  Tespit aynen çalışıyor.
- **Her iki motor da kendi imza dosyasını tanıyor:** içerik PARS'ınkiyle birebir
  aynıysa (SHA-256) taranmadan temiz geçiyor.
- **Otomatik karantina politikası sıkılaştı:** dosya yalnız hash/YARA/ClamAV/Defender
  veya imza eşleşmesi varsa kaldırılıyor. Yalnız sezgisel bulgulu betikler
  (yöneticinin kendi PowerShell/bash betikleri gibi) uyarı üretir ama silinmez.
- **Fidye tuzağı "kurulu değil" sorunu:** kullanıcı klasörleri sabit İngilizce
  adlarla aranıyordu. Artık Windows'ta kayıt defterindeki gerçek klasör yolları
  (Belgeler/Masaüstü/Resimler), OneDrive'a taşınmış kopyalar ve Linux'ta
  `xdg-user-dir` kullanılıyor. Durum çıktısı "0/0 kurulu" yerine kaç klasörde
  kurulu olduğunu ve bulunamadıysa nedenini yazıyor.
- **Python 3.13 hatası giderildi:** izleyici sınıfı `threading.Thread`'in 3.13'te
  eklenen `_handle` / `_stop` üyeleriyle çakışıyor ve klasör izleme sessizce
  çöküyordu (`'_thread._ThreadHandle' object is not callable`).
- `quarantine restore-all` komutu eklendi; yanlışlıkla karantinaya alınan dosyalar
  tek komutla geri yüklenebiliyor.
- `tools/tests/agent-selftest.py` (14 doğrulama) eklendi.

### 5.2.0 — Güvenli arama: görsel ve video sekmeleri

Önceki sürümde zorlama yalnız web sonuçlarında çalışıyordu; görsel/video sekmeleri
farklı adreslerden (ör. `yandex.com/images/search`, `images.search.yahoo.com`,
`ecosia.org/images`) ve sayfa içi isteklerden beslendiği için kapsam dışındaydı.

- **Görsel ve video uçları eklendi:** Google (`/imghp`, `/videohp`, `images.google.com`),
  Bing (`/images/search`, `/videos/search`), Yahoo (`images.search.yahoo.com`,
  `video.search.yahoo.com`), Yandex (`/images/search`, `/video/search`),
  Ecosia (`/images`, `/videos`), Brave (`/images`, `/videos`), Mojeek, Qwant, Startpage.
- **Sayfa içi (XHR) istekler de kapsanıyor:** sonsuz kaydırmada gelen sonuçlar artık
  filtresiz dönmüyor — Bing `images/async`, DuckDuckGo `i.js`/`v.js`, Qwant API,
  Brave görsel API ve Google'ın sekme değiştirme istekleri. Bu kurallar yalnız **GET**
  isteklerine uygulanır; POST/preflight istekleri bozulmaz.
- **Dailymotion** eklendi (`family_filter=true`).
- Kural sayısı 31 → 72 (Katı) ve 31 → 72 (Orta); toplam statik kural 18.099.
- Her motorun hangi kaynak türlerinde (main_frame/sub_frame/xhr) uygulandığı
  `filters/safesearch-meta.json` içinde kayıtlı.
- `tools/tests/` altına kalıcı test betikleri eklendi: `safesearch-e2e.py` (39 doğrulama)
  ve `smoke.py` (9 doğrulama).

YouTube Katı seviyede `YouTube-Restrict: Strict` başlığıyla kısıtlanmaya devam ediyor;
Orta seviyede gönderilmiyor, çünkü Kısıtlı Mod yorumları da gizliyor.

### 5.1.0 — Tüm tarayıcılar + tüm arama motorları

**1) Firefox desteği** (LibreWolf/Waterfox dahil, Firefox for Android 142+):
- `tools/build-firefox.py` tek kaynaktan Gecko derlemesi üretir; `tools/build-all.py` iki paketi birden çıkarır.
- `compat/browser-shim.js`: Firefox'ta `chrome.*` yalnız callback, `browser.*` yalnız Promise döndürür — shim ikisini birden destekleyen tek bir `chrome` sunar, `runtime.lastError` eşdeğerini üretir, desteklenmeyen bildirim alanlarını ayıklar.
- Service worker yerine event page; `importScripts` kaldırılıp betikler `background.scripts` listesine alınır.
- Firefox'un **20 açık ruleset** sınırı: küçük listeler ana listelere katılır, kural sayısı birebir korunur.
- `onRuleMatchedDebug` yok → engellenen istekler `webRequest.onErrorOccurred` üzerinden "Filtre" kovasında sayılır.
- `management.uninstall` yok → eklenti devre dışı bırakılır ve kullanıcı yönlendirilir.
- Firefox MV3'te site erişimi kurulumla verilmediği için panele **"Tüm sitelerde çalışmasına izin ver"** düğmesi eklendi.
- Yerel ajan artık Firefox köprüsünü de kuruyor (`allowed_extensions` + gecko kimliği, `~/.mozilla/native-messaging-hosts`, Windows'ta `HKCU\Software\Mozilla\NativeMessagingHosts`); Opera, Vivaldi, Chromium-snap ve Flatpak yolları da eklendi.
- Mozilla'nın `addons-linter` doğrulayıcısı: **0 hata**.

**2) Güvenli Arama 11 motora çıktı** (`tools/build-safesearch.py` ile tek tablodan üretiliyor):
- Google (`safe=active` + `ssui=on`, Chromium'un kullandığı ikili), Bing (`adlt`), DuckDuckGo (`kp`, html/lite uçları için `p`), Yahoo (`vm=r`), Mojeek (`safe=1`), Ecosia, Qwant, Brave Search, Yandex.
- **Katı/Orta artık motor seviyesinde ayrışıyor**: Orta kademede Bing `adlt=moderate`, DuckDuckGo `kp=-1`, Qwant/Ecosia `1`, Brave `moderate` uygulanır. Google'da orta kademe yoktur (artık açık/kapalı), bu yüzden her iki seviyede de açık kalır.
- **Startpage'in URL parametresi yok** (Startpage desteğinin kendi yanıtı) → `safe.startpage.com` adresine yönlendirme ile çözüldü. Sertifika/erişim sorunu çıkarsa diye bu katman ayrı anahtarla kapatılabilir; güvenli aramanın kendisi yine kapatılamaz.
- Hiçbir zorlama yolu belgelenmemiş motorlar (Perplexity, Naver, Baidu, Ask, Lycos, Dogpile, Petal, Pinterest) `filters/safesearch-meta.json` içinde gerekçesiyle listelendi; istenirse özel kara listeyle engellenebilir.
- Güven düzeyi her motor için kayıtlı: "yüksek" (resmi belge/Chromium kaynağı) ve "en iyi çaba" (eski ya da yalnız API belgesinde geçen parametre — yanlışsa motor yok sayar, zarar vermez).

**Test:** 137 doğrulama geçti — ağ/kozmetik 25, antivirüs katmanı 17, yerel ajan 18, güvenli arama 27, tarama motoru 22, uyumluluk katmanı 11, Firefox yüklenme simülasyonu 17.

### 5.0.0 — Antivirüs katmanı

**1) Eklentinin içinde gerçek dosya tarama motoru** (`scanner/`, saf JS, tamamı yerel):
- Tür tespiti + çözümleyiciler: PE (başlık, bölüm entropisi, import tablosu, paketleyici izi, Authenticode, overlay, .NET), OOXML (VBA/XLM makro, DDE, uzak şablon enjeksiyonu, gömülü çalıştırılabilir), OLE/RTF (Equation Editor istismarı, gömülü PE), PDF (/JS, /OpenAction, /Launch, hex gizleme), LNK (hedef + argüman çözümlemesi), ZIP (şifreli arşiv, çift uzantı, RTLO, **arşiv içi iç içe tarama**), ISO/IMG (MOTW kaçamağı), ELF, script gizleme ve LOLBin kalıpları.
- **65 imza kuralı** (`rules/sig-static.json`) + **50 komut deseni** (`rules/sig-script.json`) — kod değişmeden kural eklenebilir, aynı dosyaları yerel ajan da okur.
- **46 bin kötücül dosya hash'i** paketle gelir (`filters/hash-*.txt`), 12 saatte bir kendini günceller. İsteğe bağlı VirusTotal: kullanıcının kendi ücretsiz anahtarı, yalnız hash sorgusu — dosya hiçbir yere gönderilmez.
- Her indirmede otomatik tarama: "kötücül" kararında dosya diskten silinir, "şüpheli"de uyarı çıkar ve karar kullanıcıya bırakılır.
- **Yeni panel:** `pages/scanner.html` — sürükle-bırak elle tarama, bağlantı tarama, imza veritabanı yönetimi, tarama geçmişi.

**2) ClickFix / sahte CAPTCHA pano koruması** (`content/clipboard-hook.js`): sayfanın panoya gizli PowerShell yüklemesi engellenir, kullanıcıya uyarı şeridi gösterilir. Normal komut kopyalama (ör. `git clone`) etkilenmez.

**3) Eklenti hijyeni:** kurulu diğer eklentilerin izinleri puanlanır, mağaza dışı/geliştirici kurulumları ve yeni kurulanlar uyarı verir.

**4) Yerel ajan** (`agent/`, Python, bağımlılıksız) — eklentiyle native messaging üzerinden konuşur:
- Klasör izleme (İndirilenler/Masaüstü/Belgeler/Temp/Başlangıç), karantina (tersinir, SHA-256 doğrulamalı geri yükleme)
- **Fidye yazılımı tuzağı** (canary) + tetiklenince şüpheli süreci durdurma
- **Kalıcılık denetimi**: Windows Run/Winlogon/IFEO/Startup/görev/servis/WMI, Linux systemd/cron/autostart/shell rc/LD_PRELOAD/authorized_keys — temel çizgi alır, sonradan eklenen girdileri işaretler
- Şüpheli süreç denetimi, SQLite olay günlüğü, HTML rapor
- Kuruluysa **YARA, ClamAV ve Windows Defender** motor olarak kullanılır (Defender `MpCmdRun` ile; iki gerçek zamanlı tarayıcı çakışması olmadan)
- Ayrıntı ve sınırlar: `agent/README.md`

**Test:** Chromium'da uçtan uca 35 senaryo + motor birim testinde 22 senaryo geçti (dosya tarama, karantina/geri yükleme, kalıcılık, tuzak, pano koruması, ajan köprüsü).

### 4.4.0
- **Hazır filtre listeleri:** EasyList, EasyPrivacy ve AdGuard Türkçe filtresi MV3 DNR kurallarına derlendi — 116.000+ ağ filtresi. Her liste popup/ayarlardan ayrı ayrı açılıp kapatılabilir.
- **Yeni kozmetik motor (uBlock tarzı):** 40.000+ gizleme kuralı; siteye özel kurallar yalnız kendi sitesinde, genel kurallar yalnız sayfada eşleşen id/class varsa uygulanır. Eski `cosmetic.js`'in geniş `[class*="ad-"]` seçicileri kaldırıldı (YouTube vb. yanlış pozitifleri bitti).
- **URL temizliği ağ katmanına taşındı** (`rules/url-clean.json`, `removeParams`): sayfa ikinci kez yüklenmiyor. Siteleri bozabilen genel parametreler (`ref`, `affiliate`, `click_id`, `transaction_id`, …) listeden çıkarıldı.
- **Düzeltme:** Beyaz liste (whitelist) artık gerçekten uygulanıyor — ağ engeli ve kozmetik gizleme o sitede tamamen kapanır.
- **İstatistikler** artık kuralın geldiği ruleset'e göre sınıflanıyor (daha doğru reklam/izleyici ayrımı; istisna/izin kuralları sayılmıyor).
- `tools/build-filters.py`: listeleri yeniden derlemek için —
  `python3 tools/build-filters.py --download` (veya indirilmiş dosyalar için `--lists <klasör>`).
- Chromium'da uçtan uca test: 25/25 senaryo geçti (ağ engeli, kozmetik, Güvenli Arama Katı/Orta, GitHub istisnası, whitelist, liste kapatma, istatistik).

### 4.3.0
- **Güvenli Arama 2 kademe, kapatılamaz.** Varsayılan **Katı** (Google/Bing/DDG + YouTube Kısıtlı Mod). **Orta**: yalnız arama motorları — YouTube yorumları açık. Popup'taki 🔒/🔍 simgesiyle tek tıkla geçiş.
- Güvenli Arama kuralları öncelik 300 → site duraklatma ve istisnalar tarafından atlanamaz.
- **Düzeltme:** Eklenti yenilendiğinde/güncellendiğinde ayarlar, istatistikler ve whitelist artık **sıfırlanmıyor** (yalnız ilk kurulumda varsayılan yüklenir).
- **Düzeltme:** Güvenli Arama yönlendirmeleri artık "Adult" istatistiğini şişirmiyor.
- YouTube: arkaplandaki sekmede reklam taraması durur (CPU/pil tasarrufu).
- Kurumsal politika (managed storage) modülü kaldırıldı — kişisel kullanım.
- Sürüm bilgisi popup ve ayarlarda artık doğrudan manifest'ten okunuyor.

### 4.2.x
- GitHub engeli düzeltildi: tehdit feed'leri paylaşımlı barındırma platformlarında (GitHub, Pages, Netlify…) yalnız ilgili URL'yi engeller.
- YouTube duraklatma düzeltildi: reklam atlama artık `play()`/`seek` kullanmıyor.
- Adult engelleme sayfa + görsel seviyesinde çalışıyor (`main_frame` dahil).
- İndirme uyarısı: güvenilir kaynak listesi, tekrar bastırma ve hız sınırı.
