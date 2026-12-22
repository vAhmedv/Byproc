# Byproc

[![Release](https://img.shields.io/github/v/release/vAhmedv/Byproc?label=release&color=2563EB)](https://github.com/vAhmedv/Byproc/releases/latest)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6?logo=windows&logoColor=white)](#kurulum-hızlı-başlangıç)
[![Size](https://img.shields.io/badge/binary-~3.56%20MiB%20tek%20dosya-059669)](https://github.com/vAhmedv/Byproc/releases/latest)
[![Rust](https://img.shields.io/badge/rust-saf%20std%20%2B%20Win32-dea584?logo=rust&logoColor=white)](#mimari)
[![Tests](https://img.shields.io/badge/tests-124%20geçti-brightgreen)](#kaynaktan-derleme-ve-geliştirme)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Windows 10/11 (x64)** için sıfır şişkinlikli, açık kaynak, **yalnızca seçili uygulamalara dokunan** split-tunnel ve DPI-bypass aracı.

`.bat` dosyaları veya TTL parametreleriyle uğraşmadan, tek dosyalık **`Byproc.exe`**'yi açıp tek tıkla kurarsınız; **Auto-Tune** ISS'nize uygun profili saniyeler içinde otomatik bulur. Listede olmayan oyunlar ve yerel servisler **sıfır ek gecikmeyle** doğrudan çekirdekte yoluna devam eder.

---

<p align="center">
  <img src="docs/assets/byproc-ui.png" alt="Byproc v0.2.5 Yönetim Arayüzü" width="720">
</p>

## Hızlı Bakış: Arayüzde Ne Ne İşe Yarar?

| Bölüm | Açıklama |
|---|---|
| **Üst Durum Rozeti** | Sağ üstte canlı motor durumunu gösterir: **Yeşil** (`Çalışıyor • <profil>`), **Sarı** (`Duraklatıldı`), **Mavi** (`Auto-Tune çalışıyor`), **Gri** (`Hizmet kurulu değil / bağlı değil`). |
| **Bildirim Şeridi** | Yalnızca aksiyon gerektiğinde görünür: yeni sürüm hazır, eksik dosya, farklı imzalı WinDivert çakışması (`Çakışmayı Çöz`) veya kurulum tamamlandı mesajı. |
| **KPI Kartları** | **Değiştirilen Paket** (aktif kural sayısıyla), **DNS Durumu** (`Temiz` / `DoH Aktif` / `DoH Zorlu` / `Kapalı`), **QUIC / Hata** (engellenen QUIC Initial ve varsa gönderim hatası). |
| **Ana Eylem Çubuğu** | **Hizmet Olarak Kur / Güncelle / Başlat**, **Kaldır** (sıfır ayak izi), **Duraklat / Etkinleştir** (sürücüyü tamamen kapatır) ve **Auto-Tune Tara** (20 adaylı merdiven + çoklu hedef doğrulama). |
| **Auto-Tune İlerleme Çubuğu** | Tarama sırasında aktif adayı (`[adım/20]`), geçen süreyi (`ms`) ve kazanan profili canlı olarak gösterir. |
| **Korumalı Uygulamalar** | Her satırda uygulamanın durumu (yeşil/gri/kırmızı nokta), modu (`DPI`, `+alt`), eşleşme deseni ve canlı sayaçları (`pkt`, `quic`, `udp`) görünür. Çift tıklamak kuralı açıp kapatır. |
| **Kural Araç Çubuğu** | `Aç / Kapat`, **`+Alt`** (alt süreç kalıtımı), **`Tara`** (yalnızca seçili kural için Auto-Tune), **`+ Çalışan`** (çalışan uygulamalardan seç), **`.exe Seç`**, **`Hızlı Ekle ▾`** (Discord, Roblox, Steam, Brave, Chrome, Spotify, Telegram) ve **`Sil`**. |
| **Canlı Günlük / Tanılama** | Motorun yaptığı DNS/DPI/Auto-Tune adımlarını koyu konsolda canlı gösterir. **`Otomatik kaydır`**, **`Raporu Kopyala`** (tek tık destek raporu), **`Klasör`** (`%ProgramData%\Byproc`) ve **`Yenile`**. |
| **Sistem Tepsisi (İsteğe Bağlı)** | Varsayılan olarak kapalıdır. Kapalıyken pencereyi kapatsanız bile `ByprocService` arka planda sessizce çalışmaya devam eder ve arayüz **%0 CPU / 0 RAM** kullanır. |

---

## Kurulum (Hızlı Başlangıç)

> PowerShell betiği, `.bat` dosyası veya manuel DNS ayarı **gerekmez**.

1. **[Son Sürüm (Releases)](https://github.com/vAhmedv/Byproc/releases/latest)** sayfasından **`Byproc.exe`** (~3.56 MiB) dosyasını indirin.
2. `Byproc.exe`'yi çift tıklayıp açın ve **`Hizmet Olarak Kur`** düğmesine basın *(tek bir UAC/Yönetici onayı ister)*.
3. Byproc gerekli dosyaları `%ProgramFiles%\Byproc\` altına, varsayılan Discord kuralını `%ProgramData%\Byproc\config.toml` dosyasına yerleştirir, `ByprocService` hizmetini başlatır ve **Auto-Tune** ile ağınıza uygun profili otomatik bulur.
4. Kurulum tamamlanınca **indirdiğiniz `Byproc.exe` dosyasını silebilirsiniz**. Ayarlara tekrar ulaşmak istediğinizde `%ProgramFiles%\Byproc\Byproc.exe` dosyasını açabilirsiniz.

### Güncelleme
Yeni bir `Byproc.exe` indirip açtığınızda kurulu hizmet eskiyse üstte otomatik mavi bildirim görünür. Tek tıkla **`Hizmeti Güncelle`** düğmesine basmanız yeterlidir — kurallarınız korunur.

### Kaldırma (Sıfır Ayak İzi)
Arayüzdeki **`Kaldır`** düğmesine tıklayın. `ByprocService` ve `WinDivert` çekirdek sürücüsü tamamen durdurulup silinir (`sc.exe query WinDivert == 1060`). Kurallarınız isteğe bağlı olarak `%ProgramData%\Byproc\config.toml` içinde korunur.

---

## Neden Byproc?

| Özellik | Byproc | Klasik VPN | Sistem Genelinde DPI Aracı |
|---|---|---|---|
| **Sadece seçili uygulamalara müdahale** | Evet (`.exe` + alt süreç) | Genelde tüm sistem | Genelde tüm sistem / liste |
| **Oyunlara ek gecikme / anti-cheat riski** | **Yok** (kapalıyken sürücü yüklenmez) | Ping artışı | Sürücü sürekli yüklü kalabilir |
| **Windows DNS / Registry / `hosts` değişikliği** | **Hiçbirine dokunmaz** | Route/DNS değişir | Çoğunlukla DNS değiştirir |
| **Otomatik ISS profil bulma (Auto-Tune)** | **Evet** (20 aday + Smart TTL) | — | Manuel `.bat` denemesi |
| **Kendi kendine iyileşme (Auto-Heal)** | **Evet** (DNS & DPI izleme) | — | Hayır |
| **Tek dosya / kurulum boyutu** | **~3.56 MiB** (saf Rust + Win32) | 50–150+ MB | Birden çok dosya + `.bat` |

---

## Öne Çıkan Özellikler

- **Değişmez güvenlik ilkeleri:**
  - **Oyunlara sıfır dokunuş:** Kural listesinde olmayan uygulamaların paketleri kullanıcı alanına hiç yönlendirilmez.
  - **Sistem ayarları tertemiz:** Windows Registry proxy, ağ adaptörü DNS'i, `hosts` dosyası ve kalıcı route tablosu **asla** değiştirilmez.
  - **Çökme güvenliği (fail-safe):** Tüm WinDivert ve OS handle'ları RAII (`Drop`) ile korunur; ani kapanma veya çökme sonrasında internet asla bozuk kalmaz.
  - **Anti-cheat dostu:** Duraklatıldığında, kapatıldığında veya aktif kural yokken WinDivert handle'ları kapanır ve sürücü kaldırılır (`sc.exe query WinDivert == 1060`).
- **20 adaylı çoklu hedef Auto-Tune + Smart TTL kalibrasyonu:**
  - `tr-disorder-seqovl` (1. sırada), `tr-zapret-badseq`, `tr-fakeddisorder-ttl3`, `tr-padded-fake-517`, `tr-badts-ttl3`, `tr-badack-ttl3`, `md5sig`, `auto-ttl`, `multisplit`, `wrong-chksum` vb.
  - Kazanan profil `discord.com` (2/2 `ServerHello`), `gateway.discord.gg`, `cdn.discordapp.com` ve `updates.discord.com` üzerinde doğrulanır; hiçbiri geçmezse gözlemlenen `SYN-ACK` TTL mesafesine göre otomatik **Smart TTL** kalibrasyonu denenir.
  - Dönen zararsız sahte SNI havuzu (`www.google.com`, `www.microsoft.com`, `www.cloudflare.com`, `www.w3.org`) + her akışta yenilenen TLS `Random` baytları.
- **Kural bazlı bağımsız Auto-Tune:** Bir uygulamanın farklı bir engeli varsa listeden seçip **`Tara`** düğmesiyle yalnızca o kural için ayrı profil bulabilirsiniz.
- **Şeffaf DNS kurtarma (`AutoDoh`):**
  - `Auto` / `Off` / `ForceDoh` modları — sistem DNS ayarını değiştirmeden yalnızca zehirlenme algılandığında motor içi WinHTTP DoH (`1.1.1.1`, `9.9.9.9`, `8.8.8.8`, `1.0.0.1`, IPv6 yedekli) devreye girer.
  - `A`, `AAAA` ve `HTTPS` (`qtype=65`) sorgularını kapsar; boş `AAAA` (`NODATA`) yanıtlarını önbellekleyip zehirli ISS DNS'ine sızıntıyı önler.
  - Yerel/loopback DNS (`127.0.0.1:53`, `::1:53` — örn. `dnscrypt-proxy`, AdGuard) asla gasp edilmez.
- **Ses / WebRTC (`udp_fake`) Auto-Tune:** `stun.cloudflare.com:3478` üzerinde RFC 5389 STUN kontrolü yapılır; yalnızca gerekiyorsa seçili uygulamanın ses portlarında (`443`, `50000–50100`) ilk birkaç paket için devreye girer.
- **Çalışma zamanı Auto-Heal & ağ değişimi önbelleği:** Oturum ortasında DNS zehirlenmesi veya ardışık DPI probe hatası tespit edilirse otomatik kurtarma çalışır; `NotifyIpInterfaceChange` ile ağ değiştiğinde profil `network_profiles.toml`'dan anında yüklenir.
- **Tek tık sürücü çakışma çözücü:** Sistemde SplitWire / GoodbyeDPI'dan kalma farklı imzalı `WinDivert` varsa arayüz otomatik uyarır ve **`Çakışmayı Çöz`** düğmesiyle temizler.

> **Canlı doğrulama:** **Superonline** ve **Türk Telekom (TTNET)** üzerinde Discord yazışma, güncelleme (`updates.discord.com`) ve ses kanalı canlı olarak doğrulanmıştır.

---

## Sorun Giderme

- **Başka bir DPI aracıyla `WinDivert` çakışması (`os error 5`):** SplitWire veya GoodbyeDPI'ın eski `WinDivert64.sys` sürücüsü yüklü ise üst şeritteki **`Çakışmayı Çöz`** düğmesine tıklayın (CLI: `byproc-engine.exe --clean-driver-conflict`).
- **Windows SmartScreen / Defender uyarısı:** Byproc bireysel açık kaynak bir projedir ve ücretli EV kod imzalama sertifikasına sahip değildir; ayrıca paket filtresi için resmi `WinDivert` sürücüsünü içerir. Güvenlik doğrulaması için sürüm sayfasındaki **SHA-256** özetini kontrol edebilir veya tüm kaynak kodu inceleyip kendiniz derleyebilirsiniz.
- **ISS'nizde çalışmadıysa:** Arayüzdeki **`Raporu Kopyala`** düğmesine tıklayıp [ISS Günlük Raporu](.github/ISSUE_TEMPLATE/isp-report.md) şablonuyla issue açın — sürüm, tanı, aktif profil ve son motor günlüğü tek tıkla panoya kopyalanır.
- **Başka bir uygulama ekleme:** **`Hızlı Ekle ▾`** menüsünü kullanın, **`+ Çalışan`** ile açık olan uygulamayı seçin (`Enter` ekler, `Esc` kapatır) veya **`.exe Seç`** ile dosya gösterin. Yeni kurallar aktif Auto-Tune profilini otomatik miras alır.

---

## Mimari

```mermaid
flowchart LR
    Game["Oyun / Listede Olmayan Uygulama"] -->|"Doğrudan çekirdek yolu<br/>(0 dokunuş, 0 ms)"| Net["İnternet"]
    App["Seçili Uygulama<br/>(örn. Discord.exe + alt süreçler)"] -->|"FLOW + dar NETWORK filtresi"| Engine["byproc-engine.exe<br/>(ByprocService • Admin/SYSTEM)"]
    Engine -->|"DPI-bypass & opsiyonel DoH"| Net
    UI["Byproc.exe<br/>(Native Win32 • Standart Kullanıcı)"] <-->|"SDDL Named Pipe<br/>JSON-lines IPC v1.4"| Engine
```

| Crate | Sorumluluk | Yetki |
|---|---|---|
| `crates/core` (`byproc-core`) | TOML config şeması, saf `RuleMatcher`, JSON-lines IPC v1.4, saf Rust DPI ve DNS wire-format modülleri | Yok (OS/async bağımlılığı yok) |
| `crates/engine` (`byproc-engine`) | SCM hizmeti / `--console`, `WindowsProcessTracker`, dinamik `WinDivert 2.2.2-A`, 20 adaylı Auto-Tune + Smart TTL, WinHTTP DoH, `DiagLog` | Admin / LocalSystem |
| `crates/tray` (`Byproc.exe`) | Tek dosyalık, DPI-duyarlı, yeniden boyutlandırılabilir native Win32 yönetim penceresi + isteğe bağlı tray ikonu | Standart kullanıcı |

Ayrıntılı mimari kararlar: [ARCHITECTURE.md](ARCHITECTURE.md) · Geliştirme kuralları: [AGENTS.md](AGENTS.md)

---

## Kaynaktan Derleme ve Geliştirme

### Gereksinimler
- Windows 10/11 (x64)
- Rust (MSVC toolchain)
- Canlı yakalama için Yönetici yetkisi *(birim testleri yönetici yetkisi gerektirmez)*

```powershell
# 1. SHA256 doğrulamalı WinDivert 2.2.2-A ikililerini indir (git'e eklenmez)
.\scripts\fetch-windivert.ps1

# 2. Doğrulama kapısı (format + clippy + 124 test)
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 3. Tek dosyalık portable paket üret (çıktı: dist\Byproc.exe)
.\scripts\build-standalone.ps1

# 4. Release öncesi canlı smoke test (Yönetici kabuğunda)
.\scripts\smoke-test.ps1
```

### Geliştirici CLI Komutları

```powershell
.\target\release\byproc-engine.exe --dry-run --config config.example.toml
.\target\release\byproc-engine.exe --console --config config.example.toml --windivert-dir vendor\windivert
.\target\release\byproc-engine.exe --diag-capture --windivert-dir vendor\windivert
.\target\release\byproc-engine.exe --install-service
.\target\release\byproc-engine.exe --start-service
.\target\release\byproc-engine.exe --stop-service
.\target\release\byproc-engine.exe --uninstall-service
.\target\release\byproc-engine.exe --clean-driver-conflict
```

Yapılandırma örneği: [config.example.toml](config.example.toml) (`%APPDATA%\Byproc\config.toml` veya servis için `%ProgramData%\Byproc\config.toml`).

---

## Yol Haritası

- [x] **v0.1.0:** Süreç-bazlı DPI-bypass çekirdeği, Auto-Tune, Named Pipe IPC, SCM hizmeti.
- [x] **v0.2.0 – v0.2.1:** Sessiz `ByprocService`, tek dosyalık `Byproc.exe`, canlı ilerleme + `DiagLog`, çoklu hedef Auto-Tune, `NODATA`/`AAAA`/`HTTPS` DoH düzeltmesi.
- [x] **v0.2.2:** Çalışma zamanı **Auto-Heal**, tek tık **Hizmeti Güncelle**, `scripts/smoke-test.ps1`.
- [x] **v0.2.3 – v0.2.4:** Ses/WebRTC (`udp_fake`) Auto-Tune, **`Çakışmayı Çöz`**, hazır şablonlar ve kapsamlı kod denetimi düzeltmeleri.
- [x] **v0.2.5:** Yenilenmiş DPI-duyarlı native Win32 arayüz, 20 adaylı Auto-Tune + Smart TTL, dönen zararsız sahte SNI havuzu + TLS `Random`, `badack`/`wsize`/`hostcase`, kural bazlı Auto-Tune (`Tara`), IPv6 DoH yedekleri ve kapsamlı bug taraması düzeltmeleri.
- [x] **v0.2.6 (mevcut):** `Hizmeti Güncelle` / yeniden boyutlandırma sırasında kural düğmelerinin kesilmesini önleyen `WS_CLIPSIBLINGS` + kilit dışı yeniden boyama düzeltmesi ve açılış `hwnd_slot` yarış koşulu (`last_notified_version`) düzeltmesi.
- [ ] **Faz 4:** Uygulama bazında `SOCKS5` / `HTTP Proxy` / `WireGuard` akış yönlendirme (DPI ile aşılamayan IP engelleri için).

---

## English Summary

**Byproc** is a lightweight (~3.56 MiB single-file), open-source, **per-process** split-tunnel and DPI-bypass utility for Windows 10/11 (x64), written in pure Rust (`std` + minimal `windows-sys`).

- **Zero touch for unlisted apps & games:** only selected `.exe` processes (and optional children) are intercepted.
- **No system network changes:** never edits Windows proxy registry, adapter DNS, `hosts`, or permanent routes.
- **Automatic ISP tuning:** 20-candidate ladder with multi-target confirmation, Smart TTL calibration, transparent WinHTTP DoH recovery, optional UDP/STUN `udp_fake`, and runtime Auto-Heal.
- **Anti-cheat friendly:** pauses/uninstalls cleanly with `sc.exe query WinDivert == 1060`.
- **Quick start:** download `Byproc.exe` from [Releases](https://github.com/vAhmedv/Byproc/releases/latest) → click **Hizmet Olarak Kur** → Auto-Tune configures everything → close/delete the downloaded exe anytime.

---

## Lisans

Byproc **MIT** lisansı ile dağıtılır — ayrıntılar için [LICENSE](LICENSE).

[WinDivert](https://reqrypt.org/windivert.html) ayrı bir projedir ve kendi lisansı (LGPLv3 / GPLv2) altındadır; bu depoda WinDivert ikili dosyaları yer almaz, yalnızca SHA256 pinli `scripts/fetch-windivert.ps1` betiği bulunur.
