<div align="center">

<p>
  <strong>Türkçe</strong> · <a href="README_EN.md">English</a>
</p>

<img src="docs/assets/byproc-logo.svg" alt="Byproc Logo" width="84" height="84">

# Byproc

**Saf Rust ile yazılmış, Windows 10/11 (x64) için sıfır şişkinlikli, yalnızca seçili uygulamalara dokunan split-tunnel ve DPI-bypass aracı.**

<p>
  <a href="https://github.com/vAhmedv/Byproc/releases/latest"><strong>İndir (Byproc.exe) »</strong></a>
  &nbsp;·&nbsp;
  <a href="#30-saniyede-kurulum">Kurulum</a>
  &nbsp;·&nbsp;
  <a href="#arayüz-rehberi">Arayüz</a>
  &nbsp;·&nbsp;
  <a href="#sorun-giderme">Sorun Giderme</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/vAhmedv/Byproc/issues/new?template=isp-report.md">ISS Raporu</a>
</p>

<p>
  <a href="https://github.com/vAhmedv/Byproc/releases/latest"><img src="https://img.shields.io/github/v/release/vAhmedv/Byproc?style=flat-square&label=release&color=2563EB" alt="Release"></a>
  <a href="#teknoloji-yığını"><img src="https://img.shields.io/badge/Rust-saf%20std%20%2B%20Win32-DEA584?style=flat-square&logo=rust&logoColor=white" alt="Written in Rust"></a>
  <a href="#30-saniyede-kurulum"><img src="https://img.shields.io/badge/Windows-10%2F11%20x64-0078D6?style=flat-square&logo=windows&logoColor=white" alt="Windows 10/11 x64"></a>
  <a href="https://github.com/vAhmedv/Byproc/releases/latest"><img src="https://img.shields.io/badge/boyut-3.63%20MiB%20tek%20dosya-059669?style=flat-square" alt="Binary size"></a>
  <a href="#kaynaktan-derleme-ve-geliştirme"><img src="https://img.shields.io/badge/tests-126%2F126%20geçti-16A34A?style=flat-square" alt="Tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/lisans-MIT-64748B?style=flat-square" alt="MIT License"></a>
</p>

<img src="docs/assets/byproc-ui.png" alt="Byproc v0.2.7 Yönetim Arayüzü" width="720">
<p><em>Byproc v0.2.7 — saf Rust + native Win32 arayüzü, Electron/WebView içermez.</em></p>

</div>

> [!IMPORTANT]
> **Güvenlik ve Resmi Kaynak:** Byproc'u **yalnızca** [resmi GitHub Releases](https://github.com/vAhmedv/Byproc/releases/latest) sayfasından indirin ve sürüm notlarındaki **SHA-256** özetini doğrulayın. Byproc'un Android, iOS veya tarayıcı eklentisi sürümü **yoktur**.

---

## Öne Çıkan Sayılar

| Metrik | Değer |
|---|---|
| **Dil ve Çekirdek** | **%100 Saf Rust** (`std::thread` + minimal `windows-sys`) |
| **Paket Boyutu** | **`3.63 MiB`** tek dosyalık portable `Byproc.exe` |
| **Boşta Kaynak Tüketimi** | **%0 CPU** (`GetMessageW` uyku döngüsü, sistem tepsisi varsayılan olarak kapalı) |
| **Oyun / Liste Dışı Trafik** | **0 dokunuş** (çekirdekte doğrudan geçiş, kullanıcı alanına alınmaz) |
| **Kapalıyken Sürücü Ayak İzi** | **`sc.exe query WinDivert == 1060`** (anti-cheat dostu, tam kaldırma) |
| **Otomatik Profil Tarama** | **20 adaylı** merdiven + **Smart TTL** + çoklu hedef doğrulama |
| **Test Kapsamı** | **`126 / 126`** birim & entegrasyon testi, **0 clippy uyarısı** |

---

## 30 Saniyede Kurulum

PowerShell betiği, `.bat` dosyası veya manuel DNS ayarı **gerekmez**:

1. **[Son Sürüm](https://github.com/vAhmedv/Byproc/releases/latest)** sayfasından **`Byproc.exe`** dosyasını indirin.
2. `Byproc.exe`'yi çift tıklayıp açın ve **`Hizmet Olarak Kur`** düğmesine basın *(tek bir UAC onayı ister)*.
3. Byproc çalışma dosyalarını `%ProgramFiles%\Byproc\` altına, varsayılan Discord kuralını `%ProgramData%\Byproc\config.toml` dosyasına yerleştirir, `ByprocService` hizmetini başlatır ve **Auto-Tune** ile ağınıza uygun profili otomatik bulur.
4. Kurulum bitince **indirdiğiniz `Byproc.exe` dosyasını silebilirsiniz**. Ayarları tekrar açmak için `%ProgramFiles%\Byproc\Byproc.exe` dosyasını çalıştırmanız yeterlidir.

### Güncelleme
Yeni bir `Byproc.exe` indirip açtığınızda kurulu hizmet eskiyse üstte otomatik mavi bildirim şeridi görünür. Tek tıkla **`Hizmeti Güncelle`** düğmesine basın — tüm kurallarınız korunur.

### Kaldırma (Sıfır Ayak İzi)
Arayüzdeki **`Kaldır`** düğmesine tıklayın. `ByprocService` ve `WinDivert` çekirdek sürücüsü tamamen durdurulur ve silinir (`sc.exe query WinDivert == 1060`). İsteğe bağlı olarak `%ProgramData%\Byproc\config.toml` kural dosyanız korunur.

---

## Teknoloji Yığını

Byproc performans, düşük bellek kullanımı ve sıfır şişkinlik hedefiyle **baştan sona Rust** ile yazılmıştır. Ağır framework'ler (`Electron`, `WebView2`, `tokio` full, `reqwest`, `openssl`, `rustls`) **bilerek kullanılmamıştır**.

| Katman | Teknoloji | Açıklama |
|---|---|---|
| **Dil** | **Rust** (Edition 2021, MSVC) | Bellek güvenliği, sıfır GC duraklaması, küçük statik binary (`opt-level = "z"`, `lto = true`, `strip = true`) |
| **Çekirdek (`byproc-core`)** | Saf Rust (`serde`, `toml`, `serde_json`) | Sıfır OS/async bağımlılığı; kural eşleştirici, IPC v1.4, DPI motoru ve DNS wire-format modülleri |
| **Motor (`byproc-engine`)** | `std::thread` + `windows-sys` + `windows-service` | Sessiz Windows hizmeti (`ByprocService`), hızlı PID/süreç takipçisi, dinamik **WinDivert 2.2.2-A** FFI, WinHTTP DoH |
| **Arayüz (`Byproc.exe`)** | Native **Win32 GDI** + `tray-icon` | Per-Monitor V2 DPI duyarlı, çift tamponlu, özel çizimli pencere; isteğe bağlı sistem tepsisi |
| **Süreçler Arası İletişim** | SDDL korumalı **Named Pipe** | `\\.\pipe\byproc-ipc` üzerinden JSON-lines protokolü (`v1.4`) |
| **Paket Filtresi** | **WinDivert 2.2.2-A** (SHA256 pinli) | Yalnızca seçili süreçlere ait akışları yönlendirir; `scripts/fetch-windivert.ps1` ile indirilir |

---

## Neden Byproc?

| Özellik | Byproc | Klasik VPN | Sistem Genelinde DPI Aracı |
|---|:---:|:---:|:---:|
| **Sadece seçili uygulamalara müdahale** | ✅ Evet (`.exe` + alt süreç) | ❌ Genelde tüm sistem | ⚠️ Genelde liste / tüm sistem |
| **Oyunlara ek gecikme / ping artışı** | ✅ **Yok** (sıfır dokunuş) | ❌ Ping artar | ⚠️ Sürücü sürekli aktif kalabilir |
| **Windows DNS / Registry / `hosts` değişikliği** | ✅ **Hiçbirine dokunmaz** | ❌ Route/DNS değişir | ❌ Çoğunlukla DNS değiştirir |
| **Otomatik ISS profil bulma (Auto-Tune)** | ✅ **20 aday + Smart TTL** | — | ❌ Manuel `.bat` denemesi |
| **Oturum içi kendi kendine kurtarma (Auto-Heal)** | ✅ **Evet** | — | ❌ Hayır |
| **Tek dosya / kurulum boyutu** | 🚀 **`3.63 MiB` (Rust)** | 📦 50–150+ MB | 📦 Çoklu dosya + `.bat` |

---

## Arayüz Rehberi

| Bölüm | Ne İşe Yarar? |
|---|---|
| **Üst Durum Rozeti** | Canlı motor durumunu gösterir: **Yeşil** (`Çalışıyor • <profil>`), **Sarı** (`Duraklatıldı`), **Mavi** (`Auto-Tune çalışıyor`), **Gri** (`Hizmet kurulu değil / bağlı değil`). |
| **Bildirim Şeridi** | Yalnızca aksiyon gerektiğinde görünür: güncelleme hazır, eksik dosya, farklı imzalı WinDivert çakışması (**`Çakışmayı Çöz`**) veya kurulum tamamlandı mesajı. |
| **KPI Kartları** | **Değiştirilen Paket** (aktif kural sayısıyla), **DNS Durumu** (`Temiz` / `DoH Aktif` / `DoH Zorlu` / `Kapalı`), **QUIC / Hata** (engellenen QUIC Initial ve gönderim hataları). |
| **Ana Eylem Çubuğu** | **`Hizmet Olarak Kur / Güncelle / Başlat`**, **`Kaldır`**, **`Duraklat / Etkinleştir`** (sürücüyü tamamen kapatır) ve **`Auto-Tune Tara`**. |
| **Auto-Tune İlerleme Çubuğu** | Tarama sırasında aktif adayı (`[adım/20]`), geçen süreyi (`ms`) ve aktif/kazanan profili gösterir. |
| **Korumalı Uygulamalar** | Her satırda durum noktası, mod (`DPI`, `+alt`), eşleşme deseni ve canlı sayaçlar (`pkt`, `quic`, `udp`, `! hata`) bulunur. Çift tıklamak kuralı açıp kapatır. |
| **Kural Araç Çubuğu** | **`Aç / Kapat`**, **`+Alt`** (alt süreç kalıtımı), **`Tara`** (yalnızca seçili kural için Auto-Tune), **`+ Çalışan`** (`Enter` ekler, `Esc` kapatır), **`.exe Seç`**, **`Hızlı Ekle ▾`** (Discord, Roblox, Steam, Brave, Chrome, Spotify, Telegram) ve **`Sil`**. |
| **Canlı Günlük / Tanılama** | DNS, DPI ve Auto-Tune adımlarını koyu konsolda canlı gösterir. **`Otomatik kaydır`**, **`Raporu Kopyala`** (tek tık destek raporu), **`Klasör`** (`%ProgramData%\Byproc`) ve **`Yenile`**. |
| **Sistem Tepsisi (İsteğe Bağlı)** | Varsayılan olarak kapalıdır. Kapalıyken pencereyi kapatsanız bile `ByprocService` arka planda sessizce çalışır ve arayüz tamamen kapanır. |

---

## Özellikler

- **Değişmez mimari ilkeler:** Listede olmayan uygulamalara sıfır dokunuş, Windows DNS/Registry/`hosts` ayarlarına dokunma yasağı, RAII (`Drop`) çökme güvenliği ve yetki ayrımı (`ByprocService` vs standart kullanıcı `Byproc.exe`).
- **20 adaylı çoklu hedef Auto-Tune + Smart TTL:** `tr-disorder-seqovl`, `tr-zapret-badseq`, `tr-fakeddisorder-ttl3`, `tr-padded-fake-517`, `tr-badts-ttl3`, `tr-badack-ttl3`, `md5sig`, `auto-ttl`, `multisplit`, `wrong-chksum` vb. `discord.com` (2/2 `ServerHello`), `gateway.discord.gg`, `cdn.discordapp.com` ve `updates.discord.com` üzerinde doğrulanır. Hiçbiri geçmezse `SYN-ACK` TTL mesafesine göre otomatik **Smart TTL** kalibrasyonu denenir.
- **Dönen zararsız sahte SNI havuzu + TLS `Random`:** `www.google.com`, `www.microsoft.com`, `www.cloudflare.com`, `www.w3.org` havuzundan seçim ve her akışta yenilenen `Random` baytları.
- **Kural bazlı bağımsız Auto-Tune:** Bir uygulamayı seçip **`Tara`** düğmesine basarak diğer kuralların profilini değiştirmeden yalnızca o uygulama için tarama yapabilirsiniz.
- **Şeffaf DNS kurtarma (`AutoDoh`):** `Auto` / `Off` / `ForceDoh` modları; `A`, `AAAA` ve `HTTPS` (`qtype=65`) sorgularını kapsar; `NODATA`/`NXDOMAIN` yanıtlarını önbellekleyip zehirli ISS DNS'ine sızıntıyı engeller. Sağlayıcı sırası: `1.1.1.1` → `9.9.9.9` → `8.8.8.8` → `1.0.0.1` → IPv6 yedekleri. Yerel DNS (`127.0.0.1:53`, `::1:53`) asla gasp edilmez.
- **Ses / WebRTC (`udp_fake`) Auto-Tune:** `stun.cloudflare.com:3478` üzerinde RFC 5389 STUN kontrolü; yalnızca gerekiyorsa seçili uygulamanın ses portlarında (`443`, `50000–50100`) ilk birkaç paket için devreye girer.
- **Auto-Heal & ağ önbelleği:** Oturum ortasında DNS zehirlenmesi veya ardışık DPI probe hatası tespit edilirse otomatik kurtarma çalışır; `NotifyIpInterfaceChange` ile ağ değiştiğinde profil `network_profiles.toml`'dan anında yüklenir.

> **Canlı doğrulama:** **Superonline** ve **Türk Telekom (TTNET)** üzerinde Discord yazışma, güncelleme (`updates.discord.com`) ve ses kanalı canlı olarak doğrulanmıştır.

---

## Sorun Giderme

<details>
<summary><strong>Başka bir DPI aracıyla WinDivert çakışması (<code>os error 5</code>)</strong></summary>

Sistemde SplitWire veya GoodbyeDPI'dan kalma farklı imzalı bir `WinDivert64.sys` sürücüsü yüklü ise üst bildirim şeridinde **`Çakışmayı Çöz`** düğmesi görünür. Tek tıkla çakışan DPI hizmetini ve sürücüyü durdurup temizler (CLI: `byproc-engine.exe --clean-driver-conflict`).

</details>

<details>
<summary><strong>Windows SmartScreen / Defender uyarısı</strong></summary>

Byproc bireysel ve açık kaynak bir projedir; ücretli EV kod imzalama sertifikasına sahip olmadığı ve ağ paket filtresi için resmi `WinDivert` sürücüsünü içerdiği için Windows SmartScreen uyarı verebilir. Doğrulamak için:
1. Dosyayı yalnızca [resmi Releases](https://github.com/vAhmedv/Byproc/releases/latest) sayfasından indirin.
2. PowerShell ile SHA-256 özetini karşılaştırın: `Get-FileHash .\Byproc.exe -Algorithm SHA256`
3. İsterseniz tüm Rust kaynak kodunu inceleyip [aşağıdaki adımlarla](#kaynaktan-derleme-ve-geliştirme) kendiniz derleyin.

</details>

<details>
<summary><strong>Ayarlar > Ağ içinde DNS <code>127.0.0.1</code> / <code>::1</code> görünüyor — Byproc mu yaptı?</strong></summary>

Hayır. Byproc Windows ağ adaptörü DNS ayarını, Registry proxy ayarını veya `hosts` dosyasını **asla değiştirmez**. Bu ayar genellikle önceden kurulmuş `dnscrypt-proxy` (SplitWire-Turkey vb.) hizmetinden kaynaklanır. İkisi çakışmadan birlikte çalışır; isterseniz DNS'i `Otomatik (DHCP)` yapıp yerel servisi kapatabilirsiniz — Byproc kendi şeffaf `AutoDoh` mekanizmasıyla DNS engelini otomatik çözer.

</details>

<details>
<summary><strong>ISS'nizde Discord veya seçili uygulama açılmıyorsa</strong></summary>

Arayüzdeki **`Raporu Kopyala`** düğmesine tıklayın ve [ISS Günlük Raporu](.github/ISSUE_TEMPLATE/isp-report.md) şablonuyla issue açın. Sürüm, aktif profil, DNS durumu, tanı özeti ve son motor günlüğü tek tıkla panoya kopyalanır.

</details>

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
| `crates/core` (`byproc-core`) | TOML config şeması, saf `RuleMatcher`, IPC v1.4, saf Rust DPI ve DNS wire-format modülleri | Yok (saf kütüphane) |
| `crates/engine` (`byproc-engine`) | SCM hizmeti / `--console`, `WindowsProcessTracker`, dinamik `WinDivert 2.2.2-A`, 20 adaylı Auto-Tune + Smart TTL, WinHTTP DoH, `DiagLog` | Admin / LocalSystem |
| `crates/tray` (`Byproc.exe`) | Tek dosyalık, Per-Monitor V2 DPI duyarlı, çift tamponlu native Win32 yönetim penceresi + isteğe bağlı tray ikonu | Standart kullanıcı |

Ayrıntılı mimari notlar: [ARCHITECTURE.md](ARCHITECTURE.md) · Geliştirme kuralları: [AGENTS.md](AGENTS.md)

---

## Kaynaktan Derleme ve Geliştirme

**Gereksinimler:** Windows 10/11 (x64), Rust (MSVC toolchain). Canlı paket yakalama için Yönetici yetkisi *(birim testleri yönetici yetkisi gerektirmez)*.

```powershell
# 1. SHA256 pinli WinDivert 2.2.2-A ikililerini indir (git'e eklenmez)
.\scripts\fetch-windivert.ps1

# 2. Doğrulama kapısı (format + clippy -D warnings + 126 test)
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 3. Tek dosyalık portable paket üret (çıktı: dist\Byproc.exe)
.\scripts\build-standalone.ps1

# 4. Canlı smoke test (Yönetici kabuğunda)
.\scripts\smoke-test.ps1
```

Yapılandırma örneği: [config.example.toml](config.example.toml) · CLI: `byproc-engine.exe --help` (`--dry-run`, `--console`, `--diag-capture`, `--install-service`, `--start-service`, `--stop-service`, `--uninstall-service`, `--clean-driver-conflict`).

---

## Yol Haritası

- [x] **v0.1.0:** Süreç-bazlı DPI-bypass çekirdeği, Auto-Tune, Named Pipe IPC, SCM hizmeti.
- [x] **v0.2.0 – v0.2.2:** Sessiz `ByprocService`, tek dosyalık `Byproc.exe`, canlı ilerleme + `DiagLog`, çoklu hedef Auto-Tune, `NODATA`/`AAAA`/`HTTPS` DoH düzeltmesi, Auto-Heal ve uygulama içi **`Hizmeti Güncelle`**.
- [x] **v0.2.3 – v0.2.4:** Ses/WebRTC (`udp_fake`) Auto-Tune, **`Çakışmayı Çöz`**, 7 hazır şablonlu **`Hızlı Ekle ▾`** ve kod denetimi düzeltmeleri.
- [x] **v0.2.5 – v0.2.7 (mevcut):** Yenilenmiş DPI-duyarlı native Win32 arayüz, yeni Kırılan Zincir `.exe`/pencere/başlık/tepsi simgesi, 20 adaylı Auto-Tune + Smart TTL, dönen sahte SNI + TLS `Random`, `badack`/`wsize`/`hostcase`, kural bazlı Auto-Tune (**`Tara`**), IPv6 DoH yedekleri, yeniden boyama ve açılış yarışı düzeltmeleri.
- [ ] **Faz 4:** Uygulama bazında `SOCKS5` / `HTTP Proxy` / `WireGuard` akış yönlendirme (DPI ile aşılamayan IP engelleri için).

---

## İlham Kaynakları ve Teşekkür

- [WinDivert](https://reqrypt.org/windivert.html) — Windows paket yakalama/filtreleme sürücüsü (bu depoda ikili dosyaları yer almaz).
- [zapret](https://github.com/bol-van/zapret) ve [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) — DPI atlatma teknikleri ve paket desync araştırmaları.
- [SplitWire-Turkey](https://github.com/cagritaskn/SplitWire-Turkey) — Türkiye ISS kısıtlama analizi konusunda topluluğa katkıları.

---

## Lisans

Byproc **MIT** lisansı ile dağıtılır — ayrıntılar için [LICENSE](LICENSE).
WinDivert ayrı bir projedir ve kendi lisansı (LGPLv3 / GPLv2) altındadır.
