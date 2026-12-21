# Byproc

[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6?logo=windows&logoColor=white)](#gereksinimler)
[![Rust](https://img.shields.io/badge/rust-pure%20std%20%2B%20Win32-dea584?logo=rust&logoColor=white)](#mimari)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-118%20passing-brightgreen)](#derleme-ve-test)

**Windows 10/11 (x64)** için sıfır şişkinlikli, açık kaynak, **süreç-bazlı (process-aware)** split-tunnel ve DPI-bypass aracı.

Byproc yalnızca seçtiğiniz `.exe` uygulamalarının (ve isteğe bağlı olarak alt süreçlerinin) trafiğine dokunur. Listede olmayan uygulamalar — özellikle çevrimiçi oyunlar ve yerel servisler — kullanıcı alanına hiç alınmadan çekirdekte doğrudan yoluna devam eder.

> **Kısaca:** Tek dosyalık **`Byproc.exe`**'yi açın → **Hizmet Olarak Kur** deyin → Auto-Tune ISS'nize uygun profili saniyeler içinde bulsun → isterseniz indirdiğiniz `Byproc.exe`'yi silin. `ByprocService` arka planda tamamen sessiz çalışır.

---

## Temel İlkeler

| İlke | Açıklama |
|---|---|
| **Oyunlara sıfır dokunuş** | Kural dışı uygulamaların paketleri divert edilmez, geciktirilmez ve incelenmez. |
| **Sistem ayarları temiz kalır** | Registry proxy, ağ adaptörü DNS'i, `hosts` dosyası ve kalıcı route tablosu **asla** değiştirilmez. |
| **Çökme güvenliği (fail-safe)** | Tüm WinDivert / OS handle'ları RAII (`Drop`) ile yönetilir; panic, kill veya durdurma sonrası internet bozuk kalmaz. |
| **Anti-cheat dostu** | Motor kapalıyken, duraklatıldığında veya aktif kural yokken WinDivert handle'ları kapanır ve sürücü durdurulur (`sc.exe query WinDivert == 1060`). |
| **Yetki ayrımı** | Ayrıcalıklı sessiz hizmet (`ByprocService`) ile yetkisiz yönetim penceresi (`Byproc.exe`) SDDL korumalı Named Pipe (`\\.\pipe\byproc-ipc`) üzerinden haberleşir. |
| **Sıfır şişkinlik** | Saf Rust (`std::thread` + minimal `windows-sys`). Electron/WebView yok; pencere boşta `GetMessageW` ile **%0 CPU** tüketir, sistem tepsisi ikonu varsayılan olarak kapalıdır. |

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
| `crates/engine` (`byproc-engine`) | SCM hizmeti / `--console`, `WindowsProcessTracker`, dinamik `WinDivert 2.2.2-A`, 19 adaylı çoklu hedef Auto-Tune, şeffaf WinHTTP DoH kurtarma, `DiagLog` | Admin / LocalSystem |
| `crates/tray` (`Byproc.exe`) | Tek dosyalık native Win32 yönetim penceresi (Kur/Kaldır, kural yönetimi, canlı Auto-Tune ilerleme çubuğu ve günlük kopyalama, isteğe bağlı tray ikonu) | Standart kullanıcı |

Ayrıntılı mimari notlar: [ARCHITECTURE.md](ARCHITECTURE.md) · Geliştirme kuralları: [AGENTS.md](AGENTS.md)

---

## Özellikler

- **Akıllı süreç eşleştirme:** `exact_name`, `path_prefix`, `glob` (`app-*\Discord.exe` gibi güncellenen klasörlere dayanıklı), `any` (`Discord.exe` + `Update.exe`) ve isteğe bağlı alt süreç kalıtımı (`include_children`). **Hızlı Ekle ▾** menüsünde hazır şablonlar: Discord, Roblox, Steam, Brave, Chrome, Spotify, Telegram.
- **Otomatik ISS profilleme (Auto-Tune):**
  - **19 adaylı** merdiven (`tr-disorder-seqovl` 1. sırada; `multisplit`, `fakeddisorder`, `padded-fake-517`, `badts`, `md5sig`, `auto-ttl`, `badseq`, `wrong-chksum` vb.).
  - **Çoklu hedef doğrulaması:** Kazanan profil `discord.com` (2/2 `ServerHello`), `gateway.discord.gg`, `cdn.discordapp.com` ve `updates.discord.com` üzerinde doğrulanır.
  - **Ses / WebRTC (`udp_fake`) Auto-Tune:** Kazanan profil sonrasında `stun.cloudflare.com:3478` üzerinde zararsız RFC 5389 STUN kontrolü yapılır; yalnızca UDP/STUN engelliyse seçili uygulamanın ses portlarında (`443`, `50000–50100`) ilk 2 paket için hafif `udp_fake` açılır.
  - **IPv6 farkındalığı:** Sistemde `AAAA` adresi mevcutsa kazanan profil IPv6 üzerinde de test edilip günlüğe yazılır (IPv6 yoksa sıfır ek gecikme).
  - **Ağ değişimi önbelleği:** `NotifyIpInterfaceChange` ile ağ değiştiğinde profil `network_profiles.toml`'dan anında yüklenir veya yeniden taranır.
- **DPI motoru (`crates/core/src/dpi.rs`):**
  - `PayloadOffset` / `SniOffset` / `MultiSplit`, `reverse_order`, kayıpsız `seqovl`
  - Zararsız (`www.example.com`) TLS 1.2 sahte `ClientHello` ve `fake_padding` (RFC 7685 `0x0015`, örn. ~517 B)
  - `AutoTtl` (inbound `SYN-ACK` TTL gözlemli, `[1-4-10]`), `FixedTtl`, `WrongSeq`, `WrongChecksum` (NIC offload bayrak korumalı)
  - `md5sig` (TCP Option 19), `badts` (TCP Timestamp Option 8 kaydırma), `fake_in_middle` (`fakeddisorder`)
  - HTTP `Host:` bölme, QUIC `DropInitial`, süreç-bazlı ses/STUN `udp_fake`
- **Şeffaf DNS kurtarma (`AutoDoh`):**
  - `Auto` / `Off` / `ForceDoh` modları — sistem DNS ayarlarına dokunmadan yalnızca zehirlenme tespit edilirse motor içi WinHTTP DoH devreye girer.
  - Sağlayıcı yedek sırası: `1.1.1.1` → `9.9.9.9` → `8.8.8.8` → `1.0.0.1` (`Accept: application/dns-message`).
  - `A`, `AAAA` ve `HTTPS` (`qtype=65`) sorguları DoH üzerinden geçirilir; boş `AAAA` (`NODATA`) ve `NXDOMAIN` yanıtları önbelleklenip doğrudan döndürülür, zehirli ISS DNS'ine sızdırılmaz.
  - `AutoDohActive` / `ForceDoh` açıldığında yalnızca uçucu bellek içi DNS önbelleği (`DnsFlushResolverCache`) temizlenir; yerel/loopback DNS (`127.0.0.1:53`, `::1:53`, örn. `dnscrypt-proxy` / AdGuard) asla gasp edilmez.
  - 4 thread'li DNS işçi havuzu (`1.5s` timeout, `256` kuyruk).
- **Çalışma zamanı Auto-Heal:** Oturum ortasında DNS zehirlenmesi veya üst üste 2 izole DPI probe başarısızlığı (5 dk bekleme süreli) tespit edilirse otomatik olarak `AutoDoh` ve/veya Auto-Tune yeniden çalıştırılır; listede olmayan uygulamalara dokunulmaz.
- **Uygulama içi tek tık güncelleme:** Yeni `Byproc.exe` açıldığında kurulu hizmet eskiyse otomatik algılanır ve **`Hizmeti Güncelle`** düğmesi gösterilir.
- **Kolay teşhis ve destek günlüğü:** Pencere içinde canlı Auto-Tune ilerleme çubuğu, salt okunur tanılama günlüğü (`engine.log`, 256 KB sınırı), **Günlüğü Kopyala** ve **Log Klasörünü Aç** düğmeleri.

> **Canlı doğrulama:** **Superonline** ve **Türk Telekom (TTNET)** üzerinde Discord yazışma, güncelleme (`updates.discord.com`) ve ses kanalı canlı olarak doğrulanmıştır.

---

## Kurulum (Son Kullanıcı)

1. Tek dosyalık **`Byproc.exe`** (~3.50 MiB) dosyasını çalıştırın.
2. **Hizmet Olarak Kur** düğmesine tıklayın (tek UAC onayı; PowerShell betiği gerekmez).
3. `Byproc` çalışma dosyalarını `%ProgramFiles%\Byproc\` altına, varsayılan Discord kuralını `%ProgramData%\Byproc\config.toml` dosyasına yerleştirir, `ByprocService`'i başlatır ve Auto-Tune ile ağınıza uygun profili otomatik bulur.
4. İşlem tamamlandıktan sonra **indirdiğiniz `Byproc.exe` dosyasını silebilirsiniz**. Ayarları tekrar açmak için `%ProgramFiles%\Byproc\Byproc.exe` dosyasını çalıştırabilirsiniz.

---

## Kaynaktan Derleme ve Geliştirme

### Gereksinimler

- Windows 10/11 (x64)
- Rust (MSVC toolchain)
- Canlı yakalama için Yönetici yetkisi (birim testleri yönetici yetkisi gerektirmez)

### 1. WinDivert 2.2.2-A İndirme (SHA256 Doğrulamalı)

WinDivert ikili dosyaları git'e eklenmez; yalnızca SHA256 pinli betikle indirilir:

```powershell
.\scripts\fetch-windivert.ps1
```

### 2. Derleme ve Test

```powershell
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### 3. Tek Dosyalık Paket Oluşturma

```powershell
.\scripts\build-standalone.ps1
```

Çıktı: `dist\Byproc.exe` (~3.50 MiB, `byproc-engine.exe` + `WinDivert.dll` + `WinDivert64.sys` gömülü tek dosya; `dist/` `.gitignore` altındadır).

Release öncesi canlı smoke test (Yönetici kabuğunda):

```powershell
.\scripts\smoke-test.ps1
```

### 4. Geliştirici CLI Komutları

```powershell
# Yalnızca config doğrulama (WinDivert yüklenmez)
.\target\release\byproc-engine.exe --dry-run --config config.example.toml

# Canlı konsol modu (Yönetici kabuğunda)
.\target\release\byproc-engine.exe --console --config config.example.toml --windivert-dir vendor\windivert

# Tanılama: DLL yükleme ve katman açılış kodları
.\target\release\byproc-engine.exe --diag-capture --windivert-dir vendor\windivert

# Windows Service yönetimi (Yönetici kabuğunda)
.\target\release\byproc-engine.exe --install-service
.\target\release\byproc-engine.exe --start-service
.\target\release\byproc-engine.exe --stop-service
.\target\release\byproc-engine.exe --uninstall-service
```

Yapılandırma örneği için [config.example.toml](config.example.toml) dosyasına bakın (`%APPDATA%\Byproc\config.toml` veya servis için `%ProgramData%\Byproc\config.toml`).

---

## Sorun Giderme

- **Başka bir DPI aracıyla `WinDivert` çakışması (`os error 5`):** Sistemde farklı imzalı bir `WinDivert64.sys` (örn. SplitWire/GoodbyeDPI) yüklü ise `Byproc.exe` içindeki **`Çakışmayı Çöz`** düğmesi çakışan DPI hizmetini ve sürücüyü tek tıkla temizler (CLI: `byproc-engine.exe --clean-driver-conflict`).
- **`WinDivert.dll` / `WinDivert64.sys` yerleşimi:** `WinDivert.dll`, `.sys` dosyasını kendi klasöründe arar; dağıtımda ikisi `byproc-engine.exe` ile aynı klasörde (veya `--windivert-dir` ile verilen klasörde) bulunmalıdır.
- **ISS'nizde çalışmadıysa:** `Byproc.exe` içindeki **Günlüğü Kopyala** düğmesine basıp [ISS Günlük Raporu](.github/ISSUE_TEMPLATE/isp-report.md) şablonuyla issue açabilirsiniz.

---

## Yol Haritası

- [x] **v0.1.0:** Süreç-bazlı DPI-bypass çekirdeği, Auto-Tune, Named Pipe IPC, SCM hizmeti (canlı doğrulandı).
- [x] **v0.2.0 – v0.2.1:** Sessiz `ByprocService`, tek dosyalık `Byproc.exe`, canlı ilerleme + `DiagLog`, 19 adaylı çoklu hedef Auto-Tune, `NODATA`/`AAAA`/`HTTPS` DoH düzeltmesi ve büyük `ClientHello` koruması (Superonline & Türk Telekom doğrulandı).
- [x] **v0.2.2:** Çalışma zamanı **Auto-Heal**, uygulama içi tek tık **Hizmeti Güncelle** ve otomatik `scripts/smoke-test.ps1`.
- [x] **v0.2.3 (mevcut):** Ses/WebRTC (`udp_fake`) **UDP/STUN Auto-Tune**, tek tık **`Çakışmayı Çöz`** (`--clean-driver-conflict`) ve 7 hazır şablonlu **`Hızlı Ekle ▾`** menüsü.
- [ ] **Faz 4:** Uygulama bazında `SOCKS5` / `HTTP Proxy` / `WireGuard` akış yönlendirme (DPI ile aşılamayan IP engelleri için).

---

## Lisans

Byproc **MIT** lisansı ile dağıtılır — ayrıntılar için [LICENSE](LICENSE).

[WinDivert](https://reqrypt.org/windivert.html) ayrı bir projedir ve kendi lisansı (LGPLv3 / GPLv2) altındadır; bu depoda WinDivert ikili dosyaları bulunmaz, yalnızca `scripts/fetch-windivert.ps1` betiği yer alır.
