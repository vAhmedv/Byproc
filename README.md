# Byproc

Windows 10/11 (x64) için hafif, açık kaynak, süreç-bazlı (process-aware) split-tunnel ve DPI-bypass aracı.

Byproc yalnızca seçtiğiniz `.exe` uygulamalarının (ve isteğe bağlı olarak alt süreçlerinin) trafiğine dokunur. Listede olmayan uygulamalar — özellikle çevrimiçi oyunlar ve yerel servisler — kullanıcı alanına hiç alınmadan çekirdekte doğrudan yoluna devam eder.

## Temel İlkeler

- **Listede olmayana sıfır dokunuş:** Kural dışı uygulamaların paketleri divert edilmez, geciktirilmez, incelenmez.
- **Sistem ağ ayarlarına dokunmaz:** Windows Registry proxy, adaptör DNS'i, `hosts` dosyası ve kalıcı route tablosu asla değiştirilmez.
- **Çökme güvenliği (fail-safe):** Tüm WinDivert / OS kaynakları RAII (`Drop`) ile yönetilir; panic, kill veya servis durdurma sonrasında internet bozuk kalmaz.
- **Anti-cheat dostu sıfır ayak izi:** Motor kapalıyken, duraklatıldığında veya aktif kural yokken tüm WinDivert handle'ları kapatılır ve boşta kalan sürücü durdurulur (`sc.exe query WinDivert == 1060`).
- **Yetki ayrımı:** Ayrıcalıklı sessiz arka plan hizmeti (`byproc-engine.exe` / `ByprocService`) ile yetkisiz yönetim penceresi (`Byproc.exe`) SDDL korumalı Named Pipe (`\\.\pipe\byproc-ipc`) üzerinden JSON-lines ile haberleşir.
- **Sıfır şişkinlik:** Saf Rust (`std::thread` + minimal `windows-sys`). Electron/WebView yok; pencere boşta bloklayan `GetMessageW` ile **%0 CPU** tüketir, sistem tepsisi ikonu varsayılan olarak **kapalıdır**.

## Mimari

| Crate | Sorumluluk | Yetki |
|---|---|---|
| `crates/core` (`byproc-core`) | TOML config şeması, saf `RuleMatcher`, JSON-lines IPC v1.3, saf Rust DPI & DNS wire-format modülleri | Yok (OS/async bağımlılığı yok) |
| `crates/engine` (`byproc-engine`) | SCM servisi / `--console`, `WindowsProcessTracker`, dinamik `WinDivert 2.2.2-A` (`FLOW` + dar `NETWORK`), Auto-Tune, şeffaf WinHTTP DoH kurtarma | Admin / LocalSystem |
| `crates/tray` (`Byproc.exe`) | Hafif native Win32 yönetim penceresi (tek tık Kur/Kaldır, kural ekle-çıkar, Auto-Tune) ve isteğe bağlı sistem tepsisi | Standart kullanıcı |

Ayrıntılı mimari notlar için [ARCHITECTURE.md](ARCHITECTURE.md), geliştirme ve güvenlik kuralları için [AGENTS.md](AGENTS.md) dosyasına bakın.

## Mevcut Özellikler (v0.1.0)

- **Süreç-bazlı eşleştirme:** `exact_name`, `path_prefix`, `glob` (`app-*\Discord.exe` gibi güncellenen klasörlere dayanıklı), `any` (örn. `Discord.exe` + `Update.exe`) ve isteğe bağlı alt süreç kalıtımı (`include_children`).
- **Otomatik ISS profilleme (Auto-Tune):** 14 adaylı merdiven, `__probe__` izole akış kaydı, `NotifyIpInterfaceChange` tabanlı ağ önbelleği (`network_profiles.toml`).
- **DPI motoru (`crates/core/src/dpi.rs`):** `PayloadOffset` / `SniOffset` / `MultiSplit`, `reverse_order`, kayıpsız `seqovl`, zararsız (`www.example.com`) TLS 1.2 sahte `ClientHello`, `AutoTtl` (inbound `SYN-ACK` TTL gözlemli, `[1-4-10]`), `FixedTtl`, `WrongSeq`, `WrongChecksum` (NIC offload bayrak korumalı), `md5sig` (TCP Option 19), HTTP `Host:` bölme, QUIC `DropInitial`, süreç-bazlı ses/STUN `udp_fake`.
- **Şeffaf DNS kurtarma:** `Auto` / `Off` / `ForceDoh` modları — yalnızca DNS zehirlenmesi tespit edilirse motor içi WinHTTP DoH devreye girer; sistem DNS'i değiştirilmez.

## Hızlı Başlangıç

### Gereksinimler

- Windows 10/11 (x64)
- Rust (MSVC toolchain)
- Canlı yakalama için Yönetici yetkisi (birim testleri yönetici yetkisi gerektirmez)

### 1. WinDivert 2.2.2-A İndirme (SHA256 Doğrulamalı)

WinDivert ikili dosyaları git'e eklenmez; yalnızca aşağıdaki betikle indirilir:

```powershell
.\scripts\fetch-windivert.ps1
```

`WinDivert.dll` ve `WinDivert64.sys` dosyaları `vendor\windivert\` altına doğrulanarak yerleştirilir.

### 2. Derleme ve Test

```powershell
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

### 3. Yapılandırma

[config.example.toml](config.example.toml) dosyasını `%APPDATA%\Byproc\config.toml` (veya servis için `%ProgramData%\Byproc\config.toml`) konumuna kopyalayıp düzenleyin. `--config` bayrağı ile özel bir dosya yolu da verilebilir.

### 4. Çalıştırma (Önerilen — Tek Dosya, Sessiz Windows Hizmeti)

Tek dosyalı taşınabilir **`dist\Byproc.exe`** (~3.43 MiB) oluşturmak için (ikili dosyalar git'e eklenmez):

```powershell
.\scripts\build-standalone.ps1
```

1. Tek başına **`Byproc.exe`** dosyasını herhangi bir yere koyup açın ve **"Hizmet Olarak Kur"** düğmesine tıklayın (tek UAC onayı; PowerShell gerekmez).
2. `Byproc` gerekli dosyaları `%ProgramFiles%\Byproc\` altına, varsayılan Discord kuralını `%ProgramData%\Byproc\config.toml` içine kopyalar, `ByprocService`'i başlatır ve Auto-Tune ile en iyi profili otomatik bulur (canlı ilerleme çubuğu + günlük).
3. Kurulum ve Auto-Tune bittikten sonra **indirdiğiniz `Byproc.exe` dosyasını güvenle silebilirsiniz**; `ByprocService` bilgisayar her açıldığında tamamen sessizce çalışır. Ayarları tekrar açmak isterseniz `%ProgramFiles%\Byproc\Byproc.exe` dosyasını açabilirsiniz.

İleri düzey / geliştirici komutları:

```powershell
# Yalnızca config doğrulama (WinDivert yüklenmez)
.\target\release\byproc-engine.exe --dry-run --config config.example.toml

# Canlı konsol modu (Yönetici kabuğunda)
.\target\release\byproc-engine.exe --console --config config.example.toml --windivert-dir vendor\windivert

# Tanılama: DLL yükleme ve katman açılış kodları
.\target\release\byproc-engine.exe --diag-capture --windivert-dir vendor\windivert

# Windows Service kurulum / başlatma / durdurma / kaldırma (Yönetici kabuğunda)
.\target\release\byproc-engine.exe --install-service
.\target\release\byproc-engine.exe --start-service
.\target\release\byproc-engine.exe --stop-service
.\target\release\byproc-engine.exe --uninstall-service
```

> **Not:** `WinDivert.dll` dosyası `WinDivert64.sys` dosyasını kendi bulunduğu klasörde arar. Dağıtımda ikisi `byproc-engine.exe` ile aynı klasörde (veya `--windivert-dir` ile gösterilen klasörde) bulunmalıdır. Sistemde farklı imzalı bir `WinDivert` sürücüsü (örn. başka bir DPI aracı) yüklüyse çakışmayı önlemek için önce eski aracı durdurup sürücüsünü boşaltın.

## Yol Haritası

- **v0.1.0:** DPI-bypass çekirdeği, Auto-Tune, şeffaf DoH kurtarma, Named Pipe IPC, SCM servisi (canlı doğrulandı).
- **Faz 5 (mevcut):** Sessiz Windows Hizmeti (`ByprocService`), sıfır-`.ps1` uygulama içi tek tık Kur/Kaldır, hafif native Win32 yönetim penceresi (`Byproc.exe`) ve isteğe bağlı tray modu.
- **Faz 4:** Uygulama bazında `SOCKS5` / `HTTP Proxy` / `WireGuard` akış yönlendirme.

## Üçüncü Taraf & Lisans

Byproc **MIT** lisansı ile dağıtılır; ayrıntılar için [LICENSE](LICENSE) dosyasına bakın.

WinDivert (`vendor/windivert/LICENSE`) ayrı bir projedir ve kendi lisansı (LGPLv3 / GPLv2) altındadır; Byproc deposunda yalnızca `fetch-windivert.ps1` betiği bulunur.
