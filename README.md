# Byproc

Windows 10/11 (x64) için hafif, açık kaynak, süreç-bazlı (process-aware) split-tunnel ve DPI-bypass aracı.

Byproc yalnızca seçtiğiniz `.exe` uygulamalarının (ve isteğe bağlı olarak alt süreçlerinin) trafiğine dokunur. Listede olmayan uygulamalar — özellikle çevrimiçi oyunlar ve yerel servisler — kullanıcı alanına hiç alınmadan çekirdekte doğrudan yoluna devam eder.

## Temel İlkeler

- **Listede olmayana sıfır dokunuş:** Kural dışı uygulamaların paketleri divert edilmez, geciktirilmez, incelenmez.
- **Sistem ağ ayarlarına dokunmaz:** Windows Registry proxy, adaptör DNS'i, `hosts` dosyası ve kalıcı route tablosu asla değiştirilmez.
- **Çökme güvenliği (fail-safe):** Tüm WinDivert / OS kaynakları RAII (`Drop`) ile yönetilir; panic, kill veya servis durdurma sonrasında internet bozuk kalmaz.
- **Anti-cheat dostu sıfır ayak izi:** Motor kapalıyken, duraklatıldığında veya aktif kural yokken tüm WinDivert handle'ları kapatılır ve boşta kalan sürücü durdurulur (`sc.exe query WinDivert == 1060`).
- **Yetki ayrımı:** Ayrıcalıklı motor (`byproc-engine`) ile yetkisiz sistem tepsisi (`byproc-tray`) SDDL korumalı Named Pipe (`\\.\pipe\byproc-ipc`) üzerinden JSON-lines ile haberleşir.
- **Sıfır şişkinlik:** Saf Rust (`std::thread` + minimal `windows-sys`). Release boyutları: `byproc-engine.exe` ~2.01 MiB, `byproc-tray.exe` ~1.14 MiB.

## Mimari

| Crate | Sorumluluk | Yetki |
|---|---|---|
| `crates/core` (`byproc-core`) | TOML config şeması, saf `RuleMatcher`, JSON-lines IPC v1.3, saf Rust DPI & DNS wire-format modülleri | Yok (OS/async bağımlılığı yok) |
| `crates/engine` (`byproc-engine`) | SCM servisi / `--console`, `WindowsProcessTracker`, dinamik `WinDivert 2.2.2-A` (`FLOW` + dar `NETWORK`), Auto-Tune, şeffaf WinHTTP DoH kurtarma | Admin / LocalSystem |
| `crates/tray` (`byproc-tray`) | Sistem tepsisi UI, canlı durum/profil/DNS/paket özeti, kural yönetimi, tek tık Auto-Tune | Standart kullanıcı |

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

### 4. Çalıştırma

```powershell
# Yalnızca config doğrulama (WinDivert yüklenmez)
.\target\release\byproc-engine.exe --dry-run --config config.example.toml

# Canlı konsol modu (Yönetici kabuğunda)
.\target\release\byproc-engine.exe --console --config config.example.toml --windivert-dir vendor\windivert

# Tanılama: DLL yükleme ve katman açılış kodları
.\target\release\byproc-engine.exe --diag-capture --windivert-dir vendor\windivert

# Windows Service kurulum / kaldırma (Yönetici kabuğunda)
.\target\release\byproc-engine.exe --install-service
.\target\release\byproc-engine.exe --uninstall-service

# Sistem tepsisi (yetkisiz kullanıcı oturumunda)
.\target\release\byproc-tray.exe
```

> **Not:** `WinDivert.dll` dosyası `WinDivert64.sys` dosyasını kendi bulunduğu klasörde arar. Dağıtımda ikisi `byproc-engine.exe` ile aynı klasörde (veya `--windivert-dir` ile gösterilen klasörde) bulunmalıdır. Sistemde farklı imzalı bir `WinDivert` sürücüsü (örn. başka bir DPI aracı) yüklüyse çakışmayı önlemek için önce eski aracı durdurup sürücüsünü boşaltın.

## Yol Haritası

- **v0.1.0 (mevcut):** DPI-bypass çekirdeği, Auto-Tune, şeffaf DoH kurtarma, Named Pipe IPC, SCM servisi ve sistem tepsisi (canlı doğrulandı).
- **Faz 4:** Uygulama bazında `SOCKS5` / `HTTP Proxy` / `WireGuard` akış yönlendirme.
- **Faz 5:** Tek tık kurulum/kaldırma betikleri, UAC'siz otomatik başlatma ve hafif native durum/kural yönetim penceresi.

## Üçüncü Taraf & Lisans

Byproc **MIT** lisansı ile dağıtılır; ayrıntılar için [LICENSE](LICENSE) dosyasına bakın.

WinDivert (`vendor/windivert/LICENSE`) ayrı bir projedir ve kendi lisansı (LGPLv3 / GPLv2) altındadır; Byproc deposunda yalnızca `fetch-windivert.ps1` betiği bulunur.
