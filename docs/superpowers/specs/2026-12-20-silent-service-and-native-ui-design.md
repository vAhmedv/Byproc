# Byproc — Sessiz Windows Hizmeti ve Hafif Yönetim Penceresi (Faz 5)

## Amaç

Kullanıcıların PowerShell (`.ps1`) veya sürekli açık kalan bir tepsi ikonuyla uğraşmadan, **GoodbyeDPI gibi tamamen sessiz bir Windows Hizmeti (`ByprocService`)** kullanmasını sağlamak. Ayar/kurulum/kaldırma gerektiğinde hafif, saf Rust native pencere (`Byproc.exe`) açılır; pencere kapatıldığında arayüz tamamen kapanır, hizmet arka planda çalışmaya devam eder.

## Değişmez Hedefler ve Kısıtlamalar

- %100 saf Rust (`std::thread` + `windows-sys`); WebView/Electron/Node/ağır UI framework yok.
- `ByprocService` bilgisayar açılışında UAC sormadan `LocalSystem` olarak sessizce çalışır; varsayılan olarak görev çubuğunda veya sistem tepsisinde simge yoktur.
- Sistem ağ ayarlarına (Registry proxy, DNS, `hosts`, kalıcı route) asla dokunulmaz. (İsteğe bağlı tray modu için bile sistem açılış anahtarına gerek yoktur; hizmet zaten kendi kendine başlar.)
- Kurallar pasifken veya hizmet kaldırıldığında `WinDivert` tamamen kapanır (`sc.exe query WinDivert == 1060`).
- Tüm yeni `unsafe` Win32 çağrıları izole `sys_ui.rs` modülünde tutulur; her kaynak `Drop` guard arkasında ve `// SAFETY:` gerekçelidir.

## Seçilen Yaklaşım

Üç seçenek değerlendirildi: (1) uygulama içi tek tık Kur/Kaldır (`Byproc.exe` + `ByprocService`), (2) ayrı `byproc-setup.exe` kopyalayıcı, (3) Inno Setup / NSIS / `.msi`.

**Seçilen: (1) Uygulama içi tek tık Kur/Kaldır + sessiz hizmet + isteğe bağlı tray.**
PowerShell betiği ve 3. parti installer gerektirmez, taşınabilir kalır ve mevcut `--install-service` / `--uninstall-service` altyapısını doğrudan yeniden kullanır.

## Mimari ve Optimizasyonlar

1. **İkili adları:**
   - `byproc-engine.exe`: Sessiz `ByprocService` arka plan motoru (mevcut).
   - `Byproc.exe` (`crates/tray` `[[bin]] name = "Byproc"`): Release derlemede `windows_subsystem = "windows"` ile konsol penceresi açılmaz.
2. **Motor hizmet iyileştirmeleri (`crates/engine/src/service_ctrl.rs`):**
   - `--install-service` öncesinde `byproc-engine.exe` yanında `WinDivert.dll` ve `WinDivert64.sys` varlığını doğrular.
   - `%ProgramData%\Byproc\config.toml` yoksa varsayılan `tr-disorder-seqovl` Discord kuralı ile oluşturur; varsa kullanıcı kurallarına dokunmaz.
   - `--start-service` ve `--stop-service` bayrakları eklenir (hizmeti yeniden kurmadan başlat/durdur).
   - `LocalSystem` altında `resolve_config_path` zaten `%ProgramData%\Byproc\config.toml` dosyasını kullanır (dosya mevcutsa).
3. **Olay-güdümlü, sıfır-CPU arayüz (`crates/tray`):**
   - Eski `sleep(30ms)` döngüsü yerine bloklayan `GetMessageW` + `PostMessageW` (boşta **%0 CPU**).
   - `ListActiveProcesses` yalnızca "Çalışan Uygulamadan Ekle" penceresi açıkken çağrılır (motor CPU yükünü düşürür).
   - `tray-icon` yalnızca kullanıcı *"Sistem tepsisinde simge göster"* kutucuğunu işaretlediğinde oluşturulur (varsayılan kapalı, sıfır ekstra RAM/pencere).
   - `Local\ByprocUiSingleInstance` mutex'i ile çift pencere açılması engellenir; mevcut pencere öne getirilir.
4. **Hata ve çakışma görünürlüğü:**
   - SCM sorgusu ile `ByprocService` durumu (`NotInstalled`, `Stopped`, `Running`, `MovedPath`).
   - `WinDivert` sürücü servisi sorgusu ile çakışan başka sürücü (örn. SplitWire/GoodbyeDPI) tespiti ve net Türkçe uyarı.
   - `byproc-engine.exe`, `WinDivert.dll`, `WinDivert64.sys` eksikse üst uyarı bandı.
5. **Kullanıcı tercihi (`ui.toml`):**
   - `%APPDATA%\Byproc\ui.toml` yalnızca `show_tray_icon = false` gibi küçük arayüz ayarlarını tutar.

## Test ve Doğrulama

- `crates/engine`: varsayılan config üretimi / mevcut dosyayı ezmeme / eksik WinDivert kontrolü testleri.
- `crates/tray`: `UiState` metin/uyarı mantığı, `ui.toml` roundtrip, kural ekleme/silme/toggle ve hizmet durumu eşleme testleri.
- Tam kapı: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo build --release --workspace`.
- Canlı test (tek UAC): Kur → pencereyi kapat → sessiz hizmette Discord/curl doğrula → Kaldır → `WinDivert == 1060` teyidi.
