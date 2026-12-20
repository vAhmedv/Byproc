# byproc — Mimari

Windows 10/11 (x64) için süreç-bazlı (process-aware) split-tunnel ve
DPI-bypass aracı. **Değişmez ilkeler ve geliştirici kuralları için bkz.
[AGENTS.md](AGENTS.md).** Bu belge bileşenlerin nasıl konuştuğunu ve
neden öyle tasarlandığını anlatır; kuralları tekrarlayıp gevşetmez.

## 1. Bileşenler

```
┌──────────────────────────────┐         ┌───────────────────────────────────┐
│ byproc-tray               │         │ byproc-engine                  │
│ (kullanıcı oturumu, yetkisiz)│         │ (Windows Service / Admin)         │
│                              │         │                                   │
│  tray-icon                   │  Named  │  ProcessTracker ──► RuleMatcher   │
│  EngineClient ───────────────┼──Pipe──►│        │               (core, saf) │
│  tooltip: bağlı / bağlı değil│ JSON-   │        ▼                          │
│                              │ lines   │  FLOW tablosu: pid ↔ 5-tuple      │
└──────────────────────────────┘         │        │                          │
                                         │        ▼                          │
   crates/core ── (saf, OS'siz) ────────►│  TrafficBackend (DPI/SOCKS5/WG)   │
   config şeması · matcher · IPC tipleri │  PacketCapture (WinDivert 2.2)    │
                                         └───────────────────────────────────┘
   vendor/windivert/ ← scripts/fetch-windivert.ps1 (hash doğrulamalı, git dışı)
```

| Crate | Sorumluluk | Yetki | Faz 0 durumu |
|---|---|---|---|
| `crates/core` (`byproc-core`) | Config şeması (TOML), `RuleMatcher`, IPC mesaj tipleri | Yok (saf Rust) | Tam sözleşmeler + birim testleri |
| `crates/engine` (`byproc-engine`) | Süreç/paket motoru, trait soyutlamaları | Admin / SYSTEM service | Mock `PacketCapture`/`ProcessTracker`/`TrafficBackend`, RAII guard, `--console --dry-run` |
| `crates/tray` (`byproc-tray`) | Sistem tepsisi UI, pipe istemcisi | Kullanıcı | İkon + "motor yoksa çökme" istemci iskeleti |

Paylaşılan tek şey `byproc-core`'dur: engine ve tray birbirinin
koduna değil, core'daki tiplere (config, `ProcessSnapshot`, IPC
zarfları) bağımlıdır.

## 2. Engine ⇄ Tray iletişimi (Named Pipe)

- **Uç nokta:** `\\.\pipe\byproc-engine` (`core::ipc::ENGINE_PIPE_NAME`).
- **Çerçeveleme:** JSON-lines — her satır bir zarf:
  `{"id":42,"request":{"type":"get_status"}}`. Yanıtlar aynı `id` ile döner.
- **İstekler:** `GetStatus`, `ToggleEngine`, `SetRules`, `ListActiveProcesses`,
  `GetMetrics`, `Shutdown`. **Yanıtlar:** `Status`, `Ack`, `ActiveProcesses`,
  `Metrics`, `Error`.
- **Akış (Faz 1):** Tray bağlanır → engine `Status` döner → tray yeni
  kuralları `SetRules` ile gönderir → engine config'i doğrular, matcher'ı
  yeniler, `Ack` döner. Tray, engine kapalıysa `Disconnected` durumunda kalır
  ve tepsi ikonu "Motor bağlı değil" gösterir; **asla panic etmez**
  (bkz. `crates/tray/src/client.rs`).
- **Güvenlik (Faz 1 işi):** Pipe DACL'i varsayılanla bırakılmayacak.
  Engine SYSTEM/admin çalıştığından, pipe yalnızca yetkili kullanıcı
  (tray oturumu) + SYSTEM tarafından açılabilir şekilde kısıtlanacak;
  herkesin yazabildiği bir pipe, yetki yükseltme yoludur.

## 3. Sıfır-gecikme filtreleme stratejisi (Faz 2 tasarımı)

Hedef: **listede olmayan hiçbir paketin kullanıcı alanına (user-mode)
girmemesi.** İki katmanlı WinDivert tasarımı:

1. **`FLOW` katmanı (gözlem-only):** Sadece akış olayları izlenir
   (paket gövdesi divert edilmez). `ProcessTracker`, akış kurucusu PID'yi
   5-tuple'a (src/dst IP+port, protokol) bağlar. Her akış için tek soru
   sorulur: *bu PID, `RuleMatcher`'a göre listede mi?*
   - Hayır → tabloya **hiçbir kayıt girmez**, akış tamamen görünmezdir.
   - Evet → akış, kuralın `RouteMode`'una göre işaretlenir.
2. **`NETWORK` katmanı (divert):** Yalnızca işaretli akışlara uyan, dar
   bir filtre ifadesiyle açılır (örn. eşleşen uzak adres/port kümeleri).
   Filtre dışı paketler çekirdekte hiç kullanıcı alanına çıkmadan yoluna
   devam eder → oyun/servis trafiğinde ek gecikme **sıfırdır**.
   İşaretli paketlerde bile önce "hızlı yol" uygulanır: müdahale
   gerekmiyorsa (örn. SNI'sız paket) anında `WinDivertSend` ile geri
   enjekte edilir; kalabalık thread havuzu yerine, iş yüküne göre
   ayarlanmış küçük bir worker kümesi kullanılır.

`FLOW`'un divert etmemesi kritik: süreç sahipliği eşlemesi için gereken
bilgi, trafiğe dokunmadan elde edilir. `NETWORK` filtresi süreç-bazlı
olamadığından (filtr dili PID bilmez), daraltma **akış-bazlı** yapılır —
işte bu yüzden FLOW→tablo→NETWORK sırası şarttır.

## 4. Çökme güvenliği (fail-safe)

- **Tek sahiplik + RAII:** Her kernel handle'ı (ileride WinDivert handle,
  süreç snapshot'ları, pipe kolları) onu açan struct'ın `Drop`'unda
  kapanır. Faz 0'da `CaptureGuard` bu desenin kanıtıdır: guard düşer,
  capture durur — normal çıkışta da panic unwind'inde de. Release
  profili bu yüzden bilinçli olarak `panic = "unwind"` bırakır;
  `panic = "abort"` belirteçleri `Drop`'ları atlardı.
- **Çökme = temizlik:** Süreç herhangi şekilde ölürse (kill/panic/crash)
  Windows açık handle'ları işletim sistemi seviyesinde kapatır. Kural
  motoru sisteme **kalıcı hiçbir şey yazmadığından** (bkz. AGENTS.md:
  registry proxy, DNS, hosts, route tablosu yasağı) "yarım kalmış
  yönlendirme" diye bir durum oluşamaz; makine olduğu gibi çalışmaya
  devam eder.
- **Sıfır ayak izi:** WinDivert sürücüsü, açık handle yokken yüklü
  değildir. Kurallar pasifken veya engine kapalıyken handle kapatılır →
  sürücü tamamen unload olur (anti-cheat dostu).
- **Temiz kapanış yolları:** Ctrl+C (console), SCM stop (Faz 1), tray'den
  `Shutdown` isteği — üçü de aynı `ShutdownSignal` kanalına bağlanıp aynı
  RAII sökümünden geçer.

## 5. Konfigürasyon

Tek dosya: `byproc.toml` (örnek: [`config.example.toml`](config.example.toml)).

- `[[rules]]` sırası öncelik sırasıdır; eşleşen ilk aktif kural kazanır.
- `match_criteria`: `exact_name` | `path_prefix` | `glob`
  (glob semantiği: `*` ayraç geçmez, `**` geçer, `?` tek karakter).
- `mode`: `dpi_bypass` | `socks5` | `http_proxy` | `wireguard`
  (genişletilebilir; her mod kendi config struct'ına sahip).
- Şema değişikliği = `AppConfig::SCHEMA_VERSION` bump + örnek dosya +
  roundtrip testleri aynı değişiklikte (bkz. AGENTS.md).
- Not: Proxy parolası bu dosyada düz metin olabilir; bu bir sır deposu
  değildir. Credential-store entegrasyonu backend fazında planlanır.
  WireGuard tarafında anahtarlar dosyada **hiç** bulunmaz: backend mevcut
  bir `.conf` dosyasına işaret eder.

## 6. Faz 2 canlı yakalama (uygulanan tasarım)

- **Dinamik FFI** (`crates/engine/src/windivert.rs`): `WinDivert.dll` çalışma
  zamanında yüklenir (exe yanı → `--windivert-dir` → `vendor/windivert/`);
  `--dry-run` DLL'e hiç dokunmaz (mock backend). Yapılar `windivert.h` ile
  birebir doğrulanır (`WINDIVERT_ADDRESS` = 80 bayt, layout testli).
- **`FLOW` thread'i** (`SNIFF|RECV_ONLY`, filtre `outbound and (tcp or udp)`):
  `FLOW_ESTABLISHED` → `resolve_pid` → eşleşen `DpiBypass` kuralı varsa
  5-tuple `FlowTable`'a (rule_id + profil kopyası) girer; `FLOW_DELETED` ve
  periyodik stale taraması (120s) çıkarır. Eşleşmeyen akış tabloya hiç girmez.
- **`NETWORK` thread'i**: çekirdek filtresi yalnızca el sıkışma şekilli
  paketleri (TLS `ClientHello`, port-80 HTTP, QUIC Initial ≥1200B UDP/443)
  kullanıcı alanına çeker. `FlowTable`'da yoksa (local-port fallback'inden
  sonra da) paket **değişmeden** geri enjekte edilir + sayaç artar; varsa saf
  Rust DPI motoru (`byproc-core::dpi`) segmentler/sahte paketler üretir,
  checksum'lar önce saf Rust'ta sonra `WinDivertHelperCalcChecksums` ile
  doğrulanır (bilerek bozuk sahte paket hariç).
- **Kapanış sırası:** `WinDivertShutdown(BOTH)` → thread `join`'leri →
  `WinDivertClose` → boşta kalan `WinDivert` sürücü servisini durdurma denemesi
  (başarısızsa sessizce geçilir; son handle kapanınca sürücü zaten kendi kendine
  boşalır). DLL/sürücü/Admin hatası engine'i çökertmez: capture pasif kalır,
  IPC `Status.capture_backend/capture_active` ile durumu raporlar.

## 7. Fazlar

| Faz | İçerik | Durum |
|---|---|---|
| 0 | Workspace iskeleti, core sözleşmeleri, mock trait'ler, docs, WinDivert script | ✅ |
| 1 | Canlı `ProcessTracker` (ToolHelp + soket sahipliği), Named Pipe sunucu/istemci, SCM service modu | ✅ |
| 2 | WinDivert `FLOW`+`NETWORK` DPI-bypass backend'i (saf Rust `dpi` motoru) | ✅ (canlı `Open` için Admin gerekir) |
| 3 | SOCKS5/HTTP/WireGuard backend'leri, tray menüsü ve kural düzenleme UI | — |
