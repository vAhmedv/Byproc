# AGENTS.md — byproc geliştirme kuralları

Bu dosya, bu repoda çalışan insan ve yapay zekâ tüm geliştiriciler için
**uyulması zorunlu** kuralları içerir. `ARCHITECTURE.md` "neden"i anlatır;
bu dosya "ne yapılamaz"ı ve "ne yapmak zorundasınız"ı söyler. Çelişki
hissederseniz önce bu dosyayı, sonra mimari ilkeleri esas alın.

Kurulu skill'ler (`.agents/skills/`, aynası `.opencode/skills/`) aşağıdaki
sırayla ve çakışmadan kullanılır:

1. **Planlama** — `brainstorming` + `writing-plans` (superpowers)
2. **Sadelik** — `karpathy-guidelines`
3. **Uygulama** — `rust-best-practices`, `test-driven-development`,
   `rust-newtype-and-raii`, `rust-unsafe-soundness`, `rust-ffi`
4. **Doğrulama** — `verification-before-completion`
5. **Temizlik** — `deslop`

## Planlama önceliği

- Kod yazmadan önce iş, `brainstorming` ve `writing-plans` ile 1–3 dosyayı
  geçmeyen, somut test kriterleri olan küçük fazlara bölünür.
- Davranış değişikliği önce başarısız testi yazar (`test-driven-development`),
  sonra kodu. İstisna: salt mekanik rename/format (testler yeşil kalmalı).

## Anti-slop ve sadeliği koruma

- `karpathy-guidelines` kurallarına uyulur: varsayımlar açıkça yazılır,
  değişiklik cerrahi olur, başarı kriteri doğrulanabilir parametrizedir.
- **En az 2 gerçek implementasyonu olmayan hiçbir yapı için `trait` veya
  ekstra soyutlama katmanı açılamaz.** Mock/test kolaylığı tek başına
  "gerçek implementasyon" sayılmaz; yeni soyutlama, ikinci gerçek
  kullanıcının geldiği değişiklikte eklenir.
- Görev dışı satırlara dokunulmaz (format/rename toplu değişiklikleri
  ayrı, tek amaçlı değişiklikler olarak yapılır).
- Debug çıktısı (`eprintln!`, geçici checkpoint logları) faz bitmeden
  silinir; `deslop` bunu yakalamak için vardır, bir mazeret değildir.

## Rust ve güvenlik disiplini

- `rust-best-practices` kurallarına uyulur. Lint sözleşmesi kök
  `Cargo.toml` içindeki `[workspace.lints]` (BeautifulRust drop-in) ve
  kökteki `clippy.toml` dosyasıdır; her crate `[lints] workspace = true`
  ile bağlıdır. Lint susturma yalnızca gerekçeli
  `#[expect(..., reason = "...")]` ile olur.
- **Üretim kodunda `.unwrap()`, `.expect()`, `panic!()`, `todo!()`,
  `unimplemented!()` kullanılmaz** (`#[cfg(test)]` hariç). Hatalar
  `thiserror` ile tanımlı tiplerle açıkça yukarı taşınır; sessizce
  yutulmaz (log + dönüş veya açık `Err`). Mevcut el yazısı hata tipleri
  (örn. `byproc-core`'daki) geriye dönük borcu temsil eder; yeni hata
  tipleri `thiserror` kullanır, eski tipler dokunuldukça taşınır.
- Tüm Win32 / paket filtresi / `unsafe` çağrıları **izole bir `ffi`
  katmanında** tutulur (güncel karşılık: `crates/engine/src/sys.rs`;
  yeni unsafe bu modülün dışına dağılmaz). `rust-newtype-and-raii`,
  `rust-unsafe-soundness` ve `rust-ffi` kurallarına göre her sistem
  kaynağı `Drop` ile otomatik temizlik yapan bir newtype/guard arkasında
  tutulur, her `unsafe` bloğu `// SAFETY:` gerekçesi taşır.
- Loglama `tracing` ile yapılır; `println!` engine/tray'de kullanılmaz.
- `crates/core` saf kalır: Windows API, tokio/async runtime, sürücü,
  admin hakkı gerektiren hiçbir şey core'a girmez. `RuleMatcher` saf
  fonksiyonlarla çalışmalı ve adminsiz birim testleriyle
  doğrulanabilmelidir.
- Trait'ler sözleşmedir: imzalar/semantikler (örn. `Drop` ile kapanış)
  implementasyon değişse de korunur; değişiklik gerekirse tüm
  implementasyonlar ve testler aynı değişiklikte güncellenir.
- Serde şeması (config + IPC) kamusal sözleşmedir. Alan/variant adı veya
  `type` etiketi değişikliği: `SCHEMA_VERSION`/protokol bump'ı +
  `config.example.toml` + roundtrip testleri aynı değişiklikte yapılır.
- Yorumlar kısa ve gerekçe odaklıdır; uzun düşünce akışları koda yazılmaz
  (gerekirse `ARCHITECTURE.md`'ye taşınır).

## Değişmez mimari ilkeler (ihlal edilemez)

1. **Listede olmayana sıfır dokunuş.** Kural listesinde (ve opt-in edilmiş
   çocuk süreçlerinde) olmayan hiçbir uygulamanın trafiği kullanıcı alanına
   yönlendirilmeyecek, geciktirilmeyecek, incelenmeyecek. Oyunlar ve yerel
   servisler varsayılan olarak tamamen görünmezdir.
2. **Sistem ağ ayarlarına dokunma yasağı.** Windows Registry proxy
   ayarları, sistem DNS'i, `hosts` dosyası ve kalıcı route tablosu
   **kesinlikle** değiştirilmeyecek. Yeni özellik bu kuralı deliyorsa
   yapılmaz.
3. **Çökme güvenliği (fail-safe).** Engine'in her kernel/OS handle'ı bir
   RAII guard struct'ına ait olmalı ve `Drop`'ta kapanmalıdır. Panic,
   kill veya service-stop sonrasında internetin bozuk kalması kabul
   edilemez. Yeni handle = yeni guard + `Drop` davranışını kanıtlayan test.
4. **Sıfır şişkinlik.** Electron/Node/ağır framework yok. Native Rust,
   düşük RAM/CPU hedefi. Yeni bağımlılık eklemeden önce boyut ve gerekçe
   düşünülür; core'a OS/async bağımlılığı **asla** eklenmez.
5. **Yetki ayrımı.** Paket/süreç motoru ayrıcalıklı `engine` sürecidir;
   `tray` yetkisiz kullanıcı oturumunda çalışır. İletişim yalnızca
   `byproc-core`'daki tiplerle Named Pipe üzerindendir. Tray'e asla
   admin gerektiren iş yaptırılmaz; engine'e asla UI bağımlılığı konulmaz.
6. **Sürücü izolasyonu (anti-cheat dostu).** Kurallar pasifken veya araç
   kapalıyken WinDivert handle'ı tamamen kapalı olacak. Driver'ı "hazır
   dursun" diye yüklü bırakmak yasaktır.

## Test şartları

- `RuleMatcher` değişikliklerinde şu vakalar testsiz geçilemez:
  normal `.exe` eşleşmesi, güncellenen alt klasör yolu (`app-1.0.x`),
  `include_children` açıkken çocuk kalıtımı (ve kapalıyken kalıtım
  **olmaması**), devre dışı kuralın eşleşmemesi ve **listede olmayan
  oyun `.exe`'sinin bypass edilmemesi** (regresyon testi; silinemez,
  zayıflatılamaz).
- Config değişikliklerinde TOML roundtrip (parse → serialize → parse)
  testi zorunludur. IPC mesajı eklendiğinde JSON-lines roundtrip testine
  eklenir.
- Yeni RAII guard'ları için "Drop sonrası kaynak serbest" testi zorunludur
  (bkz. `capture.rs` içindeki `guard_drop_stops_capture`).

## Doğrulama kapısı

Her faz sonunda şunlar çalıştırılır ve **hepsi yeşil** olmadan
"tamamlandı" denmez (`verification-before-completion`):

```
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

- Testi geçirmek için `assert` silmek veya `#[allow(...)]` eklemek
  **yasaktır**. Lint borcu, kod düzeltilerek kapatılır; gerekçeli ve
  süreli istisna ancak `#[expect(..., reason = "...")]` ile olur.
- Önceki fazın testleri yeni fazda da yeşil kalır; test silmek/yumuşatmak
  yerine başarısızlığın kök nedeni düzeltilir.

## Faz sonu temizliği

Her faz bittiğinde `deslop` skill'i son `git diff` üzerinde çalıştırılır:
kopya kodlar, işlevsiz testler, eski/yanıltıcı yorumlar ve task artıkları
(geçici debug çıktıları dahil) temizlenir. Temizlik, doğrulama kapısından
**önce** değil sonra yapılır; kapı temizlenmiş diff ile tekrar yeşil
olmalıdır.

## WinDivert yönetimi

- `.dll` / `.sys` / `.pdb` dosyaları **git'e asla eklenmez**
  (`.gitignore` bunu zorlar; `--force` ile bile eklenmez).
- Binary'ler yalnızca `scripts/fetch-windivert.ps1` ile, SHA256 pinli
  olarak `vendor/windivert/` altına getirilir. Hash'i güncellemek =
  resmi kanaldan doğrulama + pin değişikliği + script yorumu, aynı işte.
- Sürüm değişikliği (2.2.x ötesi) faz kararıdır; script'in varsayılan
  URL'si sessizce değiştirilemez.

## Faz disiplini

- Her faz, ARCHITECTURE.md'deki sırayla ilerler (1: tracker + pipe,
  2: WinDivert DPI, 3: backend'ler + UI). Önceki fazın kapsamı
  genişletilmez; kapsam dışı iş yeni faza yazılır.
- Kapsam dışı "küçük iyileştirme" bile yukarıdaki yasakları ihlal ediyorsa
  yapılmaz; gri alandaysanız önce mimari belgeyi güncelleyin, sonra kodu.
