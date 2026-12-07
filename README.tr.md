![Budlum](assets/budlum-konsensuslerin-konsensusu.png)

Budlum, veri egemenliğine ve toplumsal yeşermeye odaklanmış, internetin bir sonraki katmanıdır.

Budlum, konsensüslerin konsensüsüdür.

Her ağ kendi kurallarını korur. Budlum, bu ağların kesinliğini tek bir kanıtta birleştirir.

PoW, PoS, PoA, BFT ve ZK alanlarının her biri kendi konsensüsünü korur; Budlum bu alanların
kesinlik kanıtlarını doğrular ve alanlar arası değer transferini tek bir `GlobalBlockHeader`
üzerinde kriptografik bir olgu olarak kaydeder. Veri, anahtar ve hesaplama egemenliği
katılımcılarda kalır: katman, bir olguyu hangi konsensüsün ürettiğini değil, o olgu için
hangi kesinlik kanıtının geçerli olduğunu sorar. Böylece değer, bir aracıya güvenmeden
alanlar arasında hareket eder.

[![CI](https://github.com/budlum-xyz/budlum/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/budlum-xyz/budlum/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush)
[![Tests](https://img.shields.io/badge/tests-6871%20lib-blue)](https://github.com/budlum-xyz/budlum/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush)
[![Rust](https://img.shields.io/badge/rust-1.97.1-orange?logo=rust)](rust-toolchain.toml)
[![License](https://img.shields.io/badge/license-PolyForm%20Shield%201.0.0-blue)](LICENSE.md)

[Mimari](docs/ARCHITECTURE.md) · [Belirtim](docs/SPECIFICATION.md) · [Güvenlik](docs/SECURITY.md) · [Katkı](docs/CONTRIBUTING.md) · [Web sitesi](https://github.com/budlum-xyz/budlum.com) · [English](README.md)

---

> [!WARNING]
> **Herkese açık testnet veya ana ağ açılışı için kanıt yoktur; dış denetim
> yapılmadı.** Bu yazılım geliştirme aşamasındadır. Gerçek değer taşıyan trafik
> için kullanmayın. Testnet açılış kapısı kaydı
> ([docs/audit/LAUNCH_GATES.md](docs/audit/LAUNCH_GATES.md)) depodaki kodu ve
> benzetimli testleri doğrulanmış dağıtımdan ayırır.

---

## İçindekiler

- [Budlum neden var](#budlum-neden-var)
- [Uzlaşma nasıl çalışır](#uzlaşma-nasıl-çalışır)
- [Operatör senaryoları](#operatör-senaryoları-kod-örnekleri-ve-geçmiş-ölçüm)
- [Depo yerleşimi](#depo-yerleşimi)
- [Başlarken](#başlarken)
- [Düğüm çalıştırma](#düğüm-çalıştırma)
- [JSON-RPC](#json-rpc)
- [Mühendislik standartları](#mühendislik-standartları)
- [Güvenlik](#güvenlik)
- [Proje durumu](#proje-durumu)
- [Belgeler](#belgeler)
- [Katkı](#katkı)
- [Lisans](#lisans)

---

## Budlum neden var

| Sorun | Budlum'un yanıtı |
| --- | --- |
| **Parçalanma.** Binlerce yalıtılmış zincir; her birinin kendi kesinliği var, hiçbiri diğerininkini doğrulayamıyor. | *Herhangi* bir alanın kesinlik kanıtını doğrulayan ve sonucu tek bir küresel başlığa kaydeden bir uzlaşma katmanı. |
| **Köprü riski.** Emanetçi ve çoklu imza köprüleri milyarlarca dolar kaybettirdi; arızalar neredeyse her zaman eksik doğrulamadan kaynaklandı, kırık kriptografiden değil. | Değer, bir aktarıcının kefil olduğu opak bir yük olarak taşınmaz. Bir nesne doğduğu zincirin kuralı altında kalır ve o zincirin kesinlik kanıtıyla birlikte hareket eder; alan taraf kanıtı doğrular, yolu alanının değer tavanında tutar ve bir hash kırılması kanıtlandığı sürece alanlar arası her değeri reddeder. |
| **Kuantum ufku.** Ed25519 ve ECDSA'nın, bugün başlatılan bir zincirin ömrü içinde kırılabilir olması bekleniyor. | Kilitli çift kesinlik (LDF), ağaçta bir kütüphane olarak: bir kontrol noktası ancak iki validatör şeridinin her birinin ağırlığının üçte iki artı biriyle kesinleşir; klasik BLS12-381 toplamı ve hash tabanlı imzalar birlikte (imza şeridinde BUDL, iş şeridinde LMS). Kesinlikte kafes imzası yoktur ve ispat sıkıştırması kapalıdır. Henüz çalışan bir ağın kesinlik yolu değildir. <!-- claim:L-LDF-01 --> |
| **Kullanıcı verisinin operatör emanetinde olması.** Depolaması, RPC'si ve çıkarımı tek bir şirkette sonlanan "merkeziyetsiz" ağlar. | Yönetici anahtarı yok, duraklatma kancası yok, beyaz liste yok. Depolama, RPC ve yapay zeka uç noktaları herhangi bir düğümde çalışır; katılım izinle değil, teminatla kapılanır. |
| **Doğrulanamayan zincir dışı hesaplama.** Arkasında hiçbir şey olmadan olgu diye sunulan yapay zeka çıktısı. | Kayıtlı `require_execution_proof` modelleri için zincir, model mimarisi, ağırlık özeti ve gönderici bağlamına bağlı Plonky3 STARK yürütme kanıtları üreten ve doğrulayan ağaç içi zkVM (BudZero) ([durum ayrıntıları](docs/AI_VERIFICATION_STATUS.md)). |

**Veri egemenliği değişmezi.** Ağdaki hiçbir kritik işlev, Budlum ekibinin işlettiği bir
servise bağlı değildir. Bu bir değer beyanı değil, test paketinin ve CI kapılarının
zorladığı bir özelliktir; yönetici yolu ekleyen bir pull request bu kapılardan geçemez.

---

## Uzlaşma nasıl çalışır

```mermaid
flowchart TB
  subgraph Domains["Egemen alanlar, her biri kendi konsensüsünü korur"]
    PoW["PoW alanı"]
    PoS["PoS alanı"]
    BFT["BFT alanı"]
    ZKD["ZK alanı"]
    PoA["Yalıtılmış PoA / KYC alanı"]
  end

  subgraph Adapters["Kesinlik adaptörleri, kanıt doğrulama, güven yok"]
    FA["Alan kesinlik adaptörleri<br/><code>src/domain/</code>"]
    PA["PoA adaptörü<br/>(yalıtılmış, izinsiz kümeye sahtecilik yapamaz)"]
  end

  subgraph USL["Evrensel Uzlaşma Katmanı"]
    CONS["Heterojen konsensüs motorları<br/><code>src/consensus/</code>"]
    FIN["BLS + PQ kesinlik, kontrol noktaları<br/><code>src/chain/</code>"]
    EXEC["Yürütücü + BudZKVM ana makinesi<br/><code>src/execution/</code>"]
    REG["İzinsiz kayıt defteri<br/>teminat · kesinti · çözülme"]
  end

  PoW --> FA
  PoS --> FA
  BFT --> FA
  ZKD --> FA
  PoA --> PA
  FA --> CONS
  PA --> CONS
  CONS --> FIN
  FIN --> EXEC
  EXEC --> REG

  FIN --> GBH["GlobalBlockHeader<br/>tek uzlaşma kaydı"]
  GBH --> BR["Kanıt taşıyan nesneler<br/>kesinlik kanıtı · alan başına tavan"]
  GBH --> ST["B.U.D. depolama<br/>içerik adresli nesneler · saklama kanıtları · onarım"]
  GBH --> ZK["BudZero zkVM<br/>STARK yürütme kanıtları"]
  GBH --> AI["AI inference layer yapay zeka katmanı<br/>model kaydı · hesaplama teminatı"]
```

Bir alan kesinlik kanıtı sunar. Eşleşen adaptör bu kanıtı o alanın kendi kurallarına göre
doğrular; bir PoA alanının kanıtının izinsiz kümede geçerli olması yapısal olarak
engellenmiştir ve KYC'li bir alanı açık bir alanın yanında barındırmayı güvenli kılan
sınır tam olarak budur. Doğrulandıktan sonra taahhüt `GlobalBlockHeader` içine girer ve
alt sistemlerin her biri (alanlar arası nesneler, depolama, zkVM, yapay zeka) uzlaşmayı bir
alana doğrudan güvenerek değil, o tek kayıttan okur.

### Bugün kesinlik ne demek

Budlum birçok konsensüs ailesini uzlaştırmak için kurulur. Kendi kesinliği bugün daha dardır ve
bu sayfa bunu açıkça yazar. Bir denetim noktası, tek bir doğrulayıcı kümesi onu iki kez
imzaladığında kesinleşir: aynı doğrulayıcılardan bir BLS12-381 toplu imza ve bir ML-DSA-65
imza. Bunlar iki imza ailesidir, iki bağımsız onay değildir: o doğrulayıcı kümesini ele geçiren
ikisini de imzalar.

Kilitli çift kesinlik daha fazlasını ister: kendi doğrulayıcıları ve kendi mekanizması olan
ikinci bir şerit, her şeridin diğerine kilitlenmesi ve yalnızca ikisi uyuştuğunda kesinleşen bir
başlık. Karar kuralları ağaçta denetlenmiş işlevler olarak bulunur
([`src/ldf/`](src/ldf)) ve kaydını
taşıyan sertifika
[`docs/standards/03-finality-certificate-and-inclusion-proof.md`](docs/standards/03-finality-certificate-and-inclusion-proof.md)
belgesinde tanımlanır. Henüz hiçbir blok ikinci bir şerit taşımıyor; bu yüzden hiçbir başlık bu
kurallara göre kesin değildir. [`docs/audit/LAUNCH_GATES.md`](docs/audit/LAUNCH_GATES.md)
içindeki 28. açılış kapısının kanıtı olana kadar bu paragraf olduğu gibi kalır.

### Diyagramlar nerede

[**ARCHITECTURE.md**](docs/ARCHITECTURE.md) bu ağacın başvuru atlasıdır: yürütücü boru
hattını, köprü doğrulamasını, EVM makbuz ve MPT yolunu, anlık görüntü güven sınırını, STARK
kanıt yaşam döngüsünü, yönetişim ve tokenomi durum makinelerini kapsayan 80 Mermaid
diyagramı içerir. [budzero/ARCHITECTURE.md](budzero/ARCHITECTURE.md) ise BudZKVM ISA'sını,
sanal makinesini, kanıtlayıcısını ve doğrulayıcısını ayrıca ele alır, çünkü BudZero kendi
çalışma alanıdır.

İkisi de önce kod haritası, sonra tasarım belgesidir. Bir diyagram ile kod çelişirse
olgu koddur, diyagram ise hatadır.

---

## Operatör senaryoları (kod örnekleri ve geçmiş ölçüm)

Aşağıdaki yollar depodaki kodu anlatır; herkese açık ağ provası değildir.
Depolama karşılaştırması geçmiş bir CI işine atıfta bulunur; B.U.D.'nin
güncel ölçümü veya açılış kapısı kanıtı değildir. Diğer örnekler yeni bir
performans ölçümü içermez.

1. **Kanonik kanıt rölesi.** `bud-cli relay` önce iki kanonik kontrol programını
   (private-transfer, syscall-context) sabitlenmiş işlenen değerlerden satır
   satır yeniden türetir ve hesaplanan Keccak-256'yı pin tablosuyla
   karşılaştırır: kaymış bir derleyici, kanıta dokunmadan önce koşumu reddeder.
   İmzalı `relay_report.json` sonra diskten okunarak doğrulanır: JSON'un
   biçimli hâli ayrıştırılmış kopyadan yeniden üretilip bayt bayt
   karşılaştırılır, kanıt parmak izi yüklenen zarftan yeniden türetilir ve
   `--payload-out` imzanın kapsadığı baytların tamını yazar; izleyici düzeni
   yeniden yazmadan onları yeniden hash'leyebilir. `--verified-at <unix>` saati
   sabitler ve yeniden koşum imzayı bayt-bayt üretir.
2. **AI inference layer derecelendirme döngüsü.** `ai-ops tune data.jsonl` veri seti
   etiketini (hedef model, örnek sayısı) doğrular, müfredatın derecelendirme
   seti özetini plana iliştirip bağı kontrol eder; `ai-ops eval data.jsonl
   responses.jsonl [MIN_SCORE]` altın kuralları boş yanıtta geçen bir
   müfredatı reddeder, üretilen yanıtları altın kurallarla derecelendirir ve
   rapor eşiği geçmezse sıfır olmayan çıkışla döner. Cihaz tarafında
   `ai-serve`, yerleşim planı operatörün `disk_budget_bytes` payından
   fazlasını diskten akıtan köprüyü, akış politikası bir şeye karar
   vermeden önce reddeder.
3. **Depolama verimi.** `cargo bench --bench ratio_rayon`, QR yük paketleyicisini
   96 x 65536 B'lik bir gövde üzerinde ölçer (6291456 B giriş, 7 tekrar, en
   hızlısı bildirilir): seri 39.7 MB/s (158352 us), rayon havuzu 97.5 MB/s
   (64539 us), hızlanma 2.45x. İki yolun paketli çıktıları bayt bayt
   karşılaştırılır; uyuşmazlık sıfır olmayan çıkışla biter. CI'da
   `usl@967acce4c` head'inde ölçüldü (`Timing-Safe Regression` işi,
   `Ratio rayon vs serial throughput` adımı, 2026-08-30T06:18:49Z).

## Depo yerleşimi

Bu depo yığının tamamıdır. Aşağıdaki katmanlar ayrı bağımlılıklar değil, **ağaç içidir**;
dolayısıyla sistemin tamamı tek bir ağaç olarak derlenir, test edilir ve dağıtılır.

### Evrensel Uzlaşma Katmanı çekirdeği: [`src/`](src)

| Yol | Rol |
| --- | --- |
| [`src/consensus/`](src/consensus) | PoW · PoS · PoA · BFT motorları, blok boyutu ve reorg derinliği sınırları |
| [`src/chain/`](src/chain) | Blok zinciri, BLS/QC kesinliği, kontrol noktaları, anlık görüntüler |
| [`src/domain/`](src/domain) | Alan kayıt defteri ve alan başına kesinlik adaptörleri |
| [`src/cross_domain/`](src/cross_domain) | Köprü yaşam döngüsü, alanlar arası mesajlar, tekrar koruması |
| [`src/execution/`](src/execution) | İşlem yürütücüsü ve BudZKVM ana makinesi |
| [`src/registry/`](src/registry) | İzinsiz teminat kayıt defteri (doğrulayıcı · denetleyici · aktarıcı · depolama) ve kesinti |
| [`src/core/`](src/core) | Hesaplar, bloklar, işlemler, zincir yapılandırması, genesis |
| [`src/mempool/`](src/mempool) | Kabul denetimi ve imza öncesi ucuz reddetme |
| [`src/network/`](src/network) | libp2p yığını, tel protokolü, eş puanlama ve yasaklar |
| [`src/crypto/`](src/crypto) | Ed25519, BLS12-381, ML-DSA-87 (yalnızca hesap bileşeni), SLH-DSA (kök anahtar), BUDL ([`crates/budl`](crates/budl)), LMS, PKCS#11 |
| [`src/rpc/`](src/rpc) | JSON-RPC: ayrık genel/operatör dinleyicileri, kimlik doğrulama, IP başına kota, CORS |
| [`src/tokenomics/`](src/tokenomics) | `$BUD` arzı, yakım takvimi, hak ediş, doğrulayıcı ödülleri |

### Birleştirilebilir katmanlar

| Katman | Bu depoda | Ne olduğu |
| --- | --- | --- |
| **BudZero** | [`budzero/`](budzero), [README](budzero/README.md) | ZK yerlisi sanal makine: belirlenimli ISA, gaz ölçümlü VM, derleyici ve bir Plonky3 STARK kanıtlayıcı/doğrulayıcı |
| **B.U.D.** | [`src/storage/bud3/`](src/storage/bud3) · [`src/storage/`](src/storage) | Broad Universal Database: kendi kendini doğrulayan BOF-1 nesne deposu, RaptorQ çeşme parçaları, belirlenimli sıkıştırma, Merkle saklama kanıtları ve erişim kademeli şifreleme |
| **AI inference layer** | [`src/ai_inference/`](src/ai_inference) | Kapalı devre yapay zeka katmanı: model kayıt defteri, operatör hesaplama teminatı, çaba kademeleri, Pollen ile kapılanan veri erişimi, algı beyanları (V3), SocialFi çıktı köprüsü. Zincir dışı çalışma alanı: [`crates/ai-inference/`](crates/ai-inference) |
| **Pollen** | [`src/pollen/`](src/pollen) | Rıza ile kapılanan veri pazarı, izinler, şifreleme ve yapay zeka katmanının geçmek zorunda olduğu kapı |
| **BNS** | [`src/bns/`](src/bns) | `.bud` adlandırması: kayıt, alt alanlar, içerik ve depolama kayıtları |
| **Wallet Core** | [`crates/wallet-core/`](crates/wallet-core), [README](crates/wallet-core/README.md) | BIP39 + SLIP-0010 Ed25519 türetimi ve işlem imzalama. Bir cüzdandır, aktarıcı değildir |

### Destek ağaçları

| Yol | İçerik |
| --- | --- |
| [`crates/`](crates) | Bağımsız çalışma alanları: wallet-core, budlum-explorer, ai_inference, note-packing |
| [`docs/`](docs) | Başvuru belgeleri: ARCHITECTURE, SPECIFICATION, SECURITY, CONTRIBUTING, NOTICE |
| [`config/`](config) | Devnet / testnet / mainnet profilleri ve genesis şablonları |
| [`xtask/gates/`](xtask/gates) | CI kapıları; her biri kendi kendini sınar ([Mühendislik standartları](#mühendislik-standartları)) |
| [`kani/`](kani) · [`fuzz/`](fuzz) | Model denetleme koşum takımları ve fuzz hedefleri ([fuzz README](fuzz/README.md)) |
| [`benches/`](benches) | İmza doğrulama, Merkle ve tek düğüm verim ölçümleri |
| [`ops/`](ops) | systemd birimi, Prometheus yapılandırması, yedekleme/geri yükleme tatbikatı |
| [`proto/`](proto) | Protobuf tel şemaları |
| [`supply-chain/`](supply-chain) | `cargo-vet` denetim kayıtları |

### Kökte kalan dosyalar

| Dosya | Neden kökte kalıyor |
| --- | --- |
| `Cargo.toml` · `Cargo.lock` · `build.rs` | Cargo paket kökü: çekirdek crate, ölçümleri ve yol bağımlılıkları (`budzero/*`, `crates/*`) buradan çözülür |
| `rust-toolchain.toml` | rustup çalışma dizininden yukarı yürür ve dosyayı burada bulmak zorundadır |
| `buf.yaml` | Protobuf çalışma alanı kökü, `proto/` ile eşleşir (Repo Lint kapısı `buf`u kökten çalıştırır) |
| `flake.nix` · `flake.lock` | Nix flake keşfi yalnızca kökte olur |
| `README.md` | GitHub depo ana sayfasını kökteki README'den oluşturur |
| `LICENSE.md` | GitHub lisans tespiti, `cargo-deny` ve `license-consistency` kapısı dosyayı kökten okur |
| `.gitignore` · `.gitleaks.toml` | Git ve gitleaks yapılandırmaları kökten çözer |

BudZero kendi başına bir Cargo çalışma alanıdır. Kökteki Nix kabuğunu ve kökteki `cargo-deny` politikasını kullanır; yalnızca ayrı bir çalışma alanının paylaşamadığı dosyaları tutar ve her biri bir denetimle köke bağlıdır:

| BudZero dosyası | Neden var | Köke ne bağlar |
| --- | --- | --- |
| `budzero/Cargo.lock` | Çalışma alanının kendi çözümü, `--locked` ile derlenir | `tree-pin` ve kök politikasıyla kilit dosyası başına `cargo-deny` ve OSV taramaları |
| `budzero/rust-toolchain.toml` | BudZero tek başına derlenirken rustup en yakın dosyayı okur | `docker-toolchain-matches-pin` kök kanalını şart koşar |
| `budzero/osv-scanner.toml` | osv-scanner taradığı kilit dosyasının yanındaki yapılandırmayı okur | Bir test her girdinin kelimesi kelimesine bir kök girdisi olmasını şart koşar |
| `budzero/LICENSE` | Çalışma alanıyla gelen lisans metni | `license-consistency` kök metnini şart koşar |

Konteyner ve lisans bildirim dosyaları ağaç içine taşındı: `ops/Dockerfile`,
`ops/docker-compose*.yml` (derleme bağlamı kökte kalır), `docs/NOTICE`.

### İlgili depolar

| Depo | Amaç |
| --- | --- |
| [budlum-xyz/budlum.com](https://github.com/budlum-xyz/budlum.com) | Proje web sitesi |
| [budlum-xyz/budlum.xyz](https://github.com/budlum-xyz/budlum.xyz) | Marka ve tasarım sistemi |

---

## Başlarken

### Ön koşullar

- **Rust 1.97.1**: [`rust-toolchain.toml`](rust-toolchain.toml) içinde sabitlenmiştir; `rustup` bunu kendiliğinden seçer
- **protoc** (Protocol Buffers derleyicisi): `apt install protobuf-compiler` veya `brew install protobuf`
- İsteğe bağlı: [Nix](https://nixos.org), `nix develop` tüm araç zincirini [`flake.nix`](flake.nix) dosyasından kurar

### Derleme ve test

```bash
git clone https://github.com/budlum-xyz/budlum.git
cd budlum

cargo build --release              # cekirdek dugum
cargo test --lib                   # cekirdek test paketi

# BudZero / BudZKVM kendi çalışma alanıdır
cargo test --manifest-path budzero/Cargo.toml --workspace
```

Bir pull request açmadan önce CI'ın çalıştırdığı denetimlerin aynısını çalıştırın:

```bash
cargo run --manifest-path xtask/tools/Cargo.toml -- pre-push   # fmt + clippy, sabitlenmis arac zinciri
```

### Derleme özellikleri

| Özellik | Varsayılan | Etki |
| --- | --- | --- |
| `p2p-mdns` | - | Yalnızca devnet için yerel eş keşfi. mDNS uyarıları erişilemez kalsın diye sürüm derlemelerinden bilerek çıkarılmıştır |

Hiçbir özellik bir imza arka ucu seçmez. Zincirin okuduğu her şema her zaman derlenir;
hangilerinin canlı olduğuna genesis içine yazılan şema tablosu karar verir, böylece aynı
zincirin iki derlemesi bir imza hakkında anlaşmazlığa düşemez. `cargo build --all-features`
komutunun **başarılması beklenir**; CI'nın özellik kanaryası (`cargo check --all-features`)
bir özellik kombinasyonu bozulduğunda derlemeyi düşürür; böylece koruma sessizce çürüyemez.

---

## Düğüm çalıştırma

### Devnet, tek düğüm

```bash
cargo run --release -- --network devnet
```

### Devnet, dört düğüm + Prometheus

```bash
docker compose -f ops/docker-compose.yml up   # bkz. ops/docker-compose.yml
cargo run --manifest-path xtask/tools/Cargo.toml -- devnet-multinode-smoke
```

### Profilden çalıştırma

```bash
cargo run --release -- --config config/devnet.toml
```

Profiller [`config/`](config) altında yaşar: [`devnet.toml`](config/devnet.toml),
[`testnet.toml`](config/testnet.toml), [`archive.toml`](config/archive.toml) ve
[`mainnet.toml`](config/mainnet.toml) tören şablonu. Ana ağ genesis'i
**başlatılamaz bir şablondur**: önyükleme eşleri, DNS tohumları ve tahsisler yer
tutucudur ve kapalı biçimde başarısız olan bir koruma bunları reddeder. Böylece kimse
bir tören dosyasına karşı yanlışlıkla "ana ağ" başlatamaz.

### Testnet

Testnet profilinin zincir kimliği `45261`, ağ imzası `BDLT`'dir. Bu yapılandırma,
herkese açık bir ağın açıldığının **kanıtı değildir**. İşletmecilerin önce
açılış kapısını (kanıt kaydı: [docs/audit/LAUNCH_GATES.md](docs/audit/LAUNCH_GATES.md)), genesis törenini ve uç nokta
kurulumunu tamamlaması gerekir. Yerel prova için:

- **Cüzdan oluşturun:** `bud wallet create --key-file ./secrets/wallet.json`
  (24 kelime; bir parola seçin). Komut satırı cüzdanı bu tohumun altında bir ML-DSA-87
  anahtarı tutar. Hesap politikası ([`src/crypto/auth_policy.rs`](src/crypto/auth_policy.rs))
  varsayılan profili tanımlar: bir klasik anahtar, hash tabanlı bir cihaz anahtarı ve bir
  ML-DSA-87 bileşeni; SLH-DSA kök anahtarı günlük tohumdan ayrı tutulabilir. Komut satırı
  cüzdanı henüz bir politika hesabı yazmaz. **Tek bir tohum hırsızlığa karşı koruma
  sağlamaz:** kelimeleri elinde tutan, onlardan türetilen her anahtarı elinde tutar.
- **BUD istemeden önce musluk istemcisini derleyip çalışan düğümde sınayın:**
  yapılandırılmış aktarım 100 BUD'dur. Kaynak kodda yer alan yerel komut:
  `budlum-faucet request --url http://127.0.0.1:28600 --address
  0x<64-onaltılık-karakter-adres>`. İstemci önce hesap işi sorgusunu alıp
  çözmelidir; yalnız adres içeren POST geçerli bir katılım yöntemi değildir.
  Yayımlanmış genel musluk adresi yoktur; bkz. [ön koşullar](docs/TESTNET.md#use-the-testnet).
- **Doğrulayıcı olun:** Önce anahtar oluşturun, sonra yeterli teminat ve ücret
  ile `bud --rpc-url http://127.0.0.1:28545 --signing-chain-id 45261 validator
  join --key-file ./secrets/testnet-validator.key --stake-bud 1000` çalıştırın;
  bkz. [doğrulayıcı kılavuzu](docs/VALIDATOR_GUIDE.md).
- **Delegasyon:** `bud delegate --key-file ./secrets/wallet.json --validator
  0x<doğrulayıcı-adresi> --amount-bud <tutar>` komutuna imza zinciri kimliğini
  ekleyin; bkz. [delegasyon kılavuzu](docs/DELEGATION.md).
- **Düğüm:** `budlum-core --config config/testnet.toml` komutundan önce anahtar,
  eş ve genesis dosyalarını [işletmeci notlarına](docs/TESTNET.md) göre kurun.

İmza atan her komut, tekrar alanını `--signing-chain-id 45261` ile adlandırır (`45260` ana
ağ, `45262` devnet). Bu bayrağın varsayılanı yoktur ve düğümün `bud_chainId` yanıtı yalnızca
onunla karşılaştırılır: bir tohum her ağda aynı adresi kontrol ettiği için zincir kimliğini
düğüm seçseydi imzanızın hangi ağda geçerli olacağını da düğüm seçmiş olurdu.

Uç noktalar, parametreler ve yerel prova için [docs/TESTNET.md](docs/TESTNET.md); ana ağ öncesi
kapılar için [docs/MAINNET_READINESS.md](docs/MAINNET_READINESS.md).

### Düğüm rolleri

`--role` bir düğümün hangi profille çalışacağını seçer: `validator`, `sentry`, `seed`,
`rpc`, `archive` veya `relayer`. Her birinin maruz kalma yüzeyi ve gerekli garanti kümesi
farklıdır; bkz. [docs/VALIDATOR_ROLES.md](docs/VALIDATOR_ROLES.md). `relayer` düğüm içi
zincirler arası aktarım işçisini çalıştırır (doğrulayıcılar da çalıştırır), tam depolama
tutar ve hiçbir açık dinleyici açmaz.

> [!IMPORTANT]
> **Kilitli çift kesinlikte doğrulayıcı anahtarları:** imza şeridindeki bir doğrulayıcı
> bir BLS anahtarı ve bir BUDL anahtarı, iş şeridindeki bir doğrulayıcı bir LMS anahtarı
> kaydeder. Ana ağın bunlar için donanım isteyip istemeyeceğine dış denetimde karar
> verilir ve burada böyle bir iddia yoktur. Ana ağ profili bugün diske dayalı
> `ValidatorKeys` kabul etmez; düğüm başlamayı reddeder.

### İşletme

Ölçümler Prometheus biçiminde sunulur (varsayılan `:9090`; toplama yapılandırması
[`ops/prometheus.yml`](ops/prometheus.yml) içinde). Bir systemd birimi
[`ops/budlum-core.service`](ops/budlum-core.service) altında verilmiştir ve
`cargo run --manifest-path xtask/tools/Cargo.toml -- backup-drill` anlık görüntü
yedekleme/geri yükleme yolunu uçtan uca çalıştırır (`SOURCE_DB` ve `BACKUP_DIR`
değişkenlerini ayarlayın): ihtiyacınız olmadan önce çalıştırın.

---

## JSON-RPC

Düğüm, `bud_` ad alanlı bir JSON-RPC API'sini **iki ayrı dinleyici** üzerinden sunar:
genel olan (zincir okumaları, işlem gönderimi) ve geri döngüye bağlı operatör olanı
(düğüm denetimi, anahtar işlemleri, eş yönetimi). Bunları ayırmak, açığa çıkmış bir
genel portun, işleyicinin nasıl yazıldığından bağımsız olarak bir operatör metoduna
ulaşamaması demektir.

```bash
curl -s -X POST http://127.0.0.1:8545 \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"bud_getStatus","params":[]}'
```

API; zincir ve hesap durumunu, blokları, işlemleri ve makbuzları, doğrulayıcı kümesini ve
kesinti geçmişini, alan taahhütlerini ve uzlaşma bilgisini, köprü yaşam döngüsünü, BNS
çözümlemesini, Pollen pazarını, yapay zeka çıkarım yaşam döngüsünü ve düğüm sağlığını
kapsar. Dinleyici başına kimlik doğrulama gereksinimleriyle birlikte tam metot listesi
[SPECIFICATION.md bölüm 3.3](docs/SPECIFICATION.md) içindedir.

Aynı ağaçta asgari bir CLI istemcisi de bulunur:

```bash
cargo run --bin bud -- query balance <adres>
cargo run --bin bud -- query block latest
cargo run --bin bud -- --signing-chain-id 45261 tx send --to <adres> --amount <n> --priv-key <hex-tohum>
```

Imza atan her komut `--signing-chain-id` alir (`45260` mainnet, `45261` testnet, `45262`
devnet). Imzanin tasidigi tekrar-oynatma alaninin tek kaynagi budur: dugumun
`bud_chainId` yaniti bu degerle karsilastirilir ve uyusmazlik imza harcanmadan once
reddedilir; cunku bir tohum her agda ayni adresi kontrol eder ve zincir kimligini secen
bir dugum, isleminizin nerede gecerli olacagini secmis olur.

---

## Mühendislik standartları

Budlum'un CI'ı bir formalite değildir; projenin güven yerine kullandığı mekanizmadır.
Her pull request; çekirdek derleme, BudZero, belirlenimlilik, güvenlik denetimi, tedarik
zinciri, fuzzing, Miri, semver ve daha fazlası için ayrılmış iş akışlarında tüm kapı
kümesini çalıştırır.

**Kapıların olağanın ötesinde zorladıkları:**

- **`fmt` ve `-D warnings` ile `clippy`**, sabitlenmiş 1.97.1 araç zincirine karşı; ayrıca
  ayrı bir pedantic/nursery **cırcırı**: uyarı sayısının depoda kayıtlı bir taban çizgisi
  vardır ve yalnızca azalabilir. Bir koşuyu geçirmek için taban çizgisini yükseltmek
  düzeltme değil, kusur sayılır.
- **Belirlenimlilik.** Durum kökleri ve blok özetleri yeniden üretilebilir olmak
  zorundadır. Ayrı bir kapı, hiçbir özet fonksiyonunun sırasız bir koleksiyonu
  gezmediğini kanıtlar; durum kökü yolundaki bir `HashMap`, iki düğümün anlaşmazlığa
  düşmesini bekleyen bir zincir durmasıdır ve kapı bunu inceleme anında yakalar.
- **Rozet denetimi.** CI'da rozet kapısı test sayısını o koşunun çıktısıyla,
  Rust sürümünü `rust-toolchain.toml` ile, lisansı `Cargo.toml` ile ve CI
  rozetini dal ve olay filtresiyle karşılaştırır. Bu sayfadaki sabit sayı,
  güncel testnet CI sonucunun veya açılış onayının kanıtı değildir.
- **Testler gerçekten test olmalıdır.** Bir kapının zorunlu ilan ettiği her ad, gerçekten
  `#[test]` taşıyıp taşımadığına karşı denetlenir; aksi halde sessizce var olmayı bırakmış
  zorunlu bir test sonsuza dek geçerdi.
- **Biçimsel yöntemler.** [Kani](kani) aritmetik değişmezleri model denetler; `cargo fuzz`
  hedefleri tel serisizleştirmesini kapsar; Miri paketi tanımsız davranış tespiti altında
  çalıştırır.
- **Tedarik zinciri.** `cargo-deny`, `cargo-audit`, `cargo-vet`, `osv-scanner`, Grype, SBOM
  üretimi, iş akışlarının kendisi üzerinde `zizmor` ve `actionlint`. Eylemler SHA ile
  sabitlenmiştir; tek git bağımlılığı tam revizyonla sabitlenmiş, gerekçesi ağaç içine
  kaydedilmiş ve **yamanın kendisi vendor edilmiş kaynakta doğrulanmıştır**, çünkü bir git
  bağımlılığındaki sürüm numarası bir addır, kanıt değil.

**Geri kalanı anlamlı kılan iki kural:**

1. **Hiçbir kapı boş olamaz.** Her kapı bir `--self-test` uygular: gerçek bir ihlal
   enjekte eder ve kapı bunu yakalamazsa başarısız olur. Başarısız olabildiğini
   kanıtlayamayan bir kapı, kapı değildir; CI kanaryayı denetimin yanında çalıştırır.
2. **Hiçbir kapı öksüz olamaz.** Hiçbir iş akışının çağırmadığı bir kapı derlemeyi adıyla
   düşürür. Ya bağlanır ya silinir; sayı şişirerek ağaçta oturmasına izin verilmez.

Bastırmalar iş akışının parçası değildir. `#[allow(...)]`, `#[ignore]`, `|| true` ve taban
çizgisi şişirme, yeşil bir derlemenin anlamını yitirmesinin yollarıdır ve burada hiçbiri
düzeltme olarak kabul edilmez.

---

## Güvenlik

Güvenlik açıklarını **özel olarak** bildirin: bkz. [SECURITY.md](docs/SECURITY.md).
Konsensüs güvenliğini, yürütme belirlenimliliğini, ağı, depolama bütünlüğünü, kriptografiyi
veya doğrulayıcı anahtar işlemesini etkileyen hiçbir şey için lütfen herkese açık bir konu
açmayın.

Sertleştirme süreklidir ve düşmancadır. Bugün kodda zorlanan şeylerden bir örnek:

- **Köprü.** Bir mint işlemi `bridge_payload_hash(asset_id, amount)` değerini yeniden
  türetir ve eşleşen bir `Locked` durumu ile sınırlı, yeniden hesaplanmış bir kanıt ister.
  Sekiz haneli birkaç köprü kaybının arkasındaki sınıf olan kaynak tutarı karışıklığı,
  gelenekle değil yapısal olarak reddedilir.
- **Konsensüs sınırları.** Reorg derinliği, blok boyutu ve kesinleşmiş kontrol noktası
  çakışmasının her biri, katmanları birbirine bağlayan derleme zamanı bir doğrulamayla
  tek bir sabit tarafından zorlanır; böylece çatal seçimi ile durum makinesi farklı
  sınırlar uygulayamaz.
- **Canlılık ve kesinti.** Hapsedilmiş bir doğrulayıcı, imzalaması yasak olan bloklar için
  kesinti süresi biriktirmeyi durdurur ve her canlılık yolunun aynı doğrulayıcı kümesini
  gördüğü doğrulanır.
- **Anahtarlar.** BLS anahtar çifti yüklemesi G2 kodlamasını ve `pk = g·sk` eşitliğini
  doğrular. Ana ağ doğrulayıcı imzalaması yalnızca PKCS#11 iledir. İmza doğrulama
  fonksiyonları gerçek çağrı yerleri için denetlenir, çünkü doğru ama çağrılmayan bir
  `verify_*` hiçbir şey zorlamaz.
- **RPC.** Genel kimlik doğrulama, sabit zamanlı bir API anahtarı karşılaştırması, IP
  başına kotalar ve açık bir CORS izin listesiyle kapalı biçimde başarısız olur.
- **Varsayılan olarak kapalı başarısızlık.** Bir garantinin henüz kanıtlanamadığı yerde,
  yani çıkarım kanıtı doğrulaması ve üretim derinliğinde BudZKVM `VerifyMerkle`: yol
  iyimser biçimde açık bırakılmaz, **devre dışı bırakılır**. Bunların listesi örtük
  bırakılmak yerine [docs/](docs) altındadır.

**Hiçbir harici denetim yapılmamıştır.** Yukarıdakilerin hiçbiri bunun yerine geçmez ve bu
depoda hiçbir yerde "denetlenmiş" iddiası yapılmaz.

---

## Proje durumu

**Kuantum güvenliği, güncel basamak (İ-0):** Budlum kuantum tehdidine eksiksiz bir planla yaklaşır. Her katmanın tanımlı bir çözümü, ölçütü ve tamamlanma kapısı vardır. Budlum cüzdan çekirdeği bugün NIST FIPS 204 ML-DSA-87 ile imza atar. <!-- claim:S-I0 -->
Budlum kesinliği, iki ayrı doğrulayıcı şeridinin hash tabanlı imzalarına dayanacak biçimde tasarlanmıştır. Bu imzaların güvenliği, iki farklı hash ailesinin ikinci ön görüntü direncine indirgenmek üzere tasarlanmıştır. İndirgeme henüz yazılmamış ve denetlenmemiştir. <!-- claim:L-LDF-02 -->
Budlum, kuantum bilgisayarlara karşı güvenli olduğunu iddia etmez. Hangi parçanın hangi varsayıma dayandığını ve hangisinin henüz kanıtsız olduğunu açıkça yazar. <!-- claim:L-CLAIMS-01 -->
Kilitli çift kesinliğin herkese açık testnet ya da ana ağ kanıtı ve dış denetimi yoktur; tasarım kaydı [`docs/pq/LDF_DESIGN.md`](docs/pq/LDF_DESIGN.md) dosyasındadır. <!-- claim:L-LDF-01 -->
İddiaların kaydı, her birinin kanıtı ve hangi basamağı gerektirdiği [`docs/pq/CLAIMS.md`](docs/pq/CLAIMS.md) dosyasındadır; yalnızca ulaşılan basamağın cümlesi kullanılır.

**Depoda bulunan uygulamalar ve testler, herkese açık testnet onayı değil:**
PoW/PoS/PoA/BFT motorları, melez kesinlik <!-- claim:L-FINALITY-01 -->, kilitli çift kesinlik kütüphanesi <!-- claim:L-LDF-01 -->, domain
bağdaştırıcıları, köprü kodu, teminat kaydı, BudZero kanıtlayıcısı, B.U.D.
depolama modülleri, BNS, pazar ve SocialFi modülleri, EVM zincir bağdaştırıcısı,
tokenomi ve anlık görüntüler depoda bulunur. Kodun varlığı; köprünün, birleşik
B.U.D. üretim yolunun, ortamlar arası yürütmenin veya fiziksel cihazlarla
testnet provasının geçtiği anlamına **gelmez**. Gereken kanıtlar için
açılış kapısı kaydına ([docs/audit/LAUNCH_GATES.md](docs/audit/LAUNCH_GATES.md)) bakın.

**Bilerek etkinleştirilmemiş ve bu durum değişirse kırılan testlerle sabitlenmiş:** zincir
üstü yapay zeka çıkarım kanıtı *doğrulaması* ([durum](docs/AI_VERIFICATION_STATUS.md)) ·
üretim derinliğinde BudZKVM `VerifyMerkle`.

**İddia edilmeyen:** protokolün TLA+ ile biçimsel doğrulaması · eksiksiz bir ZK gizlilik
katmanı · tam zincir üstü yapay zeka yürütmesi · Ed25519 PKCS#11 ötesinde satıcı yerlisi
BLS/PQ HSM desteği · harici bir güvenlik denetimi · başlatılmış bir ana ağ.

Ayrım önemlidir: ikinci grup, var olan ve bilerek kapatılmış, kapının başında bekleyen
başarısız bir testi olan koddur. Üçüncü grup ise yapılmamış iştir ve bu sayfa aksini ima
etmeyecektir.

**Yürütme ortamları: motor ya da model.** Dört ortam tek bir gaz ve durum arayüzünü paylaşır,
ama aynı ölçüde gerçek değildir. Bir *motor*, kullanıcının dağıttığı kodu yürütür; bir *model*
kodu kabul edip saklar ve yalnızca yerleşik işleyicileri çalıştırır.

| Ortam | Motor ya da model | Bugün ne çalışır |
| --- | --- | --- |
| EVM (`0x01`) | Motor | Prague işlem kodu kümesinin bir alt kümesini yorumlayan ağaç içi yorumlayıcı, dağıtılmış bayt kodunu yürütür |
| WASM (`0x02`) | Model | Modüller doğrulanır ve saklanır; yerleşik CosmWasm biçimli işleyiciler (CW20, CW721, evrensel çağrılar) çalışır, dağıtılmış sözleşme kodu çalışmaz |
| SVM (`0x03`) | Model | ELF programları doğrulanır ve saklanır; yerleşik programlar (System, SPL Token, Token-2022, Memo, evrensel çağrılar) çalışır, dağıtılmış programlar için SBPF yorumlayıcısı yoktur |
| Move (`0x04`) | Model | Çerçevenin bir alt kümesi (`aptos_account`, `coin`, `fungible_asset`, `randomness`) yerel olarak çalışır; dağıtılmış modül bayt kodu yürütülmez |

Her ortamın uyguladığı sınırlar [`docs/EXECUTION_LIMITS.md`](docs/EXECUTION_LIMITS.md) dosyasındadır.

**Dış kesinlik bağdaştırıcıları: ağ ya da aile modeli.** İki bağdaştırıcı, Ethereum eşitleme
kurulu ve Tendermint commit, *ağ* sınıfındadır: her biri o ağın kaynağı belirtilmiş üç gerçek
vektörüyle denetlenir. Diğer her bağdaştırıcı bir *aile modelidir*: kendi konsensüs ailesinin
kurallarını kurulmuş veriler üzerinde doğrular ve canlı bir ağın tel biçimini kabul ettiğini
iddia etmez. Her bağdaştırıcının sınıfı, yeni bir aile için varsayılan olmadan,
[`src/cross_domain/external/wire_compatibility.rs`](src/cross_domain/external/wire_compatibility.rs)
dosyasında belirlenir.

---

## Belgeler

| Belge | Kapsamı |
| --- | --- |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Başvuru atlası: sistem, güven sınırı, köprü, EVM doğrulama, anlık görüntü, STARK, yönetişim ve tokenomiyi kapsayan 80 diyagram |
| [SPECIFICATION.md](docs/SPECIFICATION.md) | Protokol belirtimi: konsensüs, doğrulayıcı ekonomisi, ağ protokolü, BLS kesinliği, JSON-RPC yüzeyi, anlık görüntü biçimi |
| [SECURITY.md](docs/SECURITY.md) | Açıklama politikası, desteklenen sürümler, bir raporda nelerin bulunması gerektiği |
| [CONTRIBUTING.md](docs/CONTRIBUTING.md) | Geliştirme kurulumu, PR beklentileri, konsensüs ve yürütme değişiklikleri için kurallar |
| [CODE_OF_CONDUCT.md](docs/CODE_OF_CONDUCT.md) | Topluluk beklentileri |
| [docs/VALIDATOR_ROLES.md](docs/VALIDATOR_ROLES.md) | Düğüm rolleri ve işletme gereksinimleri |
| [docs/AI_VERIFICATION_STATUS.md](docs/AI_VERIFICATION_STATUS.md) | Yapay zeka katmanının tam olarak neyi doğrulayıp neyi doğrulamadığı |
| [docs/STORAGE.md](docs/STORAGE.md) | Tek depolama sistemi (B.U.D.), yapım aşamasında |
| [budzero/ARCHITECTURE.md](budzero/ARCHITECTURE.md) | BudZKVM ISA, VM, kanıtlayıcı ve doğrulayıcı tasarımı |
| [docs/standards/README.md](docs/standards/README.md) | Açık standartlar: güvence paketi, kesinlik sertifikası ve dahil olma kanıtı, kesinlik okuma yüzeyi, test vektörleriyle |
| [docs/audit/LAUNCH_GATES.md](docs/audit/LAUNCH_GATES.md) | Testnet açılış kapıları ve her birinin kanıtı |
| [docs/audit/FINDINGS.md](docs/audit/FINDINGS.md) | Ağacın ele aldığı her bulgu, durumu ve testi |
| [docs/audit/THREAT_MATRIX.md](docs/audit/THREAT_MATRIX.md) | Arıza biçimleri, her birine karşı denetim ve işletmecinin onu nasıl gördüğü |
| [docs/pq/THREAT_MODEL.md](docs/pq/THREAT_MODEL.md) | İmza ve hash seçimlerinin dayandığı saldırgan modeli ve hangi hesapların bir kurtarma anahtarına bağlı olduğu |

---

## Katkı

Katkılar hoş karşılanır. Önce [CONTRIBUTING.md](docs/CONTRIBUTING.md) dosyasını okuyun;
konsensüs ve yürütme değişiklikleri için araçlardan daha yüksek bir çıta koyar ve nedenini
açıklar.

Kısa hâli:

1. İtmeden önce `cargo run --manifest-path xtask/tools/Cargo.toml -- pre-push` çalıştırın.
   Biçimlendirme elle tahmin edilmez. `-- install-hook` bunu `git push` akışına bağlar.
2. Yeni davranış, düzeltmeden önce başarısız olduğu gözlenmiş bir testle gelir.
3. Değişikliğiniz bir CI kapısını kırmızıya çevirirse bulgu kapıdır. Nedeni düzeltin,
   sinyali susturmayın.

---

## Lisans

**PolyForm Shield License 1.0.0** ile lisanslanmıştır: bkz. [LICENSE.md](LICENSE.md).

PolyForm Shield, Budlum ile ya da lisans verenin Budlum'u kullanarak sunduğu herhangi bir
ürünle **rekabet eden bir ürün sunmak dışında** her kullanıma izin verir. Kaynak okunabilir,
değiştirilebilir ve yeniden dağıtılabilir kalır; yalnızca rakip ürünler dışlanmıştır.

> Zorunlu Bildirim: Copyright budlum-xyz (https://github.com/budlum-xyz)
