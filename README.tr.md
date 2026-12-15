![Budlum](assets/budlum-konsensuslerin-konsensusu.png)

# Budlum

**Budlum, konsensüslerin konsensüsüdür.** Her konsensüs Budlum'a bir alan
(domain) olarak katılır: PoW, PoS, PoA, BFT, ZK, DAG, PoH ve alan ispatı
(proof-of-space) ağları ile EVM, Bitcoin benzeri ve Cosmos zincirleri gibi dış
zincirler kendi kurallarını ve kendi doğrulayıcılarını korur. Budlum onların
konsensüsünün yerine geçmez. Her alanın kesinlik kanıtını doğrular, her alanın
kesinleştirdiğini tek bir `GlobalBlockHeader` içinde kaydeder ve değerin ve
verinin alanlar arasında aracısız taşınmasını sağlar. Merkezde birbirini
denetleyen iki yerel konsensüs şeridi çalışır: bir kontrol noktası ancak iki
şerit de imzaladığında kesinleşir ve alanlar bu kontrol noktasını kendi
kesinlikleriyle ek ve bağımsız onay olarak geri yankılar. Bütün Web3
ekosistemleri tek bir ortak yapıda buluşur: her şey kanıtlanır, bütün veri
paylaşılabilir.

[![CI](https://github.com/budlum-xyz/budlum/actions/workflows/ci.yml/badge.svg?branch=consensus-of-consensuses&event=push)](https://github.com/budlum-xyz/budlum/actions/workflows/ci.yml?query=branch%3Aconsensus-of-consensuses+event%3Apush)
[![Tests](https://img.shields.io/badge/tests-6130%20lib-blue)](https://github.com/budlum-xyz/budlum/actions/workflows/ci.yml?query=branch%3Aconsensus-of-consensuses+event%3Apush)
[![Rust](https://img.shields.io/badge/rust-1.97.1-orange?logo=rust)](rust-toolchain.toml)
[![License](https://img.shields.io/badge/license-PolyForm%20Shield%201.0.0-blue)](LICENSE.md)

[Mimari](docs/ARCHITECTURE.md) · [Tanım](docs/SPECIFICATION.md) · [Güvenlik](docs/SECURITY.md) · [Katkı](docs/CONTRIBUTING.md) · [English](README.md)

> **Durum: Testnet (zincir kimliği `45261`).** Ana ağ yoktur. Kod bağımsız
> denetimden geçmemiştir. Testnet durumu sıfırlanabilir. Buradaki hiçbir şey
> yatırım tavsiyesi veya gelecekteki bir değerin sözü değildir.

## Her konsensüs nasıl alan olarak bağlanır

Budlum'un ilk işi budur: konsensüsleri, her birini bir alana dönüştürerek
birleştirir. Alan kendi konsensüsünü korur; Budlum bir olguyu hangi
konsensüsün ürettiğini değil, o olgu için hangi kesinlik kanıtının geçerli
olduğunu sorar.

```mermaid
flowchart LR
  subgraph Domains["Alanlar, her biri kendi konsensüsüyle"]
    POW["PoW"]
    POS["PoS"]
    POA["PoA"]
    BFT["BFT"]
    ZK["ZK"]
    MORE["DAG · PoH · PoSpace"]
    EXT["Dış zincirler<br/>EVM · Bitcoin benzeri · Cosmos"]
  end
  ADP["Her alan için kesinlik adaptörü<br/>kanıtı doğrular"]
  REG["Taahhüt kaydı<br/>tek GlobalBlockHeader"]
  HUB["Merkez kontrol noktası<br/>Kilitli Çift Finalite"]
  FACT["Olgular ve bağlama kanıtları<br/>değer ve veri alanlar arasında taşınır"]
  Domains -->|taahhüt + kesinlik kanıtı| ADP --> REG --> HUB
  HUB -->|alanın kendi kesinliğiyle yankı| Domains
  REG --> FACT
```

1. **Kayıt.** Alan, konsensüs türü ve onu yargılayacak kesinlik adaptörüyle
   zincire kaydedilir (`SettlementTx::RegisterDomain`). Dış ağlar kendi
   kapılarını (`TransactionType::ExternalDomain`) ve bir
   `ExternalFinalityAdapter` kullanır. Bkz. `docs/DOMAIN_ADAPTER_GUIDE.md`.
2. **Kendi kurallarıyla kesinleşme.** Alan bloklarını kendi konsensüsü nasıl
   diyorsa öyle üretir ve kesinleştirir: iş, pay, yetki, BFT çoğunluğu ya da
   sıfır bilgi kanıtı. Üreticisi kesinleşmiş bloğu bir `DomainCommitment`
   hâline getirir: yükseklik, durum kökü ve kesinlik kanıtı.
3. **Taşıma.** Taahhüt merkez bloğuna `SettlementTx::SubmitCommitment` olarak
   girer. Blok önericisi onu toplar, her kullanıcı taşıyabilir ve teminat
   gerekmez: kararı kanıt verir.
4. **Doğrulama.** Merkez o alanın adaptörünü (`src/domain/finality_adapter.rs`)
   çalıştırır ve kanıtlayamadığı her şeyi reddeder. Yalnızca doğrulanmış
   taahhüt, kökü her `GlobalBlockHeader` tarafından taahhüt edilen taahhüt
   kaydına girer.
5. **Yankı.** Alan, merkez kontrol noktasını ve LDF sertifikasının özetini
   kendi bir sonraki bloğuna yazar (`HubEcho`) ve kendi kurallarıyla
   kesinleştirir. Her yankı kontrol noktasının kesinlik derecesini yükseltir.
6. **Bağlama.** Bir alanın kesinleştirdiği şey bir olguya dönüşür. Bağlama
   kanıtı olguyu alanının kesinliğine bağlar; böylece başka her alan onu
   kullanabilir: köprü basımı, teslim edilen mesaj, içerik kaydı. Bkz.
   `docs/SETTLEMENT.md`.

| Konsensüs | Adaptörünün denetlediği |
|---|---|
| PoW | başlık zinciri, birikmiş iş ve onay derinliği; Bitcoin benzeri zincirlerde SPV |
| PoS | kayıtlı pay kümesi üzerinde BLS sertifikası |
| PoA | kayıtlı yetki kümesinin imzaları |
| BFT | doğrulayıcı kümesi üzerinde BLS onay sertifikası |
| ZK | kayıtlı programdan gelen kanıt |
| DAG, PoH, PoSpace | çoğunluk sertifikası ve türün kendi bağlaması (DAG uçları, PoH ebeveyn bağları, arsa sorgusu) |
| Dış (EVM, Bitcoin benzeri, Cosmos) | `ExternalFinalityAdapter` üzerinden kanıt |

## Farkı ne

- **Kilitli Çift Finalite (LDF).** Merkez iki yerel şeritle çalışır. A şeridi
  pay ispatıdır: blok önerir, kontrol noktasına oy verir. B şeridi zaman
  ispatı tabanlı iş şerididir: sıralı bir gecikme merdiveni yürütür, her
  bloğu kilitler, her kontrol noktasını tasdik eder. B şeridi kilitlemeden
  hiçbir bloğun üstüne blok kurulamaz; iki şeridin ayrı ayrı üçte ikisi
  imzalamadan hiçbir kontrol noktası kesinleşmez. Kesin bir kontrol noktasını
  geri almak için saldırganın **iki şeritte de** en az üçte birlik kesimi çift
  imzaya sürüklemesi gerekir.
- **Bağımlılık değil, yankı.** Ağaç içi PoW, BFT ve PoA alanları ve isteyen
  her dış zincir, merkez kontrol noktasını kendi bloğuna yazar ve kendi
  kurallarıyla kesinleştirir. Her yankı kontrol noktasının kesinlik derecesini
  yükseltir. Kesinlik hiçbir yankıyı beklemez.
- **Aracısız bağlama.** Önerici alanların kesinlik kanıtlarını bloğa taşır,
  kullanıcı kanıtı kendi işlemine ekleyebilir, hedef zincir merkezi kendisi
  doğrular. Teminatlı aktarıcı isteğe bağlı bir hizmettir, zorunluluk değildir.
  Köprü basımı bir şey yatırmadan önce `bridge_payload_hash(asset_id, amount)`
  özetini yeniden türetir.
- **Broad Universal Database (B.U.D.).** Her veri kendi kendini tanımlayan bir
  nesneye, nesne düz metne, metin QR videoya, QR video yeniden özgün içeriğe
  dönüşür. İçerik varsayılan olarak cihazınızda mühürlenir ve yalnızca sizin
  seçtiğiniz kişilere açılır.
- **Emanet yok.** Budlum hiçbir varlığı kasada tutmaz. Değer; doğrulanabilir
  kilit, atomik takas veya uzak hesapla bağlanır.
- **Kesinlikte hash imzaları.** A şeridi SHAKE-256 üzerinde durumlu bir hash
  imzası olan BPQS-2 ile, B şeridi SHA-256 üzerinde LMS ile imzalar; kesinlik
  iki ayrı hash ailesine dayanır. BLS toplamı ek bileşendir; kesinlikte kafes
  imzası yoktur. <!-- claim:L-FINALITY-01 --> Hesaplar Ed25519 **ve**
  ML-DSA-87 **ve** cihaz başına bir hash imzasıyla imzalar. <!-- claim:L-WALLET-01 -->
  Bkz. `docs/pq/`.

## Bir blok nasıl kesinleşir

| Durum | Anlam | Testnette olağan süre |
|---|---|---|
| `in_block` (blokta) | A şeridi önerdi, B şeridi kilitledi | 3 sn |
| `final` (kesin) | İki şerit de kontrol noktasını imzaladı (LDF sertifikası) | yaklaşık 15 ile 30 sn |
| derece | O kontrol noktasını kaç bağımsız konsensüsün yankıladığı: `dual` (LDF), `dual_family` (başka aileden bir yankıyla), `triple`, `triple_family` | BFT ve PoA yankısı yaklaşık 15 ile 30 sn daha; PoW onay derinliğinden sonra |

Tek şeritli "kesin" yoktur. B şeridi kilitleyemezse bloklar `provisional`
(geçici) işaretlenir: işlemler sürer, kesinlik durur, kesinlik isteyen
işlemler bekler. Şerit dönünce bir yakalama kilidi geçici kesiti kapatır;
sessiz kalan şeridin ağırlığı nisap dönene kadar erir.

Değer doğuran veya bırakan, veri silen, anahtar bırakan işlemler ancak
`final` durumunda yürürlüğe girer. Başka zincirlere yüksek tutarlı değer
bırakmak ayrıca farklı bir konsensüs ailesinden yankı ister.

Her saatte bir (testnette 1.200 blok) **derin kilit** iki şeridin hash
imzalarını kalıcı olarak saklar; her derin kilidi bir öncekinin kurulunun
üçte birinden fazlası da imzalamak zorundadır. Hafif istemciler derin
kilitleri izler, aradaki kontrol noktalarını istek üzerine doğrular. Sabit
çapa anahtarı ve soğuk kurul yoktur: şeritlerin dışındaki hiçbir anahtar
kesinlik veremez ya da geçmişi yeniden yazamaz. <!-- claim:L-FINALITY-01 -->

## Mimari

| Katman | İşi | Kod |
|---|---|---|
| Konsensüs Çekirdeği | İki şerit, kilitli blok, LDF sertifikası, derin kilit | `src/consensus/`, `src/chain/`, `src/core/`, `src/registry/`, `crates/bpqs/` |
| Bağlama | Alanlar, kesinlik uyarlayıcıları, yankı, olgular, taşıma | `src/domain/`, `src/cross_domain/`, `src/object_layer/`, `src/unification/`, `src/settlement/` |
| Yürütme | UEL, BudZero zkVM | `src/execution/`, `budzero/` |
| Veri | Broad Universal Database | `src/bud/`, `crates/bud-codec/` |
| Uygulama | BNS, SocialFi, Polen, yapay zekâ | `src/bns/`, `src/socialfi/`, `src/data_market/`, `src/ai/`, `src/ai_inference/` |
| Erişim | RPC, geçit, CLI, SDK, cüzdan | `src/rpc/`, `src/bin/`, `crates/wallet-core/` |

Her blok, modül kökü bütün modüllerin durumunu bağlayan tek bir
`GlobalBlockHeader` (V12) taşır. Doğrulayıcı anahtarları bir PKCS#11
imzalayıcısının arkasında durabilir. Şema için İngilizce README'ye bakın.

## Broad Universal Database

```text
içerik ⇄ nesne (BOF-1) ⇄ metin ⇄ kareler ⇄ QR video ⇄ içerik
```

- **Metin bir tarif değildir.** Verinin kendisidir, düz metin olarak yazılmış
  hâlidir. İçeriğe dönmek için yalnızca açık ve belirlenimci algoritmalar
  gerekir.
- **Saklanan şey** nesnenin simgeleridir; doğrulayıcılara öyle dağıtılır ki
  tutucuların üçte birinden azı kaybolsa da veri kaybolmaz. Metin ve QR video
  istek anında türetilir, hiçbir yerde saklanmaz.
- **Varsayılan mühürlüdür.** Zincir yalnızca şifreli nesnenin özetini görür.
  Bir kişiyle, bir bağlantıyla, bir grupla, tek seferlik, Polen'de satışla
  paylaşabilir veya herkese açabilirsiniz.
- **Silme gerçektir.** NFT yakılınca veri silinir. Başka içerik ona göre fark
  olarak saklanıyorsa önce bir halef seçilir; eski hâl yalnızca zkVM soy
  kanıtı olarak kalır.

## Başlarken

Önkoşullar: Rust (`rust-toolchain.toml` içinde sabit), `protoc`.

```bash
git clone https://github.com/budlum-xyz/budlum.git
cd budlum
cargo build --release
cargo test --lib
cargo test --manifest-path budzero/Cargo.toml --workspace
```

### Testnete katıl

```bash
budlum-core --config config/testnet.toml
```

| Hizmet | Adres |
|---|---|
| P2P tohum | `/dns4/seed1.<TESTNET_DOMAIN>/tcp/5001/p2p/<peer id>` |
| JSON-RPC | `https://rpc.<TESTNET_DOMAIN>` |
| Musluk | `https://faucet.<TESTNET_DOMAIN>` |
| Gezgin API | `https://explorer-api.<TESTNET_DOMAIN>` |

`<TESTNET_DOMAIN>` lansmanda işletmecilerce yayımlanır. Testnet çok cihazlı
bir ağdır: her şeritte en az sekiz doğrulayıcı ve yankı alanlarının kendi
işletmecileri. Tek cihaz kipi yoktur; Garden da birden çok cihaz ister.

### Cüzdan, bakiye, ilk işlem

```bash
bud wallet create --key-file ./secrets/wallet.json
bud faucet request --url https://faucet.<TESTNET_DOMAIN> --address <adresiniz>
bud --rpc-url http://127.0.0.1:18545 --signing-chain-id 45261 tx send \
  --key-file ./secrets/wallet.json --to <alıcı> --amount 1000000
```

Yeni cüzdan bir hesap politikası kurar: Ed25519, ML-DSA-87 ve bu cihaza ait
bir hash imzası anahtarı; politikayı yalnızca SLH-DSA kök anahtarı değiştirir.
Her yeni cihaz (`bud wallet device add`) kendi hash imzası anahtarını ekler.
24 sözcük, kök anahtar dahil hesabın bütün anahtarlarını türetir: onları
çevrimdışı ve her cihazdan ayrı tutun. <!-- claim:L-WALLET-01 -->

`--signing-chain-id` her imzalama komutunda zorunludur: `45260` ana ağ,
`45261` testnet, `45262` geliştirme ağı. 1 BUD = 1.000.000 birim.

### İçerik sakla ve aç

```bash
K="--key-file ./secrets/wallet.json"
bud storage put $K ./foto.jpg                   # varsayılan mühürlü
bud storage put $K ./yazi.txt --public --mint   # açık, NFT olarak basılır
bud storage text $K <taahhüt> --bof             # nesnenin düz metni
bud storage qr $K <taahhüt> --out-dir ./qr      # QR video, kare başına bir PNG
bud storage qr $K <taahhüt> --play ./qr --out ./foto.jpg
bud storage get $K <taahhüt> --out ./foto.jpg
bud storage grant $K <taahhüt> --to <alma anahtarı> --once
bud storage delete $K <taahhüt>
```

## Roller

| Rol | İşi | Asgari teminat |
|---|---|---|
| Doğrulayıcı (A şeridi) | Merkez bloğu önerir, kontrol noktasına oy verir, B.U.D. paylarını emanette tutar | 1.000 BUD |
| İş şeridi doğrulayıcısı (B şeridi) | Gecikme merdivenini yürütür, merkez bloklarını kilitler, kontrol noktalarını tasdik eder, ispat işi üretir | 1.000 BUD |
| Alan üreticisi | Ağaç içi alanın bloklarını üretir, merkez yankısını yazar (`budlum-domain-producer`) | alana göre |
| Anahtar Bırakma Kurulu üyesi | Tek kullanımlık, çevrimdışı satış ve zaman kilitli izinler için anahtar payı tutar; iki şeritten seçilir | doğrulayıcı teminatı |
| Kanıtlayıcı | BudZero kanıtı üretir | `docs/` |
| Aktarıcı | Kullanıcılar ve niyetler için isteğe bağlı kolaylık hizmeti | teminatlı |

Bir adres tek şeritte çalışır; şeridini yalnız dönem sınırında değiştirir.
Bkz. `docs/TESTNET.md`, `docs/VALIDATOR_GUIDE.md`, `docs/BUD.md`.

## JSON-RPC

```bash
curl -s -X POST http://127.0.0.1:18545 \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"bud_getStatus","params":[]}'
```

Yöntem aileleri ve Ethereum, Solana, Aptos karşılıkları `docs/RPC_COMPAT.md`
içindedir. İşlem makbuzu (`bud_getTransactionReceipt`) `finality` alanında
`in_block` (B şeridi bloğu henüz kilitlemediyse `provisional` ile) ya da
`final` bildirir; kesinleşince `grade` alanı dolar. Makinece okunur arayüz
`docs/openrpc.json` dosyasıdır (OpenRPC, yöntem bildirimlerinden üretilir);
düğüm `rpc.discover` çağrısına aynı belgeyle yanıt verir.

## Mühendislik ölçütleri

Bu dosyadaki her iddianın arkasında `xtask/gates/` içinde bir geçit ve bir CI
koşusu vardır. Bir yetenek cümlesi, geçidi yeşil olmadan bu dosyaya girmez.

```bash
cargo run --manifest-path xtask/tools/Cargo.toml -- pre-push
```

## Güvenlik

Açıkları `docs/SECURITY.md` içinde anlatıldığı gibi özel olarak bildirin.
Henüz kamuya açık testnet ya da ana ağ kanıtı ve dış denetim yoktur; Kilitli
Çift Finalite yenidir ve denetlenmemiştir. Bu projenin kullanmadığı sözcükler:
`kırılamaz`, `kuantum geçirmez`, `yüzde yüz kuantum güvenli` ve katman adı
verilmeden `kuantuma dayanıklı`.

## Lisans

PolyForm Shield License 1.0.0. Bkz. `LICENSE.md`.
