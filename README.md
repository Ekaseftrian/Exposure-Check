<div align="center">

# 🛡️ Exposure Check

**Low-impact exposure scanner untuk Chrome yang membantu menemukan file sensitif, source map, hardcoded secret, dan hidden endpoint pada website yang sedang dibuka.**

[![Chrome Extension](https://img.shields.io/badge/Chrome-Extension-4285F4?logo=googlechrome&logoColor=white)](https://developer.chrome.com/docs/extensions/)
[![Manifest](https://img.shields.io/badge/Manifest-V3-0f172a)](https://developer.chrome.com/docs/extensions/develop/migrate/what-is-mv3)
[![Version](https://img.shields.io/badge/version-1.1.0-38bdf8)](./manifest.json)
[![JavaScript](https://img.shields.io/badge/JavaScript-Vanilla-F7DF1E?logo=javascript&logoColor=111827)](./background.js)
[![Security](https://img.shields.io/badge/mode-Safe--Active%20Audit-22c55e)](#batas-keamanan)

<sub>Dibuat untuk security review pada aset milik sendiri atau yang telah memberikan izin pengujian.</sub>

</div>

---

## Kenapa Exposure Check?

Kesalahan deployment sederhana dapat membuka `.env`, metadata Git, backup database, source map, atau credential yang tertanam di JavaScript. Exposure Check melakukan pemeriksaan ringan langsung dari browser dan memberikan hasil terverifikasi tanpa menjalankan eksploitasi.

- **Berjalan otomatis** ketika halaman selesai dimuat.
- **False-positive aware** melalui baseline soft-404 dan signature konten.
- **Privacy first** — nilai secret tidak ditampilkan atau disimpan.
- **Same-origin only** untuk pemindaian bundle JavaScript.
- **Ringan dan terbatas** melalui timeout, concurrency, dan batas ukuran response.
- **Tanpa backend** dan tanpa pengiriman data ke server pihak ketiga.

## Fitur

### Sensitive path detection

| Kategori | Checkpoint |
| --- | --- |
| Source control | `.git/HEAD`, `.git/config`, `.svn/entries`, `.hg/requires` |
| Environment | `.env`, `.env.backup` |
| Configuration backup | `wp-config.php.bak`, `config.php.bak` |
| Database dan archive | `database.sql`, `backup.zip` |
| Debug exposure | `phpinfo.php`, `server-status?auto` |
| Workspace metadata | `.idea/workspace.xml`, `.vscode/settings.json`, `.gitignore` |
| Fingerprinting | `composer.json`, `package.json` |
| Discovery | `robots.txt`, `.well-known/security.txt` |

Response tidak dianggap sebagai temuan hanya karena mendapatkan status `200`. Setiap checkpoint harus cocok dengan signature konten yang diharapkan.

### Soft-404 detection

Setiap pemindaian membuat satu request ke path acak sebagai baseline. Kandidat temuan dibandingkan menggunakan:

- HTTP status;
- content type;
- ukuran konten yang dinormalisasi;
- kemiripan token response;
- path dan identifier dinamis yang sudah dinormalisasi.

Halaman yang selalu mengembalikan template `200 OK` untuk URL yang tidak tersedia akan diabaikan jika menyerupai baseline tersebut.

### JavaScript secret scanning

Exposure Check menginventarisasi maksimal **15 bundle JavaScript same-origin** yang sudah dimuat halaman dan membaca maksimal **512 KB awal** dari setiap bundle.

Signature yang diperiksa:

- AWS access key ID;
- GitHub access token;
- Stripe live secret key;
- Slack token;
- Google API key;
- JSON Web Token;
- private key;
- credential pada URL;
- assignment secret generik seperti `client_secret`, `api_key`, `access_token`, dan `password`.

> [!IMPORTANT]
> Hasil hanya menyimpan **jenis temuan dan path bundle**. Nilai credential yang cocok tidak pernah dimasukkan ke popup atau `chrome.storage`.

### Source map detector

- Membaca deklarasi `sourceMappingURL` dari bundle.
- Mendeteksi inline source map.
- Mencoba fallback `<bundle>.map` ketika deklarasi tidak ditemukan.
- Memvalidasi struktur source map melalui `version` dan `sources`.
- Memberikan severity lebih tinggi ketika `sourcesContent` terdeteksi.

### Hidden endpoint discovery

Endpoint literal yang dicari mencakup:

```text
/api/*       /v1/*        /v2/*
/graphql     /admin/*     /internal/*
/private/*   /debug/*     /auth/*
```

Maksimal 12 endpoint disimpan per bundle. Query string dan fragment dibuang, sedangkan segmen path panjang yang menyerupai token diganti dengan `<redacted>`.

## Cara kerja

```mermaid
flowchart LR
    A["Tab HTTP/HTTPS aktif"] --> B["Baseline soft-404"]
    A --> C["19 sensitive path checks"]
    A --> D["Inventarisasi JavaScript"]
    D --> E["Secret signatures"]
    D --> F["Hidden endpoints"]
    D --> G["Source maps"]
    B --> H["Validasi dan klasifikasi"]
    C --> H
    E --> H
    F --> H
    G --> H
    H --> I["Popup, badge, metadata cache"]
```

## Instalasi

### Load unpacked

1. Clone atau download repository ini.
2. Buka `chrome://extensions`.
3. Aktifkan **Developer mode** di kanan atas.
4. Klik **Load unpacked**.
5. Pilih folder yang berisi `manifest.json`.
6. Pin **Exposure Check** dari menu Extensions.
7. Refresh tab website yang ingin diperiksa.

Chrome tidak menyuntikkan content script versi baru ke tab yang sudah terbuka. Setelah update atau reload extension, refresh halaman target sebelum memindai ulang.

## Penggunaan

1. Buka website yang termasuk dalam scope pengujian Anda.
2. Tunggu halaman selesai dimuat; auto-scan aktif secara default.
3. Klik ikon extension untuk melihat temuan.
4. Gunakan **Pindai sekarang** untuk melewati cache dan menjalankan pemeriksaan ulang.
5. Matikan toggle di header popup jika tidak ingin memindai otomatis.

Badge extension memberikan ringkasan cepat:

| Badge | Arti |
| --- | --- |
| Angka merah | Terdapat temuan critical |
| Angka oranye | Terdapat temuan risiko non-critical |
| Centang hijau | Tidak ada exposure terverifikasi |
| `…` | Pemindaian sedang berlangsung |

> [!NOTE]
> Tidak adanya temuan bukan jaminan bahwa website bebas kerentanan. Tool ini berfokus pada exposure dan indikator pasif tertentu.

## Permission

| Permission | Alasan |
| --- | --- |
| `tabs` | Mengetahui tab aktif dan menjalankan scan setelah halaman selesai dimuat |
| `storage` | Menyimpan konfigurasi auto-scan dan metadata hasil cache per origin |
| `http://*/*`, `https://*/*` | Memeriksa endpoint pada origin website yang sedang dibuka |

Extension tidak memiliki backend, analytics, telemetry, atau integrasi pihak ketiga.

## Batas keamanan

Exposure Check sengaja dibatasi sebagai safe-active audit tool dengan pengumpulan informasi pasif untuk aset JavaScript:

- hanya memeriksa origin tab aktif;
- tidak mengirim cookie atau credential (`credentials: omit`);
- tidak memindai bundle JavaScript lintas origin;
- maksimal 8 KB untuk sensitive path dan 512 KB untuk bundle JavaScript;
- timeout enam detik per request;
- maksimal empat path request dan tiga JavaScript request secara paralel;
- tidak melakukan crawling, brute force, credential spraying, bypass autentikasi, atau eksploitasi;
- isi response dan nilai secret tidak disimpan.

Gunakan hanya pada sistem milik sendiri, lab, CTF, bug bounty yang mengizinkan, atau aset dengan izin tertulis. Pengguna bertanggung jawab memastikan aktivitasnya sesuai scope dan hukum yang berlaku.

## Struktur project

```text
.
├── manifest.json          # Manifest V3 dan permission
├── background.js          # Scanner, signature, cache, dan badge
├── asset-collector.js     # Inventarisasi script yang dimuat halaman
├── popup.html             # Struktur popup
├── popup.css              # Tema dan komponen visual
├── popup.js               # State serta rendering hasil
└── tests/
    └── background.test.cjs
```

## Pengujian

Project tidak membutuhkan dependency npm. Jalankan validasi dengan Node.js:

```bash
node --check background.js
node --check popup.js
node --check asset-collector.js
node tests/background.test.cjs
```

Output yang diharapkan:

```text
background tests: OK
```


## Kontribusi

Issue dan pull request dipersilakan. Untuk signature baru, sertakan:

1. contoh pola yang sudah disanitasi;
2. alasan severity;
3. kasus false positive yang perlu dikecualikan;
4. test yang membuktikan deteksi dan sanitasi bekerja.

Hindari memasukkan credential nyata, data klien, atau target produksi ke issue publik.

---

<div align="center">

**Scan responsibly. Report privately. Fix quickly.**

</div>
