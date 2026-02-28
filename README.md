# 🔐 Implementasi Algoritma RC4 (Rivest Cipher 4)

> Tugas Mata Kuliah Keamanan Data dan Informasi  
> **Muhamad Fauzan** — NIM: 24051204013

---

## 📖 Deskripsi

Implementasi algoritma enkripsi **RC4 (Rivest Cipher 4)** dari scratch menggunakan Python 3, tanpa menggunakan library enkripsi eksternal. Program mendemonstrasikan seluruh proses algoritma RC4 secara step-by-step, mulai dari Key Scheduling Algorithm (KSA), proses enkripsi, hingga dekripsi.

---

## 📁 Struktur File

```
├── rc4_demo.py   # Source code utama
└── README.md     # Dokumentasi ini
```

---

## ⚙️ Prasyarat

Pastikan **Python 3** sudah terinstall di sistem kamu.

Cek versi Python:
```bash
python --version
```
atau
```bash
python3 --version
```

Tidak diperlukan instalasi library tambahan. Program hanya menggunakan modul `time` yang sudah bawaan Python.

---

## ▶️ Cara Menjalankan

**1. Clone repositori ini:**
```bash
git clone https://github.com/[USERNAME]/[NAMA-REPO].git
cd [NAMA-REPO]
```

**2. Jalankan program:**
```bash
python rc4_demo.py
```
atau
```bash
python3 rc4_demo.py
```

**3. Ikuti output di terminal** — program berjalan otomatis dan menampilkan setiap tahapan secara berurutan. Di bagian akhir, program meminta input plaintext dan key untuk uji coba interaktif.

---

## 🖥️ Contoh Output

```
============================================================
  DEMO RC4 - STREAM CIPHER (From Scratch)
============================================================

[STEP 1] INPUT
  Plaintext : "HelloRC4"
  Key       : "SecretKey"

[STEP 2] KEY SCHEDULING ALGORITHM (KSA)
  Inisialisasi S[i] = i, untuk i = 0..255
  S-Box setelah KSA (sudah dipermutasi):
  ...

[STEP 3] ENKRIPSI - PRGA
  i    j   S[i]  S[j]   t    K   Byte    XOR
  1  185   ...   ...  238   20  'H'(72) XOR 20 = 92
  ...
  Ciphertext (hex) : 5CDD502BB0205D96

[STEP 4] DEKRIPSI
  Hasil Dekripsi : "HelloRC4"

[STEP 5] VERIFIKASI
  SUKSES!

============================================================
  ANALISIS KEAMANAN RC4
============================================================
  [+] Sangat cepat dan ringan
  [-] Tidak aman jika key digunakan ulang
  ...
```

---

## 🔍 Penjelasan Algoritma

### Key Scheduling Algorithm (KSA)
Menghasilkan S-Box berisi 256 elemen yang diacak berdasarkan kunci rahasia:
```
S[i] = i,  untuk i = 0..255
K[i] = key[i mod len(key)]
j    = (j + S[i] + K[i]) mod 256
swap(S[i], S[j])
```

### Pseudo-Random Generation Algorithm (PRGA)
Membangkitkan keystream dan melakukan XOR dengan data:
```
i          = (i + 1) mod 256
j          = (j + S[i]) mod 256
swap(S[i], S[j])
keystream  = S[(S[i] + S[j]) mod 256]
ciphertext = plaintext XOR keystream
```

### Dekripsi
Proses dekripsi **identik** dengan enkripsi karena sifat XOR yang reversibel:
```
plaintext = ciphertext XOR keystream
```

---

## 📊 Contoh Hasil Enkripsi

| Parameter | Nilai |
|-----------|-------|
| Plaintext | `HelloRC4` |
| Key | `SecretKey` |
| Ciphertext (Hex) | `5CDD502BB0205D96` |
| Hasil Dekripsi | `HelloRC4` ✅ |

---

## ⚠️ Catatan Keamanan

RC4 saat ini **sudah tidak direkomendasikan** untuk penggunaan produksi karena memiliki kelemahan kriptografis yang serius (bias keystream, rentan FMS Attack). Implementasi ini dibuat untuk tujuan **pembelajaran** semata.

---

## 👤 Author

**Muhamad Fauzan**  
NIM: 24051204013  
Mata Kuliah: Keamanan Data dan Informasi
