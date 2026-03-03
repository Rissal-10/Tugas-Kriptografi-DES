# 🔐 DES — Data Encryption Standard (From Scratch)

> **Implementasi algoritma DES tanpa library enkripsi eksternal**, ditulis dalam Python murni untuk keperluan Tugas Kriptografi.

[![Python](https://img.shields.io/badge/Python-3.7+-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-Academic-green.svg)](#lisensi)
[![FIPS](https://img.shields.io/badge/Standard-FIPS%20PUB%2046-orange.svg)](https://csrc.nist.gov/publications/detail/fips/46/3/archive/1999-10-25)

---

## 📋 Daftar Isi

- [Apa itu DES?](#-apa-itu-des)
- [Sejarah Singkat](#-sejarah-singkat)
- [Struktur File](#-struktur-file)
- [Cara Menjalankan](#-cara-menjalankan)
- [Cara Menggunakan sebagai Library](#-cara-menggunakan-sebagai-library)
- [Penjelasan Algoritma](#-penjelasan-algoritma-step-by-step)
- [Diagram Visual](#-diagram-visual)
- [Contoh Output](#-contoh-output)
- [Validasi Test Vector](#-validasi-test-vector)
- [FAQ](#-faq-pertanyaan-umum)
- [Kelebihan & Kelemahan DES](#-kelebihan--kelemahan-des)
- [Referensi](#-referensi)

---

## 🤔 Apa itu DES?

**DES (Data Encryption Standard)** adalah algoritma enkripsi simetris yang menggunakan **kunci yang sama** untuk enkripsi dan dekripsi.

### Analogi Sederhana:
Bayangkan DES seperti **gembok kombinasi**:
- 🔓 **Plaintext** = Pesan asli yang ingin diamankan
- 🔑 **Key** = Kombinasi angka untuk membuka/mengunci
- 🔒 **Ciphertext** = Pesan yang sudah terkunci (terenkripsi)

```
┌─────────────┐      🔑 Key      ┌─────────────┐
│  "HELLO"    │  ──────────────► │  "X7#kQ9"   │
│ (Plaintext) │     ENKRIPSI     │ (Ciphertext)│
└─────────────┘                  └─────────────┘

┌─────────────┐      🔑 Key      ┌─────────────┐
│  "X7#kQ9"   │  ──────────────► │  "HELLO"    │
│ (Ciphertext)│     DEKRIPSI     │ (Plaintext) │
└─────────────┘                  └─────────────┘
```

### Karakteristik Utama DES:

| Properti | Nilai |
|----------|-------|
| **Tipe** | Block Cipher Simetris |
| **Ukuran Block** | 64 bit (8 karakter) |
| **Ukuran Kunci** | 64 bit (56 bit efektif + 8 bit paritas) |
| **Jumlah Ronde** | 16 ronde Feistel |
| **Ukuran Subkey** | 48 bit per ronde |

---

## 📜 Sejarah Singkat

| Tahun | Peristiwa |
|-------|-----------|
| **1973** | NBS (sekarang NIST) meminta proposal algoritma enkripsi standar |
| **1974** | IBM mengajukan algoritma "Lucifer" yang dimodifikasi |
| **1975** | NSA memodifikasi, termasuk mengurangi kunci dari 128 ke 56-bit |
| **1977** | DES diadopsi sebagai standar federal AS (FIPS PUB 46) |
| **1998** | DES dipecahkan dalam 22 jam oleh Deep Crack |
| **2002** | DES resmi digantikan oleh AES |
| **2023** | Penggunaan DES dilarang untuk keamanan produksi |

---

## 📂 Struktur File

```
📁 Tugas1/
├── 📄 des.py              # Implementasi DES utama (siap pakai)
├── 📄 des_explained.py    # Versi dengan penjelasan detail setiap langkah
├── 📄 README.md           # Dokumentasi ini
└── 📄 Laporan_DES.pdf     # Laporan tertulis
```

### Perbedaan File:

| File | Tujuan | Gunakan Untuk |
|------|--------|---------------|
| `des.py` | Implementasi ringkas & efisien | Import sebagai library, produksi |
| `des_explained.py` | Penjelasan lengkap dengan komentar | Belajar, memahami algoritma |

---

## ⚙️ Cara Menjalankan

### Prasyarat

- ✅ Python 3.7 atau lebih baru
- ✅ **Tidak ada library tambahan** yang dibutuhkan

### Langkah-langkah:

```bash
# 1. Clone atau download repository
cd "Tugas Kuliah 2025 S4/KDI/Tugas1"

# 2. Jalankan program utama
python des.py

# 3. Atau jalankan versi dengan penjelasan lengkap
python des_explained.py
```

### Output yang Dihasilkan:

Program menjalankan **4 demo** secara otomatis:

| Demo | Deskripsi |
|------|-----------|
| **Contoh 1** | Validasi terhadap test vector standar NIST |
| **Contoh 2** | Input teks ASCII ("HelloDES") + verifikasi dekripsi |
| **Contoh 3** | Test dengan kunci dan plaintext berbeda |
| **Contoh 4** | Verbose lengkap: output setiap subkey K1–K16 |

---

## 🔬 Cara Menggunakan sebagai Library

### Import dan Enkripsi Dasar:

```python
from des import des_encrypt, des_decrypt

# Input harus dalam format HEXADECIMAL (16 karakter = 64 bit)
PLAINTEXT = "0123456789ABCDEF"  # Contoh: angka hex
KEY       = "133457799BBCDFF1"  # Kunci 64-bit

# Enkripsi
ciphertext = des_encrypt(PLAINTEXT, KEY)
print(f"Ciphertext: {ciphertext}")   # Output: 85E813540F0AB405

# Dekripsi
plaintext = des_decrypt(ciphertext, KEY)
print(f"Plaintext:  {plaintext}")    # Output: 0123456789ABCDEF
```

### Enkripsi Teks ASCII:

```python
from des import des_encrypt, des_decrypt, text_to_bin, bin_to_text, bin_to_hex, hex_to_bin

def encrypt_text(text: str, key_hex: str) -> str:
    """Enkripsi teks biasa (maks 8 karakter)."""
    # Konversi teks ke hex
    text_bin = text_to_bin(text.ljust(8)[:8])
    text_hex = bin_to_hex(text_bin)
    # Enkripsi
    return des_encrypt(text_hex, key_hex)

def decrypt_text(ciphertext_hex: str, key_hex: str) -> str:
    """Dekripsi ciphertext ke teks biasa."""
    decrypted_hex = des_decrypt(ciphertext_hex, key_hex)
    decrypted_bin = hex_to_bin(decrypted_hex)
    return bin_to_text(decrypted_bin).rstrip('\x00')

# Contoh penggunaan
KEY = "A1B2C3D4E5F60708"
encrypted = encrypt_text("HelloDES", KEY)
print(f"Encrypted: {encrypted}")

decrypted = decrypt_text(encrypted, KEY)
print(f"Decrypted: {decrypted}")  # Output: HelloDES
```

### Mode Verbose (Debug):

```python
from des import des_encrypt, generate_subkeys

# Lihat proses enkripsi step-by-step
ciphertext = des_encrypt("0123456789ABCDEF", "133457799BBCDFF1", verbose=True)

# Lihat semua 16 subkey yang dihasilkan
subkeys = generate_subkeys("133457799BBCDFF1", verbose=True)
print(f"Total subkey: {len(subkeys)}")  # Output: 16
```

---

## 📚 Penjelasan Algoritma (Step-by-Step)

### Langkah 1: Persiapan Input

```
Plaintext: "HELLO123" (8 karakter ASCII)
    ↓ Konversi ke binary
48454C4C4F313233 (Hexadecimal, 64 bit)
```

### Langkah 2: Initial Permutation (IP)

```
Mengacak posisi bit sesuai tabel IP.
Tujuan: Menyebar bit agar lebih sulit dianalisis.

Bit ke-58 → posisi 1
Bit ke-50 → posisi 2
... dst sesuai tabel IP
```

### Langkah 3: Membagi menjadi L dan R

```
64 bit hasil IP dibagi dua:
┌─────────────────┬─────────────────┐
│   L₀ (32 bit)   │   R₀ (32 bit)   │
└─────────────────┴─────────────────┘
```

### Langkah 4: 16 Ronde Feistel

```
Untuk setiap ronde i (1 sampai 16):

    Lᵢ = Rᵢ₋₁
    Rᵢ = Lᵢ₋₁ ⊕ F(Rᵢ₋₁, Kᵢ)

    Fungsi F terdiri dari:
    ┌─────────────────────────────────────────┐
    │  1. Ekspansi (32→48 bit)                │
    │  2. XOR dengan subkey Kᵢ (48 bit)       │
    │  3. Substitusi S-Box (48→32 bit)        │
    │  4. Permutasi P (32 bit)                │
    └─────────────────────────────────────────┘
```

### Langkah 5: Swap dan Final Permutation

```
Setelah ronde 16:
    Gabung: R₁₆ + L₁₆ (bukan L₁₆ + R₁₆!)
    Terapkan IP⁻¹ (Inverse Permutation)
    → Ciphertext (64 bit)
```

---

## 📊 Diagram Visual

### Alur Enkripsi DES:

```
                    ┌─────────────────────┐
                    │  Plaintext (64 bit) │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Initial Permutation │
                    │        (IP)         │
                    └──────────┬──────────┘
                               │
              ┌────────────────┴────────────────┐
              │                                 │
              ▼                                 ▼
        ┌──────────┐                     ┌──────────┐
        │ L₀ (32b) │                     │ R₀ (32b) │
        └────┬─────┘                     └────┬─────┘
             │                                │
             │         ╔═══════════════╗      │
             │         ║               ║      │
             │         ║  16 RONDE     ║◄─────┼────── K₁...K₁₆
             │         ║  FEISTEL      ║      │       (subkeys)
             │         ║               ║      │
             │         ╚═══════════════╝      │
             │                                │
              └────────────────┬────────────────┘
                               │
                    ┌─────────────────────┐
                    │  Final Permutation  │
                    │       (IP⁻¹)        │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Ciphertext (64 bit) │
                    └─────────────────────┘
```

### Fungsi F (Feistel Function):

```
        R (32 bit)
            │
            ▼
    ┌───────────────┐
    │  Ekspansi E   │  32 → 48 bit
    └───────┬───────┘
            │
            ▼
    ┌───────────────┐
    │   XOR dengan  │◄──── Subkey Kᵢ (48 bit)
    │    subkey     │
    └───────┬───────┘
            │
            ▼
    ┌───────────────┐
    │   8 S-Box     │  48 → 32 bit (6 bit → 4 bit × 8)
    │  substitusi   │
    └───────┬───────┘
            │
            ▼
    ┌───────────────┐
    │  Permutasi P  │  32 bit
    └───────┬───────┘
            │
            ▼
      Output (32 bit)
```

### Key Schedule (Pembangkitan Subkey):

```
        Kunci 64-bit
            │
            ▼
    ┌───────────────┐
    │     PC-1      │  64 → 56 bit (buang bit paritas)
    └───────┬───────┘
            │
    ┌───────┴───────┐
    │               │
    ▼               ▼
┌───────┐       ┌───────┐
│  C₀   │       │  D₀   │
│(28 bit)│       │(28 bit)│
└───┬───┘       └───┬───┘
    │               │
    ▼               ▼
  ┌─────────────────────┐
  │ Left Circular Shift │ × 16 ronde
  │ (1 atau 2 posisi)   │
  └──────────┬──────────┘
             │
             ▼
  ┌─────────────────────┐
  │       PC-2          │  56 → 48 bit
  └──────────┬──────────┘
             │
             ▼
      Subkey Kᵢ (48 bit)
```

**Jadwal Pergeseran:**

```
Ronde:  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15 16
Shift:  1  1  2  2  2  2  2  2  1  2  2  2  2  2  2  1
```

---

## 🖥️ Contoh Output

Ketika menjalankan `python des.py`:

```
============================================================
  DES — DATA ENCRYPTION STANDARD
  Implementasi From Scratch (Python)
  Tanpa Library Enkripsi Eksternal
============================================================

────────────────────────────────────────────────────────────
  CONTOH 1: Nilai Uji Standar (NIST/FIPS)
────────────────────────────────────────────────────────────
  Plaintext  (HEX) : 0123456789ABCDEF
  Kunci      (HEX) : 133457799BBCDFF1
  Ciphertext (HEX) : 85E813540F0AB405
  Decrypted  (HEX) : 0123456789ABCDEF
  Cocok? ✓ YA

────────────────────────────────────────────────────────────
  CONTOH 2: Input Teks ASCII
────────────────────────────────────────────────────────────
  Plaintext (teks)   : 'HelloDES'
  Plaintext (HEX)    : 48656C6C6F444553
  Kunci     (HEX)    : A1B2C3D4E5F60708
  Ciphertext (HEX)   : 8A1E5B2F7C3D9E0A
  Hasil Dekripsi     : 'HelloDES'
  ✓ BERHASIL: Dekripsi menghasilkan plaintext yang sama!
```

---

## ✅ Validasi Test Vector

Implementasi ini divalidasi menggunakan **test vector resmi** dari **FIPS PUB 46**:

| Parameter | Nilai |
|-----------|-------|
| **Plaintext** | `0123456789ABCDEF` |
| **Key** | `133457799BBCDFF1` |
| **Expected Ciphertext** | `85E813540F0AB405` |
| **Hasil Program** | `85E813540F0AB405` ✅ |

> ⚡ Hasil ini 100% konsisten dengan standar NIST dan dapat diverifikasi secara independen.

---

## ❓ FAQ (Pertanyaan Umum)

### Q: Kenapa input harus dalam format hex?
**A:** DES bekerja dengan data biner 64-bit. Hexadecimal adalah cara mudah merepresentasikan biner (1 hex = 4 bit).

### Q: Bagaimana cara mengenkripsi teks lebih dari 8 karakter?
**A:** DES hanya proses 64-bit (8 karakter) per blok. Untuk teks lebih panjang, gunakan mode operasi seperti **ECB**, **CBC**, atau **CTR** (tidak termasuk dalam implementasi ini).

### Q: Apakah DES masih aman?
**A:** **TIDAK.** DES sudah deprecated sejak 2002 dan dilarang penggunaan untuk keamanan produksi. Kunci 56-bit bisa di-brute-force dalam hitungan jam. Gunakan **AES-256** untuk keperluan produksi.

### Q: Apa bedanya enkripsi dan dekripsi di DES?
**A:** Strukturnya **sama persis**, hanya **urutan subkey yang dibalik**:
- Enkripsi: K₁, K₂, K₃, ..., K₁₆
- Dekripsi: K₁₆, K₁₅, K₁₄, ..., K₁

### Q: Knpa ada 8 bit paritas di kunci?
**A:** 8 bit paritas (bit ke-8, 16, 24, 32, 40, 48, 56, 64) digunakan untuk **deteksi error**, bukan untuk enkripsi. Jadi kunci efektif hanya **56 bit**.

---

## 📊 Kelebihan & Kelemahan DES

| Aspek | Keterangan |
|-------|------------|
| ✅ **Struktur** | Jaringan Feistel elegan — enkripsi & dekripsi pakai struktur sama |
| ✅ **Efisiensi** | Operasi XOR + shift + lookup — sangat efisien di hardware |
| ✅ **Pembelajaran** | Algoritma klasik yang bagus untuk belajar kriptografi |
| ❌ **Keamanan** | Kunci 56-bit terlalu kecil, rentan brute-force sejak 1998 |
| ❌ **Status** | Deprecated oleh NIST (2017), dilarang penggunaan (2023) |
| ℹ️ **Alternatif** | Gunakan **AES-128/256** untuk aplikasi produksi |

---

## 🛠️ Komponen yang Diimplementasikan

- [x] Tabel Permutasi (IP, IP⁻¹, E, P, PC-1, PC-2)
- [x] 8 buah S-Box (4×16) sesuai standar NIST
- [x] Key Schedule (Pembangkitan 16 Subkey)
- [x] Fungsi Feistel (Expansion + XOR + S-Box + Permutation)
- [x] Jaringan Feistel 16 Ronde
- [x] Fungsi Enkripsi dan Dekripsi
- [x] Konversi Hex ↔ Binary ↔ Text
- [x] Mode Verbose untuk debugging
- [x] Validasi dengan test vector NIST

---

## 📚 Referensi

1. **NIST FIPS PUB 46-3 (1999)** — *Data Encryption Standard*
   - [Link NIST](https://csrc.nist.gov/publications/detail/fips/46/3/archive/1999-10-25)

2. **W. Stallings** — *Cryptography and Network Security*, 7th Ed.
   
3. **B. Schneier** — *Applied Cryptography*, 2nd Ed.
   
4. **NIST SP 800-67 Rev. 2 (2017)** — *Recommendation for the Triple Data Encryption Algorithm*

5. **Wikipedia** — [Data Encryption Standard](https://en.wikipedia.org/wiki/Data_Encryption_Standard)

---

## 👨‍💻 Kontributor

Dibuat untuk keperluan akademik — **Tugas Mata Kuliah Kriptografi / Keamanan Data & Informasi (KDI)**.

---

## 📄 Lisensi

```
MIT License - Bebas digunakan untuk keperluan pembelajaran.
Tidak direkomendasikan untuk penggunaan produksi karena DES sudah tidak aman.
```

---

<p align="center">
  <i>⭐ Jika repositori ini membantu, jangan lupa beri bintang!</i>
</p>
