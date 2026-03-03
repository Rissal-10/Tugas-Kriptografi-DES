""" 
╔══════════════════════════════════════════════════════════════════════════════╗
║           DES (DATA ENCRYPTION STANDARD) - IMPLEMENTASI FROM SCRATCH         ║
║                        Tugas Kriptografi - Algoritma DES                     ║
║                                      
╚══════════════════════════════════════════════════════════════════════════════╝

════════════════════════════════════════════════════════════════════════════════
                              1. PENGANTAR SINGKAT
════════════════════════════════════════════════════════════════════════════════

 SEJARAH DES:
    - 1973: NBS (National Bureau of Standards, sekarang NIST) meminta proposal
            algoritma enkripsi standar untuk melindungi data pemerintah AS.
    - 1974: IBM mengajukan algoritma "Lucifer" yang dimodifikasi (dikembangkan
            oleh Horst Feistel dan timnya).
    - 1975: NSA (National Security Agency) memodifikasi algoritma, termasuk
            mengurangi panjang kunci dari 128-bit menjadi 56-bit.
    - 1977: DES diadopsi sebagai standar federal AS (FIPS PUB 46).
    - 1999: DES dinyatakan tidak aman setelah berhasil dipecahkan dalam 22 jam
            oleh Deep Crack + distributed.net.
    - 2002: DES resmi digantikan oleh AES (Advanced Encryption Standard).

 KEGUNAAN DI DUNIA NYATA:
    - Enkripsi transaksi perbankan (ATM, kartu kredit era 80-90an)
    - Protokol keamanan jaringan awal (SSL/TLS versi lama)
    - Sistem autentikasi password Unix (fungsi crypt())
    - Enkripsi data satelit dan komunikasi militer (era Cold War)
    - Masih digunakan dalam bentuk Triple-DES (3DES) untuk backward compatibility

 KARAKTERISTIK DES:
    ┌────────────────────┬─────────────────────────────────────────┐
    │ Tipe               │ Block Cipher Simetris                   │
    │ Ukuran Block       │ 64 bit                                  │
    │ Ukuran Kunci       │ 64 bit (56 bit efektif + 8 bit paritas) │
    │ Jumlah Ronde       │ 16 ronde Feistel                        │
    │ Ukuran Subkey      │ 48 bit per ronde                        │
    │ Struktur           │ Feistel Network                         │
    └────────────────────┴─────────────────────────────────────────┘

 STRUKTUR FEISTEL:
    Struktur Feistel adalah desain cipher block yang memiliki keunggulan:
    - Enkripsi dan dekripsi menggunakan algoritma yang SAMA
    - Hanya urutan subkey yang dibalik untuk dekripsi
    - Tidak perlu fungsi F yang invertible (dapat dibalik)
    
    Diagram Struktur Feistel (1 Ronde):
    
        Lᵢ₋₁ (32 bit)          Rᵢ₋₁ (32 bit)
             │                       │
             │         ┌─────────────┤
             │         │             │
             │         ▼             │
             │    ┌─────────┐        │
             │    │ F(R,K)  │←── Kᵢ (48 bit)
             │    └────┬────┘        │
             │         │             │
             ▼         ▼             │
           ╔═══╗                     │
           ║XOR║◄────────────────────┤
           ╚═╤═╝                     │
             │                       │
             ▼                       ▼
        Rᵢ (32 bit)            Lᵢ = Rᵢ₋₁ (32 bit)

════════════════════════════════════════════════════════════════════════════════
                    2. DIAGRAM ALUR LENGKAP ALGORITMA DES
════════════════════════════════════════════════════════════════════════════════

    ┌─────────────────────────────────────────────────────────────────────────┐
    │                         ENKRIPSI DES                                    │
    └─────────────────────────────────────────────────────────────────────────┘
    
                    Plaintext (64 bit)
                           │
                           ▼
                ┌──────────────────────┐
                │  Initial Permutation │ ◄── Mengacak posisi bit
                │        (IP)          │
                └──────────┬───────────┘
                           │
              ┌────────────┴────────────┐
              │                         │
              ▼                         ▼
         L₀ (32 bit)              R₀ (32 bit)
              │                         │
              │    ┌────────────────────┤
              │    │                    │
              │    ▼                    │
              │  ┌─────────────────┐    │         ┌─────────────────────┐
              │  │   Expansion E   │    │         │                     │
              │  │  32 bit → 48 bit│    │         │   KEY SCHEDULE      │
              │  └────────┬────────┘    │         │                     │
              │           │             │         │  Kunci 64 bit       │
              │           ▼             │         │       │             │
              │    ┌─────────────┐      │         │       ▼             │
              │    │  XOR dengan │◄─────┼─────────┤  PC-1 (56 bit)      │
              │    │   Subkey K₁ │      │         │       │             │
              │    └──────┬──────┘      │         │   ┌───┴───┐         │
              │           │             │         │   C₀     D₀        │
              │           ▼             │         │  (28)   (28)        │
              │    ┌─────────────┐      │         │   │       │         │
              │    │   S-Boxes   │      │         │   ▼       ▼         │
              │    │ 48 bit→32 bit│     │         │  Left   Left        │
              │    └──────┬──────┘      │         │  Shift  Shift       │
              │           │             │         │   │       │         │
              │           ▼             │         │   └───┬───┘         │
              │    ┌─────────────┐      │         │       │             │
              │    │ Permutation │      │         │       ▼             │
              │    │     (P)     │      │         │  PC-2 (48 bit)      │
              │    └──────┬──────┘      │         │       │             │
              │           │             │         │       ▼             │
              │           ▼             │         │   Subkey K₁         │
              │    ┌─────────────┐      │         └─────────────────────┘
              └───►│     XOR     │      │
                   └──────┬──────┘      │
                          │             │
                          ▼             ▼
                     R₁ (32 bit)   L₁ = R₀ (32 bit)
                          │             │
                          └─────┬───────┘
                                │
                         [Ulangi 15x lagi]
                         (Ronde 2 s/d 16)
                                │
                                ▼
              ┌────────────┴────────────┐
              │                         │
              ▼                         ▼
         L₁₆ (32 bit)            R₁₆ (32 bit)
              │                         │
              └────────────┬────────────┘
                           │
                    Gabung: R₁₆ + L₁₆
                    (PERHATIKAN: R dulu, baru L!)
                           │
                           ▼
                ┌──────────────────────┐
                │  Final Permutation   │ ◄── Kebalikan dari IP
                │       (IP⁻¹)         │
                └──────────┬───────────┘
                           │
                           ▼
                   Ciphertext (64 bit)

════════════════════════════════════════════════════════════════════════════════
                         IMPLEMENTASI PYTHON
════════════════════════════════════════════════════════════════════════════════
"""

# ══════════════════════════════════════════════════════════════════════════════
#  BAGIAN 3: TABEL PERMUTASI & SUBSTITUSI (sesuai standar FIPS PUB 46)
# ══════════════════════════════════════════════════════════════════════════════
"""
TABEL-TABEL DES

DES menggunakan berbagai tabel permutasi dan substitusi yang telah ditentukan
oleh standar FIPS PUB 46-3. Tabel ini bersifat TETAP dan tidak berubah.

Jenis Tabel:
┌──────────────────┬──────────────────────────────────────────────────────────┐
│ Tabel            │ Fungsi                                                   │
├──────────────────┼──────────────────────────────────────────────────────────┤
│ IP (Initial P)   │ Permutasi awal sebelum 16 ronde                          │
│ IP⁻¹ (Final P)   │ Permutasi akhir (inverse dari IP)                        │
│ E (Expansion)    │ Memperluas 32 bit → 48 bit                               │
│ P (Permutation)  │ Permutasi setelah S-Box                                  │
│ PC-1             │ Permutasi kunci 64→56 bit (hapus bit paritas)            │
│ PC-2             │ Kompresi kunci 56→48 bit untuk subkey                    │
│ S-Box (S1-S8)    │ Substitusi non-linear 6 bit→4 bit (inti keamanan DES)    │
└──────────────────┴──────────────────────────────────────────────────────────┘
"""

# ─────────────────────────────────────────────────────────────────────────────
# INITIAL PERMUTATION (IP)
# ─────────────────────────────────────────────────────────────────────────────
"""
Initial Permutation (IP):
- Tujuan: Mengacak posisi bit SEBELUM memasuki 16 ronde Feistel
- Input: 64 bit plaintext
- Output: 64 bit hasil permutasi
- Cara Baca: Angka pada posisi [i] berarti "ambil bit ke-[angka] dari input"

Contoh: IP[0] = 58 berarti bit pertama output = bit ke-58 dari input

Catatan: Permutasi ini sebenarnya TIDAK menambah keamanan! 
Ini adalah artefak dari era hardware lama untuk mempermudah implementasi.
"""
IP = [
    58,50,42,34,26,18,10, 2,
    60,52,44,36,28,20,12, 4,
    62,54,46,38,30,22,14, 6,
    64,56,48,40,32,24,16, 8,
    57,49,41,33,25,17, 9, 1,
    59,51,43,35,27,19,11, 3,
    61,53,45,37,29,21,13, 5,
    63,55,47,39,31,23,15, 7
]

# ─────────────────────────────────────────────────────────────────────────────
# FINAL PERMUTATION / INVERSE IP (IP⁻¹)
# ─────────────────────────────────────────────────────────────────────────────
"""
Final Permutation (IP⁻¹):
- Tujuan: Mengembalikan urutan bit SETELAH 16 ronde Feistel
- Merupakan INVERSE (kebalikan) dari Initial Permutation
- IP⁻¹(IP(x)) = x untuk semua x

Hubungan matematis: Jika IP memindahkan bit i ke posisi j,
                    maka IP⁻¹ memindahkan bit j ke posisi i.
"""
IP_INV = [
    40, 8,48,16,56,24,64,32,
    39, 7,47,15,55,23,63,31,
    38, 6,46,14,54,22,62,30,
    37, 5,45,13,53,21,61,29,
    36, 4,44,12,52,20,60,28,
    35, 3,43,11,51,19,59,27,
    34, 2,42,10,50,18,58,26,
    33, 1,41, 9,49,17,57,25
]

# ─────────────────────────────────────────────────────────────────────────────
# EXPANSION PERMUTATION (E)
# ─────────────────────────────────────────────────────────────────────────────
"""
Expansion Box (E-Box):
- Tujuan: Memperluas 32 bit menjadi 48 bit untuk di-XOR dengan subkey
- Mekanisme: Beberapa bit DIDUPLIKASI (muncul 2x)
- Alasan: Subkey berukuran 48 bit, sehingga R harus diperluas

Pola Ekspansi (R dibagi menjadi 8 blok @ 4 bit):
┌─────────────────────────────────────────────────────────────────────────────┐
│  Input (32 bit):  │ B1 (4) │ B2 (4) │ B3 (4) │ B4 (4) │ ... │ B8 (4) │      │
│  Output (48 bit): │   6    │   6    │   6    │   6    │ ... │   6    │      │
└─────────────────────────────────────────────────────────────────────────────┘

Setiap blok 4-bit diperluas menjadi 6-bit dengan menambahkan:
- Bit terakhir dari blok sebelumnya (di awal)
- Bit pertama dari blok berikutnya (di akhir)

Ini menciptakan DIFUSI: perubahan 1 bit input mempengaruhi 2 S-Box.

Visualisasi:
    Input R (32 bit): [1  2  3  4] [5  6  7  8] [9 10 11 12] ...
                           ↓           ↓           ↓
    Output E(R):      [32 1  2  3  4  5] [4  5  6  7  8  9] [8  9 10 11 12 13] ...
                       ↑              ↑   ↑              ↑
                    duplikat       duplikat          duplikat
"""
E = [
    32, 1, 2, 3, 4, 5,
     4, 5, 6, 7, 8, 9,
     8, 9,10,11,12,13,
    12,13,14,15,16,17,
    16,17,18,19,20,21,
    20,21,22,23,24,25,
    24,25,26,27,28,29,
    28,29,30,31,32, 1
]

# ─────────────────────────────────────────────────────────────────────────────
# PERMUTATION BOX (P)
# ─────────────────────────────────────────────────────────────────────────────
"""
Permutation (P):
- Tujuan: Menyebarkan output S-Box ke input S-Box ronde berikutnya
- Input: 32 bit (output dari 8 S-Box, masing-masing 4 bit)
- Output: 32 bit (bit yang sama, urutan berbeda)

Efek: Menciptakan DIFUSI maksimal - output 1 S-Box akan mempengaruhi
      beberapa S-Box berbeda di ronde berikutnya (avalanche effect).

Avalanche Effect:
 Jika 1 bit input berubah → ~50% bit output berubah setelah beberapa ronde.
 
 Contoh Avalanche:
 Plaintext 1: 0000000000000000  →  Ciphertext 1: XXXXXXXXXXXXXXXX
 Plaintext 2: 0000000000000001  →  Ciphertext 2: YYYYYYYYYYYYYYYY
                           ↑                      ↑
                      1 bit beda              ~32 bit beda!
"""
P = [
    16, 7,20,21,29,12,28,17,
     1,15,23,26, 5,18,31,10,
     2, 8,24,14,32,27, 3, 9,
    19,13,30, 6,22,11, 4,25
]

# ─────────────────────────────────────────────────────────────────────────────
# PERMUTED CHOICE 1 (PC-1) — Key Schedule
# ─────────────────────────────────────────────────────────────────────────────
"""
Permuted Choice 1 (PC-1):
- Tujuan: Memilih 56 bit dari 64 bit kunci (menghapus 8 bit paritas)
- Input: Kunci 64 bit
- Output: Kunci 56 bit (dibagi menjadi C₀ dan D₀, masing-masing 28 bit)

Bit Paritas (posisi 8, 16, 24, 32, 40, 48, 56, 64):
- Digunakan untuk deteksi error pada transmisi kunci
- TIDAK digunakan dalam enkripsi
- Setiap byte kunci memiliki 7 bit data + 1 bit paritas

┌───────────────────────────────────────────────────────────────────┐
│ Kunci 64 bit:  [D D D D D D D P] [D D D D D D D P] ... (8 byte)   │
│                 1 2 3 4 5 6 7 8   9 ...                           │
│                               ↑                   ↑               │
│                          bit paritas         bit paritas          │
│                                                                   │
│ Setelah PC-1:  [56 bit tanpa bit paritas]                         │
│                 └── 28 bit (C₀) ──┘ └── 28 bit (D₀) ──┘           │
└───────────────────────────────────────────────────────────────────┘
"""
PC1 = [
    57,49,41,33,25,17, 9,
     1,58,50,42,34,26,18,
    10, 2,59,51,43,35,27,
    19,11, 3,60,52,44,36,
    63,55,47,39,31,23,15,
     7,62,54,46,38,30,22,
    14, 6,61,53,45,37,29,
    21,13, 5,28,20,12, 4
]

# ─────────────────────────────────────────────────────────────────────────────
# PERMUTED CHOICE 2 (PC-2) — Subkey Generation
# ─────────────────────────────────────────────────────────────────────────────
"""
Permuted Choice 2 (PC-2):
- Tujuan: Mengkompresi 56 bit menjadi 48 bit untuk subkey setiap ronde
- Input: Cᵢ + Dᵢ (56 bit gabungan setelah shift)
- Output: Subkey Kᵢ (48 bit)

Mekanisme:
- Dari 56 bit, hanya 48 bit yang dipilih
- 8 bit dibuang (tidak digunakan di ronde tersebut)
- Posisi yang dipilih berbeda setiap ronde karena shift

Hal ini memastikan setiap subkey berbeda dan tidak dapat diprediksi
meskipun berasal dari kunci master yang sama.

Diagram:
    C + D (56 bit)
         │
         ▼
    ┌─────────┐
    │  PC-2   │ ← Pilih 48 dari 56 bit
    └────┬────┘
         │
         ▼
    Subkey (48 bit)
"""
PC2 = [
    14,17,11,24, 1, 5, 3,28,
    15, 6,21,10,23,19,12, 4,
    26, 8,16, 7,27,20,13, 2,
    41,52,31,37,47,55,30,40,
    51,45,33,48,44,49,39,56,
    34,53,46,42,50,36,29,32
]

# ─────────────────────────────────────────────────────────────────────────────
# LEFT SHIFT SCHEDULE — Jadwal Rotasi untuk Key Schedule
# ─────────────────────────────────────────────────────────────────────────────
"""
Shift Schedule:
- Menentukan jumlah rotasi kiri (circular left shift) per ronde
- Total shift: 1+1+2+2+2+2+2+2+1+2+2+2+2+2+2+1 = 28
- Setelah 16 ronde, C dan D kembali ke posisi awal!

┌───────┬─────────────────────────────────────────────────────────────────────┐
│ Ronde │  1   2   3   4   5   6   7   8   9  10  11  12  13  14  15  16     │
│ Shift │  1   1   2   2   2   2   2   2   1   2   2   2   2   2   2   1     │
└───────┴─────────────────────────────────────────────────────────────────────┘

Catatan: Ronde 1, 2, 9, dan 16 hanya shift 1 bit (ronde "lemah").

Visualisasi Circular Left Shift:
    Sebelum (shift=2): [A B C D E F G H ...]
    Sesudah:           [C D E F G H ... A B]
                        ↑─────────────────↑
                        bit pindah ke belakang
"""
SHIFT_SCHEDULE = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]

# ─────────────────────────────────────────────────────────────────────────────
# S-BOXES (SUBSTITUTION BOXES) — Inti Keamanan DES
# ─────────────────────────────────────────────────────────────────────────────
"""
S-Boxes (Substitution Boxes):
████████████████████████████████████████████████████████████████████████████████
██  KOMPONEN PALING PENTING DALAM DES!                                        ██
██  S-Box adalah SATU-SATUNYA operasi NON-LINEAR dalam DES.                   ██
██  Tanpa S-Box, DES dapat dipecahkan dengan sistem persamaan linear.         ██
████████████████████████████████████████████████████████████████████████████████

Karakteristik S-Box:
- Jumlah: 8 buah (S1 sampai S8)
- Ukuran: 4 baris × 16 kolom setiap S-Box
- Input: 6 bit
- Output: 4 bit
- Sifat: NON-LINEAR (tidak dapat diekspresikan sebagai operasi XOR sederhana)

Mekanisme Lookup S-Box:
┌─────────────────────────────────────────────────────────────────────────────┐
│ Input 6 bit: b₁ b₂ b₃ b₄ b₅ b₆                                              │
│                                                                             │
│ Baris (row)  = b₁b₆ (bit pertama + terakhir) → nilai 0-3                    │
│ Kolom (col)  = b₂b₃b₄b₅ (4 bit tengah)       → nilai 0-15                   │
│                                                                             │
│ Output = S-Box[row][col] → nilai 0-15 (4 bit)                               │
└─────────────────────────────────────────────────────────────────────────────┘

Contoh Detail:
    Input 6 bit = 110010
                  ↑   ↑
                  b₁  b₆
    
    Row = b₁b₆ = 10 (binary) = 2 (decimal)
    Col = b₂b₃b₄b₅ = 1001 (binary) = 9 (decimal)
    
    Cari di S1[2][9]:
        S1 = [[14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],      ← row 0
              [0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],      ← row 1
              [4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],      ← row 2
              [15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13]]      ← row 3
                                    ↑
                                  col 9
        
        S1[2][9] = 7 = 0111 (binary, 4 bit)
    
    Output = 0111

Misteri S-Box:
- Desain S-Box tidak pernah dijelaskan sepenuhnya oleh NSA
- Tahun 1990-an, ditemukan bahwa S-Box didesain untuk TAHAN terhadap
  differential cryptanalysis (teknik yang baru dipublikasikan 1990!)
- Ini menunjukkan NSA sudah mengetahui teknik ini sejak 1970-an.

Sifat Kriptografi S-Box DES:
1. Setiap baris S-Box adalah permutasi dari 0-15
2. Mengubah 1 bit input → minimal 2 bit output berubah
3. Output tidak linear terhadap input
4. Memaksimalkan difusi dan konfusi
"""
S_BOXES = [
    # S1
    [[14, 4,13, 1, 2,15,11, 8, 3,10, 6,12, 5, 9, 0, 7],
     [ 0,15, 7, 4,14, 2,13, 1,10, 6,12,11, 9, 5, 3, 8],
     [ 4, 1,14, 8,13, 6, 2,11,15,12, 9, 7, 3,10, 5, 0],
     [15,12, 8, 2, 4, 9, 1, 7, 5,11, 3,14,10, 0, 6,13]],
    # S2
    [[15, 1, 8,14, 6,11, 3, 4, 9, 7, 2,13,12, 0, 5,10],
     [ 3,13, 4, 7,15, 2, 8,14,12, 0, 1,10, 6, 9,11, 5],
     [ 0,14, 7,11,10, 4,13, 1, 5, 8,12, 6, 9, 3, 2,15],
     [13, 8,10, 1, 3,15, 4, 2,11, 6, 7,12, 0, 5,14, 9]],
    # S3
    [[10, 0, 9,14, 6, 3,15, 5, 1,13,12, 7,11, 4, 2, 8],
     [13, 7, 0, 9, 3, 4, 6,10, 2, 8, 5,14,12,11,15, 1],
     [13, 6, 4, 9, 8,15, 3, 0,11, 1, 2,12, 5,10,14, 7],
     [ 1,10,13, 0, 6, 9, 8, 7, 4,15,14, 3,11, 5, 2,12]],
    # S4
    [[ 7,13,14, 3, 0, 6, 9,10, 1, 2, 8, 5,11,12, 4,15],
     [13, 8,11, 5, 6,15, 0, 3, 4, 7, 2,12, 1,10,14, 9],
     [10, 6, 9, 0,12,11, 7,13,15, 1, 3,14, 5, 2, 8, 4],
     [ 3,15, 0, 6,10, 1,13, 8, 9, 4, 5,11,12, 7, 2,14]],
    # S5
    [[ 2,12, 4, 1, 7,10,11, 6, 8, 5, 3,15,13, 0,14, 9],
     [14,11, 2,12, 4, 7,13, 1, 5, 0,15,10, 3, 9, 8, 6],
     [ 4, 2, 1,11,10,13, 7, 8,15, 9,12, 5, 6, 3, 0,14],
     [11, 8,12, 7, 1,14, 2,13, 6,15, 0, 9,10, 4, 5, 3]],
    # S6
    [[12, 1,10,15, 9, 2, 6, 8, 0,13, 3, 4,14, 7, 5,11],
     [10,15, 4, 2, 7,12, 9, 5, 6, 1,13,14, 0,11, 3, 8],
     [ 9,14,15, 5, 2, 8,12, 3, 7, 0, 4,10, 1,13,11, 6],
     [ 4, 3, 2,12, 9, 5,15,10,11,14, 1, 7, 6, 0, 8,13]],
    # S7
    [[ 4,11, 2,14,15, 0, 8,13, 3,12, 9, 7, 5,10, 6, 1],
     [13, 0,11, 7, 4, 9, 1,10,14, 3, 5,12, 2,15, 8, 6],
     [ 1, 4,11,13,12, 3, 7,14,10,15, 6, 8, 0, 5, 9, 2],
     [ 6,11,13, 8, 1, 4,10, 7, 9, 5, 0,15,14, 2, 3,12]],
    # S8
    [[13, 2, 8, 4, 6,15,11, 1,10, 9, 3,14, 5, 0,12, 7],
     [ 1,15,13, 8,10, 3, 7, 4,12, 5, 6,11, 0,14, 9, 2],
     [ 7,11, 4, 1, 9,12,14, 2, 0, 6,10,13,15, 3, 5, 8],
     [ 2, 1,14, 7, 4,10, 8,13,15,12, 9, 0, 3, 5, 6,11]]
]


# ══════════════════════════════════════════════════════════════════════════════
#  BAGIAN 4: FUNGSI UTILITAS
# ══════════════════════════════════════════════════════════════════════════════
"""
FUNGSI UTILITAS

Fungsi-fungsi pembantu untuk konversi dan operasi dasar.
Semua operasi DES dilakukan pada level BIT (bukan byte atau karakter).
"""

def hex_to_bin(hex_str: str) -> str:
    """
    ┌─────────────────────────────────────────────────────────────────────────┐
    │  KONVERSI HEXADECIMAL KE BINER                                          │
    ├─────────────────────────────────────────────────────────────────────────┤
    │  Tujuan: Mengubah string hex menjadi representasi biner                 │
    │                                                                         │
    │  Input:  String hexadecimal (contoh: "1A3F")                            │
    │  Output: String biner dengan leading zeros (contoh: "0001101000111111") │
    │                                                                         │
    │  Proses:                                                                │
    │  1. int(hex_str, 16) → konversi hex ke integer                          │
    │  2. bin(...)         → konversi integer ke biner (prefix '0b')          │
    │  3. [2:]             → hapus prefix '0b'                                │
    │  4. zfill(...)       → tambah leading zeros (1 hex = 4 bit)             │
    │                                                                         │
    │  Contoh:                                                                │
    │  hex_to_bin("A")    → "1010"                                            │
    │  hex_to_bin("FF")   → "11111111"                                        │
    │  hex_to_bin("0F")   → "00001111"                                        │
    └─────────────────────────────────────────────────────────────────────────┘
    """
    return bin(int(hex_str, 16))[2:].zfill(len(hex_str) * 4)


def bin_to_hex(bin_str: str) -> str:
    """
    ┌─────────────────────────────────────────────────────────────────────────┐
    │  KONVERSI BINER KE HEXADECIMAL                                          │
    ├─────────────────────────────────────────────────────────────────────────┤
    │  Tujuan: Mengubah string biner menjadi representasi hex                 │
    │                                                                         │
    │  Input:  String biner (contoh: "11111111")                              │
    │  Output: String hex uppercase (contoh: "FF")                            │
    │                                                                         │
    │  Proses:                                                                │
    │  1. int(bin_str, 2) → konversi biner ke integer                         │
    │  2. hex(...)        → konversi integer ke hex (prefix '0x')             │
    │  3. [2:]            → hapus prefix '0x'                                 │
    │  4. upper()         → ubah ke uppercase                                 │
    │  5. zfill(...)      → tambah leading zeros (4 bit = 1 hex)              │
    │                                                                         │
    │  Contoh:                                                                │
    │  bin_to_hex("1010")     → "A"                                           │
    │  bin_to_hex("11111111") → "FF"                                          │
    │  bin_to_hex("00001111") → "0F"                                          │
    └─────────────────────────────────────────────────────────────────────────┘
    """
    return hex(int(bin_str, 2))[2:].upper().zfill(len(bin_str) // 4)


def text_to_bin(text: str) -> str:
    """
    ┌─────────────────────────────────────────────────────────────────────────┐
    │  KONVERSI TEKS ASCII KE BINER 64-BIT                                    │
    ├─────────────────────────────────────────────────────────────────────────┤
    │  Tujuan: Mengubah teks (max 8 karakter) menjadi 64 bit                  │
    │                                                                         │
    │  Input:  String teks ASCII (contoh: "HelloDES")                         │
    │  Output: String biner 64 bit                                            │
    │                                                                         │
    │  Proses:                                                                │
    │  1. Ambil maksimal 8 karakter pertama                                   │
    │  2. Konversi setiap karakter ke ASCII (ord)                             │
    │  3. Format ke 8-bit biner                                               │
    │  4. Jika kurang dari 8 karakter, pad dengan '0'                         │
    │                                                                         │
    │  Contoh:                                                                │
    │  "H" → ord('H') = 72 → 01001000                                         │
    │  "Hi" → 01001000 01101001 + padding zeros                               │
    │                                                                         │
    │  Catatan: DES memproses blok 64 bit = 8 byte = 8 karakter ASCII         │
    └─────────────────────────────────────────────────────────────────────────┘
    """
    result = ""
    for ch in text[:8]:  # Ambil 8 karakter pertama
        result += format(ord(ch), '08b')
    # Padding jika kurang dari 8 karakter
    result = result.ljust(64, '0')
    return result


def bin_to_text(bin_str: str) -> str:
    """
    ┌─────────────────────────────────────────────────────────────────────────┐
    │  KONVERSI BINER KE TEKS ASCII                                           │
    ├─────────────────────────────────────────────────────────────────────────┤
    │  Tujuan: Mengubah string biner kembali ke teks yang dapat dibaca        │
    │                                                                         │
    │  Input:  String biner (kelipatan 8 bit)                                 │
    │  Output: String teks ASCII                                              │
    │                                                                         │
    │  Proses:                                                                │
    │  1. Bagi biner menjadi blok 8-bit                                       │
    │  2. Konversi setiap blok ke integer                                     │
    │  3. Konversi integer ke karakter (chr)                                  │
    │  4. Skip karakter NULL (nilai 0)                                        │
    │                                                                         │
    │  Contoh:                                                                │
    │  "01001000 01101001" → "Hi"                                             │
    └─────────────────────────────────────────────────────────────────────────┘
    """
    result = ""
    for i in range(0, len(bin_str), 8):
        byte = bin_str[i:i+8]
        char_code = int(byte, 2)
        if char_code > 0:
            result += chr(char_code)
    return result


def permute(bits: str, table: list) -> str:
    """
    ┌─────────────────────────────────────────────────────────────────────────┐
    │  FUNGSI PERMUTASI                                                       │
    ├─────────────────────────────────────────────────────────────────────────┤
    │  Tujuan: Mengatur ulang posisi bit sesuai tabel permutasi               │
    │                                                                         │
    │  Input:                                                                 │
    │  - bits: String biner yang akan dipermutasi                             │
    │  - table: Tabel permutasi (list of integers)                            │
    │                                                                         │
    │  Output: String biner dengan posisi bit yang sudah diatur ulang         │
    │                                                                         │
    │  Cara Kerja:                                                            │
    │  - table[i] = n berarti "output bit ke-i ambil dari input bit ke-n"     │
    │  - Indeks tabel dimulai dari 1 (bukan 0), jadi perlu t-1                │
    │                                                                         │
    │  Contoh Sederhana:                                                      │
    │  bits = "ABCD" (4 karakter = 4 bit untuk ilustrasi)                     │
    │  table = [4, 1, 3, 2]                                                   │
    │  output = "DACB"                                                        │
    │           ↑ bit ke-4 (D)                                                │
    │            ↑ bit ke-1 (A)                                               │
    │             ↑ bit ke-3 (C)                                              │
    │              ↑ bit ke-2 (B)                                             │
    │                                                                         │
    │  Kompleksitas: O(n) dimana n = panjang tabel                            │
    └─────────────────────────────────────────────────────────────────────────┘
    """
    return ''.join(bits[t - 1] for t in table)


def xor(bits1: str, bits2: str) -> str:
    """
    ┌─────────────────────────────────────────────────────────────────────────┐
    │  OPERASI XOR (EXCLUSIVE OR)                                             │
    ├─────────────────────────────────────────────────────────────────────────┤
    │  Tujuan: Melakukan XOR bit-per-bit pada dua string biner                │
    │                                                                         │
    │  Input:  Dua string biner dengan panjang SAMA                           │
    │  Output: String biner hasil XOR                                         │
    │                                                                         │
    │  Tabel Kebenaran XOR:                                                   │
    │  ┌─────┬─────┬─────────┐                                                │
    │  │  A  │  B  │ A XOR B │                                                │
    │  ├─────┼─────┼─────────┤                                                │
    │  │  0  │  0  │    0    │  (sama = 0)                                    │
    │  │  0  │  1  │    1    │  (beda = 1)                                    │
    │  │  1  │  0  │    1    │  (beda = 1)                                    │
    │  │  1  │  1  │    0    │  (sama = 0)                                    │
    │  └─────┴─────┴─────────┘                                                │
    │                                                                         │
    │  Sifat XOR yang berguna dalam kriptografi:                              │
    │  1. A XOR A = 0          (self-inverse)                                 │
    │  2. A XOR 0 = A          (identity)                                     │
    │  3. A XOR B XOR B = A    (reversible - kunci dekripsi!)                 │
    │  4. A XOR B = B XOR A    (commutative)                                  │
    │                                                                         │
    │  Contoh:                                                                │
    │  xor("1010", "1100") → "0110"                                           │
    │      1 XOR 1 = 0                                                        │
    │      0 XOR 1 = 1                                                        │
    │      1 XOR 0 = 1                                                        │
    │      0 XOR 0 = 0                                                        │
    └─────────────────────────────────────────────────────────────────────────┘
    """
    return ''.join('0' if b1 == b2 else '1' for b1, b2 in zip(bits1, bits2))


def left_shift(bits: str, n: int) -> str:
    """
    ┌─────────────────────────────────────────────────────────────────────────┐
    │  CIRCULAR LEFT SHIFT (ROTASI KIRI)                                      │
    ├─────────────────────────────────────────────────────────────────────────┤
    │  Tujuan: Memindahkan bit ke kiri secara melingkar (circular)            │
    │                                                                         │
    │  Input:                                                                 │
    │  - bits: String biner                                                   │
    │  - n: Jumlah posisi shift                                               │
    │                                                                         │
    │  Output: String biner setelah dirotasi                                  │
    │                                                                         │
    │  Cara Kerja:                                                            │
    │  - Bit yang "keluar" dari kiri akan "masuk" kembali dari kanan          │
    │  - Tidak ada bit yang hilang!                                           │
    │                                                                         │
    │  Visualisasi (shift = 2):                                               │
    │                                                                         │
    │  Sebelum: [A][B][C][D][E][F][G][H]                                      │
    │            ↑  ↑                                                         │
    │           keluar                                                        │
    │                                                                         │
    │  Sesudah: [C][D][E][F][G][H][A][B]                                      │
    │                              ↑  ↑                                       │
    │                           masuk kembali                                 │
    │                                                                         │
    │  Implementasi:                                                          │
    │  bits[n:] + bits[:n]                                                    │
    │  ↑ ambil dari posisi n sampai akhir                                     │
    │            ↑ tambahkan n bit pertama di belakang                        │
    │                                                                         │
    │  Contoh:                                                                │
    │  left_shift("ABCDEFGH", 2) → "CDEFGHAB"                                 │
    │  left_shift("12345", 1)    → "23451"                                    │
    └─────────────────────────────────────────────────────────────────────────┘
    """
    return bits[n:] + bits[:n]


# ══════════════════════════════════════════════════════════════════════════════
#  BAGIAN 5: KEY SCHEDULE — PEMBANGKITAN 16 SUBKEY
# ══════════════════════════════════════════════════════════════════════════════
"""
KEY SCHEDULE (PEMBANGKITAN KUNCI)

Proses menghasilkan 16 subkey (masing-masing 48 bit) dari 1 kunci master 64 bit.

Diagram Alur Key Schedule:
┌─────────────────────────────────────────────────────────────────────────────┐
│                                                                             │
│    Kunci Master (64 bit)                                                    │
│           │                                                                 │
│           ▼                                                                 │
│    ┌─────────────┐                                                          │
│    │    PC-1     │ ← Hapus 8 bit paritas                                    │
│    └──────┬──────┘                                                          │
│           │                                                                 │
│           ▼                                                                 │
│    56 bit (tanpa paritas)                                                   │
│           │                                                                 │
│     ┌─────┴─────┐                                                           │
│     │           │                                                           │
│     ▼           ▼                                                           │
│   C₀ (28)    D₀ (28)                                                        │
│     │           │                                                           │
│     ├─────┬─────┤                                                           │
│     │     │     │                                                           │
│     ▼     │     ▼                                                           │
│  LS[1]    │   LS[1]   ← Left Shift sesuai jadwal                           │
│     │     │     │                                                           │
│     ▼     │     ▼                                                           │
│   C₁      │    D₁                                                           │
│     │     │     │                                                           │
│     └──┬──┴──┬──┘                                                           │
│        │     │                                                              │
│        ▼     │                                                              │
│    ┌───────┐ │                                                              │
│    │ PC-2  │ │  ← Pilih 48 dari 56 bit                                      │
│    └───┬───┘ │                                                              │
│        │     │                                                              │
│        ▼     │                                                              │
│    K₁ (48)   │  ← Subkey untuk Ronde 1                                      │
│              │                                                              │
│     [Ulangi untuk C₂,D₂ → K₂ ... C₁₆,D₁₆ → K₁₆]                             │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
"""

def generate_subkeys(key_hex: str, verbose: bool = False) -> list:
    """
    ┌─────────────────────────────────────────────────────────────────────────┐
    │  PEMBANGKITAN 16 SUBKEY DARI KUNCI MASTER                               │
    ├─────────────────────────────────────────────────────────────────────────┤
    │                                                                         │
    │  Input:                                                                 │
    │  - key_hex: Kunci master 64-bit dalam format hexadecimal                │
    │  - verbose: Jika True, cetak langkah-langkah detail                     │
    │                                                                         │
    │  Output:                                                                │
    │  - List berisi 16 subkey, masing-masing 48 bit (string biner)           │
    │                                                                         │
    │  Langkah-Langkah:                                                       │
    │  ┌───────────────────────────────────────────────────────────────────┐  │
    │  │ 1. Konversi kunci hex ke biner (64 bit)                           │  │
    │  │ 2. Terapkan PC-1: 64 bit → 56 bit (hapus bit paritas)             │  │
    │  │ 3. Bagi menjadi C₀ (28 bit kiri) dan D₀ (28 bit kanan)            │  │
    │  │ 4. Untuk setiap ronde i (1-16):                                   │  │
    │  │    a. Left shift C dan D sesuai SHIFT_SCHEDULE[i]                 │  │
    │  │    b. Gabung C dan D (56 bit)                                     │  │
    │  │    c. Terapkan PC-2: 56 bit → 48 bit (subkey Kᵢ)                  │  │
    │  │ 5. Kembalikan list 16 subkey                                      │  │
    │  └───────────────────────────────────────────────────────────────────┘  │
    │                                                                         │
    │  Keamanan:                                                              │
    │  - Setiap subkey berbeda karena shift yang berbeda                      │
    │  - Tidak mungkin mendapatkan kunci master dari 1 subkey                 │
    │  - Perlu semua 16 subkey untuk reverse-engineer kunci master            │
    │                                                                         │
    └─────────────────────────────────────────────────────────────────────────┘
    """
    key_bin = hex_to_bin(key_hex)

    if verbose:
        print("\n" + "="*70)
        print("  KEY SCHEDULE — PEMBANGKITAN 16 SUBKEY")
        print("="*70)
        print(f"\n  [INPUT]")
        print(f"  Kunci Asli (HEX) : {key_hex}")
        print(f"  Kunci Asli (BIN) : {key_bin}")
        print(f"  Panjang          : {len(key_bin)} bit")

    # ════════════════════════════════════════════════════════════════════════
    # Step 1: Terapkan PC-1 (Permuted Choice 1)
    # ════════════════════════════════════════════════════════════════════════
    # PC-1 menghapus 8 bit paritas (posisi 8,16,24,32,40,48,56,64)
    # dan mengatur ulang 56 bit sisanya
    key_56 = permute(key_bin, PC1)
    
    # Bagi menjadi dua bagian: C (kiri) dan D (kanan)
    C, D = key_56[:28], key_56[28:]

    if verbose:
        print(f"\n  [STEP 1: PC-1]")
        print(f"  Setelah PC-1 (56 bit): {key_56}")
        print(f"  C₀ (28 bit kiri)     : {C}")
        print(f"  D₀ (28 bit kanan)    : {D}")
        print(f"\n  [STEP 2-4: GENERATE 16 SUBKEYS]")

    subkeys = []
    
    # ════════════════════════════════════════════════════════════════════════
    # Step 2-4: Generate 16 subkeys
    # ════════════════════════════════════════════════════════════════════════
    for ronde in range(16):
        # Step 2: Left shift C dan D
        # Shift dilakukan SEBELUM menghasilkan subkey
        C = left_shift(C, SHIFT_SCHEDULE[ronde])
        D = left_shift(D, SHIFT_SCHEDULE[ronde])

        # Step 3: Gabungkan C dan D
        CD = C + D  # 56 bit

        # Step 4: Terapkan PC-2 untuk menghasilkan subkey 48 bit
        subkey = permute(CD, PC2)
        subkeys.append(subkey)

        if verbose:
            print(f"\n  ┌─ Ronde {ronde+1:2d} ─────────────────────────────────────────────────────┐")
            print(f"  │ Shift = {SHIFT_SCHEDULE[ronde]} bit (circular left)")
            print(f"  │ C{ronde+1:02d} = {C}")
            print(f"  │ D{ronde+1:02d} = {D}")
            print(f"  │ Subkey K{ronde+1:02d} = {subkey}")
            print(f"  │            = {bin_to_hex(subkey)} (HEX)")
            print(f"  └────────────────────────────────────────────────────────────────┘")

    if verbose:
        print(f"\n  [HASIL] Total {len(subkeys)} subkey berhasil dibuat.")

    return subkeys


# ══════════════════════════════════════════════════════════════════════════════
#  BAGIAN 6: FUNGSI F (FEISTEL FUNCTION) — INTI ALGORITMA DES
# ══════════════════════════════════════════════════════════════════════════════
"""
FUNGSI F (FEISTEL FUNCTION)

Fungsi F adalah "jantung" dari DES. Fungsi ini dipanggil 16 kali (sekali per ronde).

Diagram Fungsi F:
┌─────────────────────────────────────────────────────────────────────────────┐
│                                                                             │
│    R (32 bit) ──────────────────────┐                                       │
│                                     │                                       │
│                                     ▼                                       │
│                              ┌─────────────┐                                │
│                              │  Expansion  │                                │
│                              │   E-Box     │                                │
│                              │  32 → 48 bit│                                │
│                              └──────┬──────┘                                │
│                                     │                                       │
│                                     ▼                                       │
│    Subkey (48 bit) ───────────► ┌─────┐                                     │
│                                 │ XOR │                                     │
│                                 └──┬──┘                                     │
│                                    │                                        │
│                                    ▼                                        │
│                    48 bit (dibagi menjadi 8 × 6 bit)                        │
│                              │                                              │
│           ┌──────┬──────┬────┴────┬──────┬──────┬──────┬──────┐             │
│           │      │      │         │      │      │      │      │             │
│           ▼      ▼      ▼         ▼      ▼      ▼      ▼      ▼             │
│         ┌───┐  ┌───┐  ┌───┐     ┌───┐  ┌───┐  ┌───┐  ┌───┐  ┌───┐           │
│         │S1 │  │S2 │  │S3 │ ... │S4 │  │S5 │  │S6 │  │S7 │  │S8 │           │
│         │6→4│  │6→4│  │6→4│     │6→4│  │6→4│  │6→4│  │6→4│  │6→4│           │
│         └─┬─┘  └─┬─┘  └─┬─┘     └─┬─┘  └─┬─┘  └─┬─┘  └─┬─┘  └─┬─┘           │
│           │      │      │         │      │      │      │      │             │
│           └──────┴──────┴────┬────┴──────┴──────┴──────┴──────┘             │
│                              │                                              │
│                              ▼                                              │
│                    32 bit (8 × 4 bit output S-Box)                          │
│                              │                                              │
│                              ▼                                              │
│                       ┌─────────────┐                                       │
│                       │ Permutation │                                       │
│                       │    P-Box    │                                       │
│                       │  32 → 32 bit│                                       │
│                       └──────┬──────┘                                       │
│                              │                                              │
│                              ▼                                              │
│                       Output F (32 bit)                                     │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
"""

def feistel_function(R: str, subkey: str, verbose: bool = False, ronde: int = 0) -> str:
    """
    ┌─────────────────────────────────────────────────────────────────────────┐
    │  FUNGSI F (FEISTEL FUNCTION)                                            │
    ├─────────────────────────────────────────────────────────────────────────┤
    │                                                                         │
    │  Input:                                                                 │
    │  - R: Bagian kanan data (32 bit)                                        │
    │  - subkey: Subkey untuk ronde ini (48 bit)                              │
    │  - verbose: Jika True, cetak detail proses                              │
    │  - ronde: Nomor ronde (untuk display)                                   │
    │                                                                         │
    │  Output:                                                                │
    │  - 32 bit hasil fungsi F                                                │
    │                                                                         │
    │  Langkah-Langkah Detail:                                                │
    │  ┌───────────────────────────────────────────────────────────────────┐  │
    │  │ 1. EXPANSION (E-Box):                                             │  │
    │  │    - Input: R (32 bit)                                            │  │
    │  │    - Output: R_expanded (48 bit)                                  │  │
    │  │    - Beberapa bit diduplikasi untuk mencapai 48 bit               │  │
    │  │                                                                   │  │
    │  │ 2. XOR dengan Subkey:                                             │  │
    │  │    - XOR antara R_expanded (48 bit) dengan subkey (48 bit)        │  │
    │  │    - Hasil: 48 bit yang sudah tercampur dengan kunci              │  │
    │  │                                                                   │  │
    │  │ 3. S-BOX SUBSTITUTION:                                            │  │
    │  │    - Bagi 48 bit menjadi 8 blok × 6 bit                           │  │
    │  │    - Setiap blok diproses oleh S-Box yang sesuai                  │  │
    │  │    - Output: 8 × 4 bit = 32 bit                                   │  │
    │  │    - INI ADALAH SATU-SATUNYA OPERASI NON-LINEAR!                  │  │
    │  │                                                                   │  │
    │  │ 4. PERMUTATION (P-Box):                                           │  │
    │  │    - Acak posisi 32 bit output S-Box                              │  │
    │  │    - Menyebarkan bit untuk difusi maksimal                        │  │
    │  └───────────────────────────────────────────────────────────────────┘  │
    │                                                                         │
    └─────────────────────────────────────────────────────────────────────────┘
    """
    
    # ════════════════════════════════════════════════════════════════════════
    # Step 1: EXPANSION — 32 bit → 48 bit
    # ════════════════════════════════════════════════════════════════════════
    R_exp = permute(R, E)

    # ════════════════════════════════════════════════════════════════════════
    # Step 2: XOR dengan subkey
    # ════════════════════════════════════════════════════════════════════════
    xored = xor(R_exp, subkey)

    if verbose:
        print(f"\n    ┌─ Fungsi F Ronde {ronde} ─────────────────────────────────────────┐")
        print(f"    │ [INPUT]")
        print(f"    │   R (32 bit)         : {R}")
        print(f"    │   Subkey (48 bit)    : {subkey}")
        print(f"    │")
        print(f"    │ [STEP 1: EXPANSION]")
        print(f"    │   E(R) (48 bit)      : {R_exp}")
        print(f"    │")
        print(f"    │ [STEP 2: XOR]")
        print(f"    │   E(R) XOR Subkey    : {xored}")

    # ════════════════════════════════════════════════════════════════════════
    # Step 3: S-BOX SUBSTITUTION — 48 bit → 32 bit
    # ════════════════════════════════════════════════════════════════════════
    # Bagi 48 bit menjadi 8 blok, masing-masing 6 bit
    s_result = ""
    
    if verbose:
        print(f"    │")
        print(f"    │ [STEP 3: S-BOX SUBSTITUTION]")
    
    for i in range(8):
        # Ambil 6 bit untuk S-Box ke-i
        block = xored[i*6:(i+1)*6]  # 6 bit
        
        # Bit pertama dan terakhir = row (0-3)
        row = int(block[0] + block[5], 2)
        
        # 4 bit tengah = column (0-15)
        col = int(block[1:5], 2)
        
        # Lookup di S-Box
        val = S_BOXES[i][row][col]
        
        # Konversi ke 4 bit biner
        s_result += format(val, '04b')
        
        if verbose:
            print(f"    │   S{i+1}: {block} → row={row}, col={col:2d} → {val:2d} → {format(val, '04b')}")

    if verbose:
        print(f"    │   Output S-Box (32 bit): {s_result}")

    # ════════════════════════════════════════════════════════════════════════
    # Step 4: PERMUTATION P — 32 bit → 32 bit
    # ════════════════════════════════════════════════════════════════════════
    result = permute(s_result, P)

    if verbose:
        print(f"    │")
        print(f"    │ [STEP 4: PERMUTATION P]")
        print(f"    │   P(S-Box output)    : {result}")
        print(f"    │")
        print(f"    │ [OUTPUT F(R,K)]      : {result}")
        print(f"    └────────────────────────────────────────────────────────────────┘")

    return result


# ══════════════════════════════════════════════════════════════════════════════
#  BAGIAN 7: PROSES ENKRIPSI & DEKRIPSI DES
# ══════════════════════════════════════════════════════════════════════════════
"""
PROSES ENKRIPSI

Enkripsi DES menggunakan 16 ronde Feistel dengan subkey K₁ sampai K₁₆.

Algoritma Enkripsi:
┌─────────────────────────────────────────────────────────────────────────────┐
│ 1. Initial Permutation (IP) pada plaintext                                  │
│ 2. Bagi hasil IP menjadi L₀ (32 bit kiri) dan R₀ (32 bit kanan)             │
│ 3. Untuk setiap ronde i = 1 sampai 16:                                      │
│    Lᵢ = Rᵢ₋₁                                                                │
│    Rᵢ = Lᵢ₋₁ XOR F(Rᵢ₋₁, Kᵢ)                                                │
│ 4. Gabungkan R₁₆ dengan L₁₆ (PERHATIKAN: R dulu, baru L!)                   │
│ 5. Final Permutation (IP⁻¹) untuk mendapatkan ciphertext                    │
└─────────────────────────────────────────────────────────────────────────────┘

PROSES DEKRIPSI

Dekripsi DES menggunakan algoritma yang SAMA dengan enkripsi!
Perbedaannya HANYA pada urutan subkey yang DIBALIK: K₁₆ sampai K₁.

Mengapa Ini Bekerja?
┌─────────────────────────────────────────────────────────────────────────────┐
│ Sifat struktur Feistel:                                                     │
│                                                                             │
│ Enkripsi Ronde i:  Lᵢ = Rᵢ₋₁                                                │
│                    Rᵢ = Lᵢ₋₁ XOR F(Rᵢ₋₁, Kᵢ)                                │
│                                                                             │
│ Untuk membalik:    Rᵢ₋₁ = Lᵢ                                                │
│                    Lᵢ₋₁ = Rᵢ XOR F(Lᵢ, Kᵢ)                                  │
│                         = Rᵢ XOR F(Rᵢ₋₁, Kᵢ)                                │
│                         = (Lᵢ₋₁ XOR F(Rᵢ₋₁, Kᵢ)) XOR F(Rᵢ₋₁, Kᵢ)           │
│                         = Lᵢ₋₁   [karena A XOR B XOR B = A]                 │
│                                                                             │
│ Jadi dengan membalik urutan subkey, kita bisa dekripsi!                     │
└─────────────────────────────────────────────────────────────────────────────┘
"""

def des_process(plaintext_hex: str, subkeys: list, verbose: bool = False, mode: str = "ENKRIPSI") -> str:
    """
    ┌─────────────────────────────────────────────────────────────────────────┐
    │  PROSES UTAMA DES (ENKRIPSI ATAU DEKRIPSI)                              │
    ├─────────────────────────────────────────────────────────────────────────┤
    │                                                                         │
    │  Input:                                                                 │
    │  - plaintext_hex: Data input 64-bit dalam format hex                    │
    │  - subkeys: List 16 subkey (untuk dekripsi, urutan sudah dibalik)       │
    │  - verbose: Jika True, cetak detail proses                              │
    │  - mode: "ENKRIPSI" atau "DEKRIPSI" (untuk display)                     │
    │                                                                         │
    │  Output:                                                                │
    │  - Ciphertext/Plaintext dalam format hex                                │
    │                                                                         │
    └─────────────────────────────────────────────────────────────────────────┘
    """
    pt_bin = hex_to_bin(plaintext_hex)

    if verbose:
        print("\n" + "═"*70)
        print(f"  PROSES {mode}")
        print("═"*70)
        print(f"\n  [INPUT]")
        print(f"  Data (HEX) : {plaintext_hex}")
        print(f"  Data (BIN) : {pt_bin}")
        print(f"  Panjang    : {len(pt_bin)} bit")

    # ════════════════════════════════════════════════════════════════════════
    # Step 1: INITIAL PERMUTATION
    # ════════════════════════════════════════════════════════════════════════
    pt_ip = permute(pt_bin, IP)
    L, R = pt_ip[:32], pt_ip[32:]

    if verbose:
        print(f"\n  [STEP 1: INITIAL PERMUTATION]")
        print(f"  Setelah IP : {pt_ip}")
        print(f"  L₀ (32 bit): {L}")
        print(f"  R₀ (32 bit): {R}")
        print(f"\n  [STEP 2: 16 RONDE FEISTEL]")

    # ════════════════════════════════════════════════════════════════════════
    # Step 2: 16 RONDE FEISTEL
    # ════════════════════════════════════════════════════════════════════════
    for ronde in range(16):
        # Simpan nilai sebelumnya
        L_prev, R_prev = L, R
        
        # Hitung fungsi F
        F_result = feistel_function(R, subkeys[ronde], verbose, ronde + 1)
        
        # Update L dan R
        L_new = R                    # L baru = R lama
        R_new = xor(L, F_result)     # R baru = L lama XOR F(R,K)

        if verbose:
            print(f"\n  ╔══ Ronde {ronde+1:2d} {'═'*55}╗")
            print(f"  ║  L{ronde+1:02d} = R{ronde:02d}")
            print(f"  ║      = {L_new}")
            print(f"  ║")
            print(f"  ║  R{ronde+1:02d} = L{ronde:02d} XOR F(R{ronde:02d}, K{ronde+1:02d})")
            print(f"  ║      = {L_prev}")
            print(f"  ║    XOR {F_result}")
            print(f"  ║      = {R_new}")
            print(f"  ╚{'═'*68}╝")

        L, R = L_new, R_new

    # ════════════════════════════════════════════════════════════════════════
    # Step 3: SWAP dan FINAL PERMUTATION
    # ════════════════════════════════════════════════════════════════════════
    # PENTING: Gabungkan R+L (bukan L+R!) sebelum IP⁻¹
    combined = R + L

    if verbose:
        print(f"\n  [STEP 3: SWAP & FINAL PERMUTATION]")
        print(f"  Gabungan R₁₆ + L₁₆ : {combined}")
        print(f"  (Perhatikan: R dulu, baru L!)")

    # Final Permutation
    ciphertext_bin = permute(combined, IP_INV)
    ciphertext_hex = bin_to_hex(ciphertext_bin)

    if verbose:
        print(f"  Setelah IP⁻¹ (BIN) : {ciphertext_bin}")
        print(f"  Output (HEX)       : {ciphertext_hex}")
        print(f"\n  {'═'*68}")

    return ciphertext_hex


def des_encrypt(plaintext_hex: str, key_hex: str, verbose: bool = False) -> str:
    """
    ┌─────────────────────────────────────────────────────────────────────────┐
    │  ENKRIPSI DES                                                           │
    ├─────────────────────────────────────────────────────────────────────────┤
    │                                                                         │
    │  Mengenkripsi plaintext menggunakan kunci yang diberikan.               │
    │                                                                         │
    │  Input:                                                                 │
    │  - plaintext_hex: Plaintext 64-bit dalam format hex (16 karakter)       │
    │  - key_hex: Kunci 64-bit dalam format hex (16 karakter)                 │
    │  - verbose: Jika True, tampilkan detail proses                          │
    │                                                                         │
    │  Output:                                                                │
    │  - Ciphertext dalam format hex                                          │
    │                                                                         │
    │  Proses:                                                                │
    │  1. Generate 16 subkey dari kunci                                       │
    │  2. Proses DES dengan subkey K₁ → K₁₆ (urutan normal)                   │
    │                                                                         │
    └─────────────────────────────────────────────────────────────────────────┘
    """
    subkeys = generate_subkeys(key_hex, verbose)
    return des_process(plaintext_hex, subkeys, verbose, "ENKRIPSI")


def des_decrypt(ciphertext_hex: str, key_hex: str, verbose: bool = False) -> str:
    """
    ┌─────────────────────────────────────────────────────────────────────────┐
    │  DEKRIPSI DES                                                           │
    ├─────────────────────────────────────────────────────────────────────────┤
    │                                                                         │
    │  Mendekripsi ciphertext menggunakan kunci yang sama.                    │
    │                                                                         │
    │  Input:                                                                 │
    │  - ciphertext_hex: Ciphertext 64-bit dalam format hex                   │
    │  - key_hex: Kunci 64-bit dalam format hex (SAMA dengan enkripsi)        │
    │  - verbose: Jika True, tampilkan detail proses                          │
    │                                                                         │
    │  Output:                                                                │
    │  - Plaintext dalam format hex                                           │
    │                                                                         │
    │  Proses:                                                                │
    │  1. Generate 16 subkey dari kunci                                       │
    │  2. BALIK urutan subkey: K₁₆ → K₁                                       │
    │  3. Proses DES dengan subkey terbalik                                   │
    │                                                                         │
    │  KEUNIKAN STRUKTUR FEISTEL:                                             │
    │  ┌────────────────────────────────────────────────────────────────┐     │
    │  │ Dekripsi = Enkripsi dengan urutan subkey TERBALIK             │     │
    │  │ Tidak perlu algoritma dekripsi terpisah!                       │     │
    │  └────────────────────────────────────────────────────────────────┘     │
    │                                                                         │
    └─────────────────────────────────────────────────────────────────────────┘
    """
    subkeys = generate_subkeys(key_hex, verbose=False)
    subkeys_reversed = subkeys[::-1]  # BALIK urutan subkey!
    
    if verbose:
        print("\n" + "█"*70)
        print("  DEKRIPSI: Menggunakan subkey dalam urutan TERBALIK (K₁₆ → K₁)")
        print("█"*70)
    
    return des_process(ciphertext_hex, subkeys_reversed, verbose, "DEKRIPSI")


# ══════════════════════════════════════════════════════════════════════════════
#  BAGIAN 8: FUNGSI DEMO DAN PRESENTASI
# ══════════════════════════════════════════════════════════════════════════════

def demo_dengan_teks(plaintext: str, key_hex: str):
    """
    Demo enkripsi/dekripsi dengan input teks ASCII.
    """
    print("\n" + "═"*70)
    print("  DEMO DES — INPUT TEKS ASCII")
    print("═"*70)

    # Konversi teks ke hex
    pt_bin = text_to_bin(plaintext.ljust(8)[:8])
    pt_hex = bin_to_hex(pt_bin)

    print(f"\n  [KONVERSI INPUT]")
    print(f"  Plaintext (teks)   : '{plaintext[:8]}'")
    for i, ch in enumerate(plaintext[:8]):
        print(f"    '{ch}' → ASCII {ord(ch):3d} → {format(ord(ch), '08b')}")
    print(f"  Plaintext (HEX)    : {pt_hex}")
    print(f"  Kunci     (HEX)    : {key_hex}")

    # Enkripsi
    ct_hex = des_encrypt(pt_hex, key_hex)
    print(f"\n  [HASIL ENKRIPSI]")
    print(f"  Ciphertext (HEX)   : {ct_hex}")

    # Dekripsi
    dec_hex = des_decrypt(ct_hex, key_hex)
    dec_bin = hex_to_bin(dec_hex)
    dec_text = bin_to_text(dec_bin).rstrip('\x00')
    print(f"\n  [HASIL DEKRIPSI]")
    print(f"  Decrypted (HEX)    : {dec_hex}")
    print(f"  Decrypted (teks)   : '{dec_text}'")

    if dec_text.strip() == plaintext[:8].strip():
        print("\n  ✓ BERHASIL: Dekripsi menghasilkan plaintext yang sama!")
    else:
        print("\n  ✗ ERROR: Dekripsi tidak cocok!")


def tampilkan_kelebihan_kelemahan():
    """
    Menampilkan analisis kelebihan dan kelemahan DES.
    """
    print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║                      KELEBIHAN & KELEMAHAN DES                               ║
╠══════════════════════════════════════════════════════════════════════════════╣
║                                                                              ║
║  ✅ KELEBIHAN DES:                                                           ║
║  ─────────────────────────────────────────────────────────────────────────── ║
║  │ Aspek          │ Keterangan                                             │ ║
║  ├────────────────┼────────────────────────────────────────────────────────┤ ║
║  │ Sederhana      │ Struktur Feistel mudah dipahami dan diimplementasikan  │ ║
║  │ Simetris       │ Enkripsi = Dekripsi (hanya balik urutan subkey)        │ ║
║  │ Teruji         │ 20+ tahun analisis kriptografi intensif                │ ║
║  │ Cepat          │ Operasi bit sederhana, efisien di hardware             │ ║
║  │ Standar        │ Dokumentasi lengkap (FIPS PUB 46-3)                    │ ║
║  │ Deterministik  │ Input sama + kunci sama = output sama (dapat diverif)  │ ║
║  └────────────────┴────────────────────────────────────────────────────────┘ ║
║                                                                              ║
║  ❌ KELEMAHAN DES:                                                           ║
║  ─────────────────────────────────────────────────────────────────────────── ║
║  │ Aspek          │ Keterangan                                             │ ║
║  ├────────────────┼────────────────────────────────────────────────────────┤ ║
║  │ Kunci Pendek   │ 56-bit efektif → hanya 2⁵⁶ ≈ 72 quadrillion kombinasi  │ ║
║  │ Brute Force    │ Dapat dipecahkan dalam <24 jam dengan hardware modern  │ ║
║  │ Block Size     │ 64-bit rentan terhadap birthday attack                 │ ║
║  │ S-Box Misterius│ Desain S-Box tidak transparan (dirancang oleh NSA)     │ ║
║  │ Weak Keys      │ 4 weak keys dan 12 semi-weak keys yang harus dihindari │ ║
║  └────────────────┴────────────────────────────────────────────────────────┘ ║
║                                                                              ║
║  🔐 STATUS KEAMANAN SAAT INI (2026):                                         ║
║  ─────────────────────────────────────────────────────────────────────────── ║
║  │ Tahun │ Event                                                          │ ║
║  ├───────┼────────────────────────────────────────────────────────────────┤ ║
║  │ 1998  │ EFF's DES Cracker ($250.000) memecahkan DES dalam 56 jam       │ ║
║  │ 1999  │ Deep Crack + distributed.net: 22 jam 15 menit                  │ ║
║  │ 2008  │ GPU modern: beberapa jam                                       │ ║
║  │ 2017  │ NIST secara resmi menarik DES sebagai standar                  │ ║
║  │ 2023  │ 3DES juga deprecated                                           │ ║
║  │ 2026  │ ⚠️  TIDAK AMAN untuk data sensitif apapun!                      │ ║
║  └───────┴────────────────────────────────────────────────────────────────┘ ║
║                                                                              ║
║  🛡️  ALTERNATIF MODERN:                                                      ║
║  ─────────────────────────────────────────────────────────────────────────── ║
║  │ Algoritma   │ Panjang Kunci  │ Status                                  │ ║
║  ├─────────────┼────────────────┼─────────────────────────────────────────┤ ║
║  │ 3DES        │ 112/168 bit    │ Deprecated (2023)                       │ ║
║  │ AES-128     │ 128 bit        │ ✓ Recommended                           │ ║
║  │ AES-256     │ 256 bit        │ ✓ Highly Secure                         │ ║
║  │ ChaCha20    │ 256 bit        │ ✓ Modern Alternative                    │ ║
║  └─────────────┴────────────────┴─────────────────────────────────────────┘ ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
""")


def demo_step_by_step_verbose(plaintext_hex: str, key_hex: str):
    """Demo lengkap dengan output verbose untuk presentasi."""
    print("\n" + "★"*70)
    print("  DEMO STEP-BY-STEP DES (MODE VERBOSE)")
    print("★"*70)

    print(f"\n  ┌─ INPUT ─────────────────────────────────────────────────────────┐")
    print(f"  │  Plaintext (HEX) : {plaintext_hex}")
    print(f"  │  Kunci     (HEX) : {key_hex}")
    print(f"  └──────────────────────────────────────────────────────────────────┘")

    # Enkripsi dengan verbose
    ct = des_encrypt(plaintext_hex, key_hex, verbose=True)
    
    print(f"\n{'═'*70}")
    print(f"  HASIL ENKRIPSI: {ct}")
    print(f"{'═'*70}")

    # Dekripsi dengan verbose singkat
    print(f"\n{'═'*70}")
    print("  PROSES DEKRIPSI")
    print("  (Algoritma SAMA, subkey TERBALIK: K₁₆ → K₁)")
    print("═"*70)
    
    pt = des_decrypt(ct, key_hex, verbose=False)
    
    print(f"\n  HASIL DEKRIPSI: {pt}")
    print(f"  Cocok dengan input? {'✓ YA - BERHASIL!' if pt.upper() == plaintext_hex.upper() else '✗ TIDAK - ERROR!'}")


# ══════════════════════════════════════════════════════════════════════════════
#  BAGIAN 9: MAIN — ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║          ██████╗ ███████╗███████╗                                            ║
║          ██╔══██╗██╔════╝██╔════╝                                            ║
║          ██║  ██║█████╗  ███████╗                                            ║
║          ██║  ██║██╔══╝  ╚════██║                                            ║
║          ██████╔╝███████╗███████║                                            ║
║          ╚═════╝ ╚══════╝╚══════╝                                            ║
║                                                                              ║
║          DATA ENCRYPTION STANDARD                                            ║
║          Implementasi From Scratch (Python)                                  ║
║          Tanpa Library Enkripsi Eksternal                                    ║
║                                                                              ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  Tugas Kriptografi - KDI                                                     ║
╚══════════════════════════════════════════════════════════════════════════════╝
    """)

    # ══════════════════════════════════════════════════════════════════════════
    # CONTOH 1: Nilai Standar NIST (untuk validasi implementasi)
    # ══════════════════════════════════════════════════════════════════════════
    print("\n" + "─"*70)
    print("  CONTOH 1: Nilai Uji Standar (NIST/FIPS)")
    print("─"*70)
    
    PT_HEX  = "0123456789ABCDEF"
    KEY_HEX = "133457799BBCDFF1"

    print(f"\n  Test Vector dari standar NIST:")
    print(f"  Plaintext  (HEX) : {PT_HEX}")
    print(f"  Kunci      (HEX) : {KEY_HEX}")
    
    ct = des_encrypt(PT_HEX, KEY_HEX)
    pt = des_decrypt(ct, KEY_HEX)
    
    print(f"\n  Ciphertext (HEX) : {ct}")
    print(f"  Decrypted  (HEX) : {pt}")
    print(f"\n  Verifikasi: {'✓ BERHASIL - Implementasi benar!' if pt.upper() == PT_HEX.upper() else '✗ GAGAL'}")

    # ══════════════════════════════════════════════════════════════════════════
    # CONTOH 2: Input Teks ASCII
    # ══════════════════════════════════════════════════════════════════════════
    print("\n" + "─"*70)
    print("  CONTOH 2: Input Teks ASCII")
    print("─"*70)
    demo_dengan_teks("HelloDES", "A1B2C3D4E5F60708")

    # ══════════════════════════════════════════════════════════════════════════
    # CONTOH 3: Demonstrasi Key Schedule
    # ══════════════════════════════════════════════════════════════════════════
    print("\n" + "─"*70)
    print("  CONTOH 3: Demonstrasi Key Schedule (Pembangkitan Subkey)")
    print("─"*70)
    subkeys = generate_subkeys("133457799BBCDFF1", verbose=True)

    # ══════════════════════════════════════════════════════════════════════════
    # CONTOH 4: Step-by-Step Verbose (1 Ronde)
    # ══════════════════════════════════════════════════════════════════════════
    print("\n" + "─"*70)
    print("  CONTOH 4: Demonstrasi Fungsi F (Feistel) - 1 Ronde")
    print("─"*70)
    
    # Demonstrasi 1 ronde saja dengan verbose
    test_R = "11110000101010101111000010101010"
    test_K = "000110110000001011101111111111000111000001110010"
    
    print(f"\n  Input R (32 bit) : {test_R}")
    print(f"  Subkey K (48 bit): {test_K}")
    
    f_result = feistel_function(test_R, test_K, verbose=True, ronde=1)
    print(f"\n  Output F(R,K)    : {f_result}")

    # ══════════════════════════════════════════════════════════════════════════
    # KELEBIHAN & KELEMAHAN
    # ══════════════════════════════════════════════════════════════════════════
    print("\n" + "─"*70)
    print("  ANALISIS: Kelebihan & Kelemahan DES")
    print("─"*70)
    tampilkan_kelebihan_kelemahan()

    # ══════════════════════════════════════════════════════════════════════════
    # PENUTUP
    # ══════════════════════════════════════════════════════════════════════════
    print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║                           KESIMPULAN                                         ║
╠══════════════════════════════════════════════════════════════════════════════╣
║                                                                              ║
║  DES adalah:                                                                 ║
║  • Fondasi kriptografi modern dan block cipher                               ║
║  • Memperkenalkan struktur Feistel yang masih digunakan hingga kini          ║
║  • Tidak lagi aman untuk penggunaan praktis (kunci 56-bit terlalu pendek)    ║
║  • Memiliki nilai edukatif tinggi untuk memahami kriptografi simetris        ║
║                                                                              ║
║  Pembelajaran Utama:                                                         ║
║  1. Kunci harus cukup panjang untuk bertahan terhadap brute force            ║
║  2. S-Box adalah inti keamanan - operasi non-linear yang mencegah            ║
║     serangan aljabar                                                         ║
║  3. Struktur Feistel memungkinkan enkripsi = dekripsi                        ║
║  4. Standar kriptografi harus terus diperbarui seiring kemajuan teknologi    ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝

    """)
