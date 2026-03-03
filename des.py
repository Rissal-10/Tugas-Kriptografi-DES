"""
=============================================================
  DES (Data Encryption Standard) - Implementasi From Scratch
  Tugas Kriptografi - Algoritma DES
=============================================================
  Algoritma DES diimplementasikan tanpa library enkripsi eksternal.
  Semua logika matematika dan permutasi ditulis manual.
=============================================================
"""

# ───────────────────────────────────────────────────────────
#  TABEL PERMUTASI & SUBSTITUSI (sesuai standar FIPS PUB 46)
# ───────────────────────────────────────────────────────────

# Initial Permutation (IP)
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

# Final Permutation / Inverse IP (IP^-1)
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

# Expansion (E) — memperluas 32 bit menjadi 48 bit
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

# Permutation (P) setelah S-Box
P = [
    16, 7,20,21,29,12,28,17,
     1,15,23,26, 5,18,31,10,
     2, 8,24,14,32,27, 3, 9,
    19,13,30, 6,22,11, 4,25
]

# PC-1 (Permuted Choice 1) — untuk key schedule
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

# PC-2 (Permuted Choice 2) — menghasilkan subkey 48 bit
PC2 = [
    14,17,11,24, 1, 5, 3,28,
    15, 6,21,10,23,19,12, 4,
    26, 8,16, 7,27,20,13, 2,
    41,52,31,37,47,55,30,40,
    51,45,33,48,44,49,39,56,
    34,53,46,42,50,36,29,32
]

# Jumlah geser kiri (Left Shift) per ronde
SHIFT_SCHEDULE = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]

# S-Boxes (8 buah, masing-masing 4x16)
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


# ───────────────────────────────────────────────────────────
#  FUNGSI UTILITAS
# ───────────────────────────────────────────────────────────

def hex_to_bin(hex_str: str) -> str:
    """Konversi string hexadecimal ke string biner."""
    return bin(int(hex_str, 16))[2:].zfill(len(hex_str) * 4)

def bin_to_hex(bin_str: str) -> str:
    """Konversi string biner ke string hexadecimal."""
    return hex(int(bin_str, 2))[2:].upper().zfill(len(bin_str) // 4)

def text_to_bin(text: str) -> str:
    """Konversi teks ASCII ke string biner 64-bit (8 karakter)."""
    result = ""
    for ch in text[:8]:  # Ambil 8 karakter pertama
        result += format(ord(ch), '08b')
    # Padding jika kurang dari 8 karakter
    result = result.ljust(64, '0')
    return result

def bin_to_text(bin_str: str) -> str:
    """Konversi string biner ke teks ASCII."""
    result = ""
    for i in range(0, len(bin_str), 8):
        byte = bin_str[i:i+8]
        char_code = int(byte, 2)
        if char_code > 0:
            result += chr(char_code)
    return result

def permute(bits: str, table: list) -> str:
    """Terapkan tabel permutasi ke string biner."""
    return ''.join(bits[t - 1] for t in table)

def xor(bits1: str, bits2: str) -> str:
    """XOR dua string biner dengan panjang sama."""
    return ''.join('0' if b1 == b2 else '1' for b1, b2 in zip(bits1, bits2))

def left_shift(bits: str, n: int) -> str:
    """Geser kiri sebanyak n bit (circular)."""
    return bits[n:] + bits[:n]


# ───────────────────────────────────────────────────────────
#  KEY SCHEDULE — Pembangkitan 16 Subkey
# ───────────────────────────────────────────────────────────

def generate_subkeys(key_hex: str, verbose: bool = False) -> list:
    """
    Hasilkan 16 subkey 48-bit dari kunci 64-bit.

    Langkah:
      1. PC-1 → 56 bit
      2. Bagi menjadi C0 (28 bit) dan D0 (28 bit)
      3. Geser kiri sesuai SHIFT_SCHEDULE
      4. PC-2 → subkey 48 bit
    """
    key_bin = hex_to_bin(key_hex)

    if verbose:
        print("\n" + "="*60)
        print("  KEY SCHEDULE — PEMBANGKITAN 16 SUBKEY")
        print("="*60)
        print(f"  Kunci Asli (HEX) : {key_hex}")
        print(f"  Kunci Asli (BIN) : {key_bin}")

    # Step 1: PC-1
    key_56 = permute(key_bin, PC1)
    C, D = key_56[:28], key_56[28:]

    if verbose:
        print(f"\n  Setelah PC-1 (56 bit): {key_56}")
        print(f"  C0 (28 bit): {C}")
        print(f"  D0 (28 bit): {D}")

    subkeys = []
    for ronde in range(16):
        # Step 2: Left shift
        C = left_shift(C, SHIFT_SCHEDULE[ronde])
        D = left_shift(D, SHIFT_SCHEDULE[ronde])

        # Step 3: PC-2 → subkey 48 bit
        CD = C + D
        subkey = permute(CD, PC2)
        subkeys.append(subkey)

        if verbose:
            print(f"\n  Ronde {ronde+1:2d} | Shift={SHIFT_SCHEDULE[ronde]}")
            print(f"    C{ronde+1}: {C}")
            print(f"    D{ronde+1}: {D}")
            print(f"    Subkey K{ronde+1}: {subkey}  [{bin_to_hex(subkey)}]")

    return subkeys


# ───────────────────────────────────────────────────────────
#  FUNGSI F (Feistel Function)
# ───────────────────────────────────────────────────────────

def feistel_function(R: str, subkey: str, verbose: bool = False, ronde: int = 0) -> str:
    """
    Fungsi F Feistel:
      1. Expansion E: 32 bit → 48 bit
      2. XOR dengan subkey (48 bit)
      3. S-Box substitution: 48 bit → 32 bit
      4. Permutasi P: 32 bit → 32 bit
    """
    # Step 1: Expansion
    R_exp = permute(R, E)

    # Step 2: XOR dengan subkey
    xored = xor(R_exp, subkey)

    if verbose:
        print(f"\n    [Ronde {ronde}] Fungsi F:")
        print(f"      R (32-bit)       : {R}")
        print(f"      Setelah Ekspansi : {R_exp}")
        print(f"      Subkey           : {subkey}")
        print(f"      Setelah XOR      : {xored}")

    # Step 3: S-Box (6 bit → 4 bit per S-Box)
    s_result = ""
    for i in range(8):
        block = xored[i*6:(i+1)*6]        # 6 bit
        row = int(block[0] + block[5], 2)  # bit pertama & terakhir → row (0-3)
        col = int(block[1:5], 2)           # 4 bit tengah → col (0-15)
        val = S_BOXES[i][row][col]
        s_result += format(val, '04b')     # Output 4 bit

    if verbose:
        print(f"      Setelah S-Box    : {s_result}")

    # Step 4: Permutasi P
    result = permute(s_result, P)

    if verbose:
        print(f"      Setelah P        : {result}")

    return result


# ───────────────────────────────────────────────────────────
#  ENKRIPSI & DEKRIPSI DES
# ───────────────────────────────────────────────────────────

def des_process(plaintext_hex: str, subkeys: list, verbose: bool = False, mode: str = "ENKRIPSI") -> str:
    """
    Proses utama DES (enkripsi atau dekripsi).
    Untuk dekripsi, gunakan subkeys dalam urutan terbalik.

    Langkah:
      1. Initial Permutation (IP)
      2. 16 Ronde Feistel
      3. Final Permutation (IP^-1)c
    """
    pt_bin = hex_to_bin(plaintext_hex)

    if verbose:
        print("\n" + "="*60)
        print(f"  PROSES {mode}")
        print("="*60)
        print(f"  Input (HEX) : {plaintext_hex}")
        print(f"  Input (BIN) : {pt_bin}")

    # Step 1: Initial Permutation
    pt_ip = permute(pt_bin, IP)
    L, R = pt_ip[:32], pt_ip[32:]

    if verbose:
        print(f"\n  Setelah IP  : {pt_ip}")
        print(f"  L0 : {L}")
        print(f"  R0 : {R}")

    # Step 2: 16 Ronde Feistel
    for ronde in range(16):
        L_new = R
        F_result = feistel_function(R, subkeys[ronde], verbose, ronde + 1)
        R_new = xor(L, F_result)

        if verbose:
            print(f"\n  >>> Ronde {ronde+1:2d}")
            print(f"      L{ronde+1} = R{ronde} = {L_new}")
            print(f"      R{ronde+1} = L{ronde} XOR F(R{ronde},K{ronde+1})")
            print(f"           = {L} XOR {F_result}")
            print(f"           = {R_new}")

        L, R = L_new, R_new

    # Tukar L dan R sebelum IP^-1 (RL bukan LR!)
    combined = R + L

    if verbose:
        print(f"\n  Gabungan (R16+L16) : {combined}")

    # Step 3: Final Permutation
    ciphertext_bin = permute(combined, IP_INV)
    ciphertext_hex = bin_to_hex(ciphertext_bin)

    if verbose:
        print(f"  Setelah IP^-1 (BIN) : {ciphertext_bin}")
        print(f"  Output (HEX)        : {ciphertext_hex}")

    return ciphertext_hex


def des_encrypt(plaintext_hex: str, key_hex: str, verbose: bool = False) -> str:
    """Enkripsi DES: gunakan subkey K1 → K16."""
    subkeys = generate_subkeys(key_hex, verbose)
    return des_process(plaintext_hex, subkeys, verbose, "ENKRIPSI")


def des_decrypt(ciphertext_hex: str, key_hex: str, verbose: bool = False) -> str:
    """Dekripsi DES: gunakan subkey K16 → K1 (terbalik)."""
    subkeys = generate_subkeys(key_hex, verbose=False)
    subkeys_reversed = subkeys[::-1]  # Balik urutan subkey!
    return des_process(ciphertext_hex, subkeys_reversed, verbose, "DEKRIPSI")


# ───────────────────────────────────────────────────────────
#  FUNGSI DEMO STEP-BY-STEP
# ───────────────────────────────────────────────────────────

def demo_dengan_teks(plaintext: str, key_hex: str):
    """Demo enkripsi/dekripsi dengan input teks ASCII."""
    print("\n" + "="*60)
    print("  DEMO DES — INPUT TEKS")
    print("="*60)

    # Konversi teks ke hex
    pt_bin = text_to_bin(plaintext.ljust(8)[:8])
    pt_hex = bin_to_hex(pt_bin)

    print(f"\n  Plaintext (teks)   : '{plaintext[:8]}'")
    print(f"  Plaintext (HEX)    : {pt_hex}")
    print(f"  Kunci     (HEX)    : {key_hex}")

    # Enkripsi
    ct_hex = des_encrypt(pt_hex, key_hex)
    print(f"\n  Ciphertext (HEX)   : {ct_hex}")

    # Dekripsi
    dec_hex = des_decrypt(ct_hex, key_hex)
    dec_bin = hex_to_bin(dec_hex)
    dec_text = bin_to_text(dec_bin).rstrip('\x00')
    print(f"  Hasil Dekripsi     : '{dec_text}'")

    if dec_text.strip() == plaintext[:8].strip():
        print("\n  ✓ BERHASIL: Dekripsi menghasilkan plaintext yang sama!")
    else:
        print("\n  ✗ ERROR: Dekripsi tidak cocok!")


def demo_step_by_step(plaintext_hex: str, key_hex: str):
    """Demo langkah demi langkah dengan output verbose."""
    print("\n" + "★"*60)
    print("  DEMO STEP-BY-STEP DES (VERBOSE)")
    print("★"*60)

    print(f"\n  INPUT  (HEX) : {plaintext_hex}")
    print(f"  KUNCI  (HEX) : {key_hex}")

    ct = des_encrypt(plaintext_hex, key_hex, verbose=True)
    print(f"\n{'='*60}")
    print(f"  CIPHERTEXT FINAL : {ct}")

    print(f"\n{'='*60}")
    print("  PROSES DEKRIPSI (urutan subkey dibalik K16→K1)")
    print("="*60)
    pt = des_decrypt(ct, key_hex, verbose=True)
    print(f"\n  PLAINTEXT FINAL  : {pt}")
    print(f"  Cocok dengan input? {'✓ YA' if pt.upper() == plaintext_hex.upper() else '✗ TIDAK'}")


# ───────────────────────────────────────────────────────────
#  MAIN — ENTRY POINT
# ───────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n" + "="*60)
    print("  DES — DATA ENCRYPTION STANDARD")
    print("  Implementasi From Scratch (Python)")
    print("  Tanpa Library Enkripsi Eksternal")
    print("="*60)

    # ── Contoh 1: Nilai standar NIST (untuk validasi) ──────
    print("\n" + "─"*60)
    print("  CONTOH 1: Nilai Uji Standar (NIST/FIPS)")
    print("─"*60)
    # Known test vector DES
    PT_HEX  = "0123456789ABCDEF"
    KEY_HEX = "133457799BBCDFF1"

    ct = des_encrypt(PT_HEX, KEY_HEX)
    pt = des_decrypt(ct, KEY_HEX)
    print(f"  Plaintext  (HEX) : {PT_HEX}")
    print(f"  Kunci      (HEX) : {KEY_HEX}")
    print(f"  Ciphertext (HEX) : {ct}")
    print(f"  Decrypted  (HEX) : {pt}")
    print(f"  Cocok? {'✓ YA' if pt.upper() == PT_HEX.upper() else '✗ TIDAK'}")

    # ── Contoh 2: Input Teks ASCII ─────────────────────────
    print("\n" + "─"*60)
    print("  CONTOH 2: Input Teks ASCII")
    print("─"*60)
    demo_dengan_teks("HelloDES", "A1B2C3D4E5F60708")

    # ── Contoh 3: Step-by-Step Verbose ────────────────────
    print("\n" + "─"*60)
    print("  CONTOH 3: Step-by-Step Verbose (1 ronde ditampilkan)")
    print("─"*60)
    # Hanya tampilkan proses ringkas tanpa verbose penuh
    PT2  = "AABBCCDD11223344"
    KEY2 = "0E329232EA6D0D73"
    ct2 = des_encrypt(PT2, KEY2)
    pt2 = des_decrypt(ct2, KEY2)
    print(f"  Plaintext  (HEX) : {PT2}")
    print(f"  Kunci      (HEX) : {KEY2}")
    print(f"  Ciphertext (HEX) : {ct2}")
    print(f"  Decrypted  (HEX) : {pt2}")
    print(f"  Cocok? {'✓ YA' if pt2.upper() == PT2.upper() else '✗ TIDAK'}")

    # ── Contoh 4: Verbose penuh untuk 1 kasus kecil ───────
    print("\n" + "─"*60)
    print("  CONTOH 4: Verbose Lengkap (Subkey + Feistel Rounds)")
    print("─"*60)
    subkeys = generate_subkeys("133457799BBCDFF1", verbose=True)
    print(f"\n  Total subkey dihasilkan: {len(subkeys)}")

    print("\n\n" + "="*60)
    print("  SELESAI! Semua contoh berhasil dijalankan.")
    print("="*60)
