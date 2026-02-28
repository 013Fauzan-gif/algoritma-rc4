"""
==============================================================
  RC4 (Rivest Cipher 4) - Implementasi dari Scratch
  Mata Kuliah: Keamanan Data dan Informasi
==============================================================

RC4 adalah stream cipher yang dikembangkan oleh Ron Rivest (RSA Security) 
pada tahun 1987. Digunakan dalam protokol SSL/TLS, WEP, dan WPA (Wi-Fi).

ALGORITMA RC4 terdiri dari 2 fase utama:
  1. KSA  - Key Scheduling Algorithm  (inisialisasi S-Box)
  2. PRGA - Pseudo-Random Generation Algorithm (generate keystream & enkripsi)
==============================================================
"""

import time

# ─────────────────────────────────────────────
# UTILITAS
# ─────────────────────────────────────────────

def print_header(title):
    print("\n" + "=" * 60)
    print(f"  {title}")
    print("=" * 60)

def print_step(step, desc):
    print(f"\n[STEP {step}] {desc}")
    print("-" * 50)

def tampilkan_sbox(S, label="S-Box"):
    """Tampilkan isi S-Box (16 baris x 16 kolom)"""
    print(f"\n  {label}:")
    for i in range(16):
        row = [f"{S[i*16 + j]:3d}" for j in range(16)]
        print("  " + " ".join(row))

# ─────────────────────────────────────────────
# FASE 1: KEY SCHEDULING ALGORITHM (KSA)
# ─────────────────────────────────────────────

def ksa(key: bytes, verbose=False) -> list:
    """
    Key Scheduling Algorithm:
    - Inisialisasi S-Box dengan nilai 0-255
    - Lakukan permutasi berdasarkan key
    
    Input : key (bytes)
    Output: S-Box (list 256 elemen, sudah dipermutasi)
    """
    n = 256
    
    # Langkah 1: Inisialisasi S-Box dengan 0..255
    S = list(range(n))
    
    if verbose:
        print("  Inisialisasi S[i] = i, untuk i = 0..255")
        print("  Contoh: S[0]=0, S[1]=1, ..., S[255]=255")
    
    # Langkah 2: Buat Key array dengan panjang N
    K = [key[i % len(key)] for i in range(n)]
    
    if verbose:
        key_str = [chr(b) for b in key]
        print(f"\n  Key: {''.join(key_str)} → bytes: {list(key)}")
        print(f"  K[] diulang sepanjang 256: K[0..7] = {K[:8]}...")
    
    # Langkah 3: Permutasi S-Box
    j = 0
    for i in range(n):
        j = (j + S[i] + K[i]) % n
        S[i], S[j] = S[j], S[i]   # swap S[i] dan S[j]
    
    if verbose:
        print("\n  Setelah KSA, S-Box sudah dipermutasi:")
        tampilkan_sbox(S, "S-Box setelah KSA")
    
    return S

# ─────────────────────────────────────────────
# FASE 2: PSEUDO-RANDOM GENERATION ALGORITHM (PRGA)
# ─────────────────────────────────────────────

def prga(S: list, data: bytes, verbose=False) -> bytes:
    """
    Pseudo-Random Generation Algorithm:
    - Generate keystream byte demi byte
    - XOR keystream dengan plaintext/ciphertext
    
    Input : S (S-Box), data (plaintext atau ciphertext)
    Output: hasil XOR (ciphertext atau plaintext)
    """
    S = S.copy()   # jangan ubah S-Box asli
    i = 0
    j = 0
    output = []
    
    if verbose:
        print(f"\n  {'i':>4} {'j':>4} {'S[i]':>6} {'S[j]':>6} {'t':>4} {'K':>4} {'Byte':>6} {'XOR':>5}")
        print("  " + "-" * 55)
    
    for idx, byte in enumerate(data):
        # Perbarui i dan j
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        
        # Swap S[i] dan S[j]
        S[i], S[j] = S[j], S[i]
        
        # Ambil keystream byte K
        t = (S[i] + S[j]) % 256
        K_byte = S[t]
        
        # XOR dengan data
        result = byte ^ K_byte
        output.append(result)
        
        if verbose and idx < 8:  # tampilkan 8 byte pertama
            char_in  = chr(byte) if 32 <= byte < 127 else '?'
            char_out = chr(result) if 32 <= result < 127 else '?'
            print(f"  {i:>4} {j:>4} {S[j]:>6} {S[i]:>6} {t:>4} {K_byte:>4}  "
                  f"'{char_in}'({byte:3d}) XOR {K_byte:3d} = {result:3d} ('{char_out}')")
        elif verbose and idx == 8:
            print("  ... (dan seterusnya)")
    
    return bytes(output)

# ─────────────────────────────────────────────
# ENKRIPSI & DEKRIPSI (sama prosesnya!)
# ─────────────────────────────────────────────

def rc4_encrypt(plaintext: str, key: str, verbose=False) -> bytes:
    """
    Enkripsi RC4:
    plaintext (str) → ciphertext (bytes)
    """
    key_bytes   = key.encode('utf-8')
    plain_bytes = plaintext.encode('utf-8')
    
    S = ksa(key_bytes, verbose=verbose)
    ciphertext = prga(S, plain_bytes, verbose=verbose)
    return ciphertext

def rc4_decrypt(ciphertext: bytes, key: str, verbose=False) -> str:
    """
    Dekripsi RC4:
    ciphertext (bytes) → plaintext (str)
    
    Prosesnya IDENTIK dengan enkripsi (sifat XOR simetris)
    """
    key_bytes = key.encode('utf-8')
    
    S = ksa(key_bytes, verbose=verbose)
    plain_bytes = prga(S, ciphertext, verbose=verbose)
    return plain_bytes.decode('utf-8')

# ─────────────────────────────────────────────
# DEMO UTAMA
# ─────────────────────────────────────────────

def demo_rc4():
    print_header("DEMO RC4 - STREAM CIPHER (From Scratch)")
    print("""
  RC4 dikembangkan oleh Ron Rivest (RSA Security) tahun 1987.
  Digunakan dalam: WEP (Wi-Fi), SSL/TLS (versi lama), WinZip.
  
  Prinsip dasar:
    Plaintext XOR Keystream = Ciphertext
    Ciphertext XOR Keystream = Plaintext  ← (sifat XOR!)
  
  RC4 TIDAK menggunakan block/padding → langsung stream byte per byte.
    """)
    
    time.sleep(1)
    
    # ── Input ───────────────────────────────────
    plaintext = "HelloRC4"
    key       = "SecretKey"
    
    print_step(1, "INPUT")
    print(f"  Plaintext : \"{plaintext}\"")
    print(f"  Key       : \"{key}\"")
    print(f"  Plaintext (ASCII): {[ord(c) for c in plaintext]}")
    print(f"  Key       (ASCII): {[ord(c) for c in key]}")
    
    time.sleep(1)
    
    # ── KSA ─────────────────────────────────────
    print_step(2, "KEY SCHEDULING ALGORITHM (KSA)")
    print("""
  Tujuan: Membuat S-Box (array 0..255) yang sudah dipermutasi
          berdasarkan kunci rahasia.
  
  Rumus  : j = (j + S[i] + K[i]) mod 256
  Lalu   : swap S[i] ↔ S[j]
    """)
    
    key_bytes = key.encode('utf-8')
    S_after_ksa = ksa(key_bytes, verbose=True)
    
    time.sleep(1)
    
    # ── ENKRIPSI ─────────────────────────────────
    print_step(3, "ENKRIPSI - PRGA (Pseudo-Random Generation Algorithm)")
    print("""
  Tujuan: Generate keystream byte per byte, lalu XOR dengan plaintext.
  
  Setiap iterasi:
    i = (i + 1) mod 256
    j = (j + S[i]) mod 256
    swap S[i] ↔ S[j]
    t = (S[i] + S[j]) mod 256
    keystream_byte = S[t]
    ciphertext_byte = plaintext_byte XOR keystream_byte
    """)
    
    ciphertext = rc4_encrypt(plaintext, key, verbose=True)
    
    print(f"\n  ✅ Ciphertext (hex) : {ciphertext.hex().upper()}")
    print(f"  ✅ Ciphertext (raw) : {list(ciphertext)}")
    
    time.sleep(1)
    
    # ── DEKRIPSI ─────────────────────────────────
    print_step(4, "DEKRIPSI - Proses IDENTIK dengan Enkripsi!")
    print("""
  Karena XOR bersifat reversibel:
    A XOR B = C  →  C XOR B = A
  
  Maka cukup jalankan RC4 lagi dengan ciphertext + key yang sama!
    """)
    
    decrypted = rc4_decrypt(ciphertext, key, verbose=True)
    
    print(f"\n  ✅ Hasil Dekripsi : \"{decrypted}\"")
    
    time.sleep(1)
    
    # ── VERIFIKASI ───────────────────────────────
    print_step(5, "VERIFIKASI HASIL")
    print(f"  Plaintext  asli    : \"{plaintext}\"")
    print(f"  Ciphertext (hex)   : {ciphertext.hex().upper()}")
    print(f"  Plaintext  recover : \"{decrypted}\"")
    
    if plaintext == decrypted:
        print("\n  ✅ SUKSES! Dekripsi menghasilkan plaintext yang sama.")
    else:
        print("\n  ❌ GAGAL! Ada kesalahan dalam proses.")
    
    # ── UJI INTERAKTIF ──────────────────────────
    print_header("UJI COBA INTERAKTIF")
    print("  Sekarang giliran kamu mencoba!\n")
    
    user_text = input("  Masukkan plaintext : ")
    user_key  = input("  Masukkan key       : ")
    
    if not user_text or not user_key:
        print("  (Input kosong, demo selesai.)")
        return
    
    print("\n  ⏳ Memproses...")
    time.sleep(0.5)
    
    ct = rc4_encrypt(user_text, user_key)
    pt = rc4_decrypt(ct, user_key)
    
    print(f"\n  Plaintext   : \"{user_text}\"")
    print(f"  Key         : \"{user_key}\"")
    print(f"  Ciphertext  : {ct.hex().upper()}")
    print(f"  Dekripsi    : \"{pt}\"")
    print(f"  Berhasil?   : {'✅ YA' if user_text == pt else '❌ TIDAK'}")
    
    # ── KELEBIHAN & KELEMAHAN ────────────────────
    print_header("ANALISIS KEAMANAN RC4")
    print("""
  KELEBIHAN:
  ✅ Sangat cepat dan ringan (cocok untuk hardware terbatas)
  ✅ Sederhana untuk diimplementasikan
  ✅ Tidak memerlukan padding (stream cipher)

  KELEMAHAN:
  ❌ Tidak aman jika key digunakan ulang (key reuse)
  ❌ Byte awal keystream bias (dapat diprediksi) → WEP dipecahkan!
  ❌ Sudah dilarang di TLS 1.3 (RFC 7465, 2015)
  ❌ Rentan terhadap serangan Fluhrer-Mantin-Shamir (FMS Attack)

  STATUS SAAT INI:
  ⛔ RC4 sudah TIDAK DIREKOMENDASIKAN untuk penggunaan baru.
     Gantinya: AES-GCM, ChaCha20-Poly1305 (lebih aman dan modern).
    """)

# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────

if __name__ == "__main__":
    demo_rc4()
    print("\n" + "=" * 60)
    print("  Demo selesai. Terima kasih!")
    print("=" * 60 + "\n")
