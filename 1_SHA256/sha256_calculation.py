#!/usr/bin/env python3
"""
SHA-256 Implementation dan Perhitungan
Nama: Sherly Angelina Zalukhu
NIM: 231112721

Tugas:
1. Perhitungan W16 - W17
2. Perhitungan variabel a,b,c,d,e,f,g,h untuk iterasi 0 dan 1
"""

import struct
import io

# SHA-256 Constants
K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

# Initial hash values
H = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
]

def right_rotate(n, d):
    """
    Rotasi kanan n sebanyak d bit
    """
    return ((n >> d) | (n << (32 - d))) & 0xffffffff

def sigma0(x):
    """
    Sigma 0 function untuk W calculation
    σ0(x) = ROTR(7, x) XOR ROTR(18, x) XOR SHR(3, x)
    """
    return right_rotate(x, 7) ^ right_rotate(x, 18) ^ (x >> 3)

def sigma1(x):
    """
    Sigma 1 function untuk W calculation
    σ1(x) = ROTR(17, x) XOR ROTR(19, x) XOR SHR(10, x)
    """
    return right_rotate(x, 17) ^ right_rotate(x, 19) ^ (x >> 10)

def Sigma0(x):
    """
    Sigma 0 function untuk a calculation
    Σ0(x) = ROTR(2, x) XOR ROTR(13, x) XOR ROTR(22, x)
    """
    return right_rotate(x, 2) ^ right_rotate(x, 13) ^ right_rotate(x, 22)

def Sigma1(x):
    """
    Sigma 1 function untuk e calculation
    Σ1(x) = ROTR(6, x) XOR ROTR(11, x) XOR ROTR(25, x)
    """
    return right_rotate(x, 6) ^ right_rotate(x, 11) ^ right_rotate(x, 25)

def Ch(x, y, z):
    """
    Choice function
    Ch(x,y,z) = (x AND y) XOR (NOT x AND z)
    """
    return (x & y) ^ (~x & z)

def Maj(x, y, z):
    """
    Majority function
    Maj(x,y,z) = (x AND y) XOR (x AND z) XOR (y AND z)
    """
    return (x & y) ^ (x & z) ^ (y & z)

def calculate_w_array(block):
    """
    Hitung array W dari message block (16 words menjadi 64 words)
    """
    W = []
    
    # W[0..15] adalah message block yang di-split menjadi 32-bit words
    for i in range(16):
        W.append(struct.unpack('>I', block[i*4:(i+1)*4])[0])
    
    # W[16..63] dihitung dari rumus:
    # W[i] = σ1(W[i-2]) + W[i-7] + σ0(W[i-15]) + W[i-16]
    print("\n=== PERHITUNGAN W16 dan W17 ===")
    print(f"\nW[0]  = {hex(W[0])}")
    print(f"W[1]  = {hex(W[1])}")
    print(f"W[2]  = {hex(W[2])}")
    print(f"W[14] = {hex(W[14])}")
    print(f"W[15] = {hex(W[15])}")
    
    for i in range(16, 64):
        s1 = sigma1(W[i-2])
        s0 = sigma0(W[i-15])
        w_new = (s1 + W[i-7] + s0 + W[i-16]) & 0xffffffff
        W.append(w_new)
        
        if i in [16, 17]:
            print(f"\nW[{i}] = σ1(W[{i-2}]) + W[{i-7}] + σ0(W[{i-15}]) + W[{i-16}]")
            print(f"      = σ1({hex(W[i-2])}) + {hex(W[i-7])} + σ0({hex(W[i-15])}) + {hex(W[i-16])}")
            print(f"      = {hex(s1)} + {hex(W[i-7])} + {hex(s0)} + {hex(W[i-16])}")
            print(f"      = {hex(w_new)}")
    
    return W

def sha256_compression(block, H):
    """
    Proses kompresi SHA-256 untuk satu block (512-bit)
    """
    W = calculate_w_array(block)
    
    # Inisialisasi working variables
    a, b, c, d, e, f, g, h = H[0], H[1], H[2], H[3], H[4], H[5], H[6], H[7]
    
    print("\n=== PERHITUNGAN ITERASI 0 ===")
    print(f"Inisial Values:")
    print(f"a = {hex(a)}")
    print(f"b = {hex(b)}")
    print(f"c = {hex(c)}")
    print(f"d = {hex(d)}")
    print(f"e = {hex(e)}")
    print(f"f = {hex(f)}")
    print(f"g = {hex(g)}")
    print(f"h = {hex(h)}")
    
    # Iterasi 0
    i = 0
    T1 = (h + Sigma1(e) + Ch(e, f, g) + K[i] + W[i]) & 0xffffffff
    T2 = (Sigma0(a) + Maj(a, b, c)) & 0xffffffff
    h = g
    g = f
    f = e
    e = (d + T1) & 0xffffffff
    d = c
    c = b
    b = a
    a = (T1 + T2) & 0xffffffff
    
    print(f"\nIterasi 0 (i=0):")
    print(f"T1 = h + Σ1(e) + Ch(e,f,g) + K[0] + W[0]")
    print(f"   = {hex(H[7])} + {hex(Sigma1(H[4]))} + {hex(Ch(H[4], H[5], H[6]))} + {hex(K[0])} + {hex(W[0])}")
    print(f"   = {hex(T1)}")
    print(f"T2 = Σ0(a) + Maj(a,b,c)")
    print(f"   = {hex(Sigma0(H[0]))} + {hex(Maj(H[0], H[1], H[2]))}")
    print(f"   = {hex(T2)}")
    print(f"\nNilai setelah iterasi 0:")
    print(f"a = {hex(a)}")
    print(f"b = {hex(b)}")
    print(f"c = {hex(c)}")
    print(f"d = {hex(d)}")
    print(f"e = {hex(e)}")
    print(f"f = {hex(f)}")
    print(f"g = {hex(g)}")
    print(f"h = {hex(h)}")
    
    # Iterasi 1
    print(f"\n=== PERHITUNGAN ITERASI 1 ===")
    a_0, b_0, c_0, d_0, e_0, f_0, g_0, h_0 = a, b, c, d, e, f, g, h
    
    i = 1
    T1 = (h + Sigma1(e) + Ch(e, f, g) + K[i] + W[i]) & 0xffffffff
    T2 = (Sigma0(a) + Maj(a, b, c)) & 0xffffffff
    h = g
    g = f
    f = e
    e = (d + T1) & 0xffffffff
    d = c
    c = b
    b = a
    a = (T1 + T2) & 0xffffffff
    
    print(f"T1 = h + Σ1(e) + Ch(e,f,g) + K[1] + W[1]")
    print(f"   = {hex(h_0)} + {hex(Sigma1(e_0))} + {hex(Ch(e_0, f_0, g_0))} + {hex(K[1])} + {hex(W[1])}")
    print(f"   = {hex(T1)}")
    print(f"T2 = Σ0(a) + Maj(a,b,c)")
    print(f"   = {hex(Sigma0(a_0))} + {hex(Maj(a_0, b_0, c_0))}")
    print(f"   = {hex(T2)}")
    print(f"\nNilai setelah iterasi 1:")
    print(f"a = {hex(a)}")
    print(f"b = {hex(b)}")
    print(f"c = {hex(c)}")
    print(f"d = {hex(d)}")
    print(f"e = {hex(e)}")
    print(f"f = {hex(f)}")
    print(f"g = {hex(g)}")
    print(f"h = {hex(h)}")
    
    # Lanjutkan untuk 62 iterasi sisanya
    for i in range(2, 64):
        T1 = (h + Sigma1(e) + Ch(e, f, g) + K[i] + W[i]) & 0xffffffff
        T2 = (Sigma0(a) + Maj(a, b, c)) & 0xffffffff
        h = g
        g = f
        f = e
        e = (d + T1) & 0xffffffff
        d = c
        c = b
        b = a
        a = (T1 + T2) & 0xffffffff
    
    # Update hash values
    H_new = [
        (H[0] + a) & 0xffffffff,
        (H[1] + b) & 0xffffffff,
        (H[2] + c) & 0xffffffff,
        (H[3] + d) & 0xffffffff,
        (H[4] + e) & 0xffffffff,
        (H[5] + f) & 0xffffffff,
        (H[6] + g) & 0xffffffff,
        (H[7] + h) & 0xffffffff,
    ]
    
    return H_new

def sha256(message):
    """
    Implementasi lengkap SHA-256
    """
    # Pre-processing
    msg_bytes = message.encode('utf-8') if isinstance(message, str) else message
    msg_len = len(msg_bytes) * 8
    
    # Tambahkan padding
    msg_bytes += b'\x80'
    while (len(msg_bytes) % 64) != 56:
        msg_bytes += b'\x00'
    
    # Tambahkan message length (64-bit big-endian)
    msg_bytes += struct.pack('>Q', msg_len)
    
    # Proses setiap 512-bit block
    H_current = H[:]
    for i in range(0, len(msg_bytes), 64):
        block = msg_bytes[i:i+64]
        H_current = sha256_compression(block, H_current)
    
    # Output
    result = b''
    for h in H_current:
        result += struct.pack('>I', h)
    
    return result.hex()

def main():
    """
    Main function untuk testing
    """
    print("="*70)
    print("SHA-256 IMPLEMENTATION DAN PERHITUNGAN")
    print("="*70)
    print("Nama: Sherly Angelina Zalukhu")
    print("NIM: 231112721")
    print("="*70)
    
    # Input
    message = "Sherly Angelina Zalukhu 231112721"
    print(f"\nInput Message: {message}")
    print(f"Message Length: {len(message)} characters")
    print(f"Hex: {message.encode().hex()}")
    
    # Hitung SHA-256
    result = sha256(message)
    
    print("\n" + "="*70)
    print("HASIL SHA-256")
    print("="*70)
    print(f"SHA-256: {result}")
    print("="*70)
    
    # Test dengan beberapa input lain
    print("\n" + "="*70)
    print("HASIL EKSEKUSI DENGAN BEBERAPA INPUT LAIN")
    print("="*70)
    
    test_cases = [
        "231112721",
        "Sherly",
        "Kriptografi",
        "SHA-256",
        ""
    ]
    
    for test in test_cases:
        result = sha256(test)
        print(f"\nInput: '{test}'")
        print(f"SHA-256: {result}")

if __name__ == "__main__":
    main()
