import hashlib
import os
import math
from utils import mod_exp
from extended_eucledian import mod_inverse
from prime_generator import generate_prime
from math import gcd


# =========================
# 🔹 Helper Functions
# =========================

def I2OSP(x, xLen):
    return x.to_bytes(xLen, byteorder='big')

def OS2IP(x):
    return int.from_bytes(x, byteorder='big')

def MGF1(seed, mask_len, hash_func=hashlib.sha256):
    hLen = hash_func().digest_size
    T = b''
    for counter in range(math.ceil(mask_len / hLen)): 
    #generating long mask by concatenating hashes of seed + counter,math.ceil is used to round up the number of iterations needed to generate a mask of the desired length.
        C = I2OSP(counter, 4)
        T += hash_func(seed + C).digest()
    return T[:mask_len]
#[:mask_len] is used to reduce the generated mask to the exact length specified by mask_len, ensuring that the output is of the correct size for the intended use.

# =========================
# 🔹 RSA Key Generation
# =========================

def generate_keys(bits=1024):   #  at least 1024 bits
    p = generate_prime(bits // 2)
    q = generate_prime(bits // 2)
   
    n = p * q
    phi = (p - 1) * (q - 1)

    e = 65537
    while gcd(e, phi) != 1:
        e += 2

    d = mod_inverse(e, phi)

    return (e, n), (d, n)


# =========================
# 🔹 PSS SIGN
# =========================

def pss_sign(message, private_key):
    d, n = private_key
    hash_func = hashlib.sha256
    hLen = hash_func().digest_size

    mHash = hash_func(message).digest()
    emBits = n.bit_length() - 1
    emLen = math.ceil(emBits / 8)

    if emLen < 2 * hLen + 2:
        raise ValueError("Key too small for PSS")

    salt = os.urandom(hLen)

    M_prime = b'\x00' * 8 + mHash + salt
    H = hash_func(M_prime).digest()

    ps = b'\x00' * (emLen - 2 * hLen - 2)
    DB = ps + b'\x01' + salt

    dbMask = MGF1(H, emLen - hLen - 1)
    maskedDB = bytes(x ^ y for x, y in zip(DB, dbMask))

    maskedDB = bytearray(maskedDB)
    maskedDB[0] &= (0xFF >> (8 * emLen - emBits))

    EM = bytes(maskedDB) + H + b'\xbc'
    print("\nEncoded Message (EM):", EM)

    m_int = OS2IP(EM)
    signature = mod_exp(m_int, d, n)

    return signature


# =========================
# 🔹 PSS VERIFY
# =========================

def pss_verify(message, signature, public_key):
    e, n = public_key
    hash_func = hashlib.sha256
    hLen = hash_func().digest_size

    emBits = n.bit_length() - 1
    emLen = math.ceil(emBits / 8)

    m_int = mod_exp(signature, e, n)
    EM = I2OSP(m_int, emLen)

    if EM[-1] != 0xbc:
        return False

    maskedDB = EM[:emLen - hLen - 1]
    H = EM[emLen - hLen - 1:emLen - 1]

    dbMask = MGF1(H, emLen - hLen - 1)
    DB = bytes(x ^ y for x, y in zip(maskedDB, dbMask))

    DB = bytearray(DB)
    DB[0] &= (0xFF >> (8 * emLen - emBits))

    try:
        idx = DB.index(b'\x01')
    except ValueError:
        return False

    salt = DB[idx + 1:]

    mHash = hash_func(message).digest()
    M_prime = b'\x00' * 8 + mHash + salt
    H_check = hash_func(M_prime).digest()

    return H == H_check


# =========================
# 🔹 MAIN (User Input)
# =========================

if __name__ == "__main__":
    print("🔐 RSA-PSS Digital Signature")

    # Generate keys
    public_key, private_key = generate_keys(1024)

    # User input
    msg = input("Enter message to sign: ")
    message = msg.encode()

    # Sign
    signature = pss_sign(message, private_key)
    print("\nSignature:")
    print(signature)

    # Verify
    is_valid = pss_verify(message, signature, public_key)

    print("\nVerification Result:")
    if is_valid:
        print("✅ Signature is VALID")
    else:
        print("❌ Signature is INVALID")