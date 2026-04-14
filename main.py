import random
import time
from utils import mod_exp
from extended_eucledian import mod_inverse
from prime_generator import generate_prime
from math import gcd

def generate_keys(bits=512):
    print("\nGenerating primes...")
    start = time.time()

    p = generate_prime(bits // 2)
    q = generate_prime(bits // 2)

    while p == q:
        q = generate_prime(bits // 2)

    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    while gcd(e, phi) != 1:
        e = random.randrange(3, phi, 2)

    d = mod_inverse(e, phi)
    end = time.time()

    print("Keys generated successfully!")
    print("Time taken:", round(end - start, 4), "seconds")

    return (e, n), (d, n)

# -------------------------------
# String ↔ Integer Conversion
# -------------------------------
def string_to_int(message):
    return int.from_bytes(message.encode('utf-8'), 'big')


def int_to_string(number):
    byte_length = (number.bit_length() + 7) // 8
    return number.to_bytes(byte_length, 'big').decode('utf-8')


# -------------------------------
# RSA Encrypt / Decrypt
# -------------------------------
def encrypt(message_int, public_key):
    e, n = public_key
    return mod_exp(message_int, e, n)


def decrypt(cipher_int, private_key):
    d, n = private_key
    return mod_exp(cipher_int, d, n)


# -------------------------------
# MAIN PROGRAM
# -------------------------------
if __name__ == "__main__":

    print("==== Secure RSA Key Generator & Encryptor ====")

    bits = int(input("Enter key size (256 / 512 / 1024): "))

    public_key, private_key = generate_keys(bits)

    print("\nPublic Key (e, n):", public_key)
    print("Private Key (d, n):", private_key)

    message = input("\nEnter message to encrypt: ")

    message_int = string_to_int(message)

    if message_int >= public_key[1]:
        print("\nMessage too large for chosen key size!")
        print("Try larger key size.")
        exit()

    cipher = encrypt(message_int, public_key)
    print("\nEncrypted message:\n", cipher)

    decrypted_int = decrypt(cipher, private_key)
    decrypted_message = int_to_string(decrypted_int)

    print("\nDecrypted message:\n", decrypted_message)