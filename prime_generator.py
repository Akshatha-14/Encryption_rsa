import random
from miller_rabin import is_probable_prime

def generate_prime(bits):
    while True:
        candidate = random.getrandbits(bits)
        candidate |= (1 << bits - 1) | 1   # ensure correct bit length & odd

        if is_probable_prime(candidate):
            return candidate