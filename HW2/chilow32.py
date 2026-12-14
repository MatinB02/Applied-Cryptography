"""Educational implementation of ChiLow-32 (D32 data path only).
Belkheyar et al., EUROCRYPT 2025, https://eprint.iacr.org/2025/308
Sections 3.1-3.6, equation (2), Algorithm 1 and Table 6.
Bit 0 is the least significant bit.
"""
from functools import lru_cache
from itertools import product
import argparse
import random
from pathlib import Path

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
LINEAR = {32: (11, 5, 9, 12), 64: (3, 1, 26, 50), 128: (17, 7, 11, 14)}


def chichi(x, n):
    """Quadratic permutation, equation (1). All operations are over GF(2)."""
    m = n // 2
    b = [(x >> i) & 1 for i in range(n)]
    y = [0] * n
    for i in range(n):
        if i == m - 3:
            y[i] = b[m] ^ ((1 ^ b[m-2]) & b[0])
        elif i == m - 2:
            y[i] = b[m-1] ^ ((1 ^ b[0]) & b[1])
        elif i == m - 1:
            y[i] = b[m-3] ^ (b[m] | b[m+1])
        elif i == m:
            y[i] = b[m-2] ^ ((1 ^ b[m+1]) & b[m+2])
        elif i == n - 2:
            y[i] = b[n-2] ^ ((1 ^ b[n-1]) & b[m-1])
        elif i == n - 1:
            y[i] = b[n-1] ^ ((1 ^ b[m-1]) & b[m])
        else:
            y[i] = b[i] ^ ((1 ^ b[i+1]) & b[i+2])
    return sum(v << i for i, v in enumerate(y))


def inverse_chichi(y, n=32):
    """Recover input by guessing four boundary bits, then checking equations.
    This is an educational inverse of the public permutation, not key search.
    """
    m = n // 2
    b = [(y >> i) & 1 for i in range(n)]
    for a, c, d, e in product(range(2), repeat=4):
        x = [0] * n
        x[m-1], x[m], x[n-2], x[n-1] = a, c, d, e
        for i in range(n-3, m, -1):
            x[i] = b[i] ^ ((1 ^ x[i+1]) & x[i+2])
        x[m-2] = b[m] ^ ((1 ^ x[m+1]) & x[m+2])
        x[m-3] = b[m-1] ^ (x[m] | x[m+1])
        for i in range(m-4, -1, -1):
            x[i] = b[i] ^ ((1 ^ x[i+1]) & x[i+2])
        candidate = sum(v << i for i, v in enumerate(x))
        if chichi(candidate, n) == y:
            return candidate
    raise AssertionError('ChiChi inverse failed')


def linear(x, n):
    a, p, q, r = LINEAR[n]
    return sum((((x >> ((a*i+p)%n)) ^ (x >> ((a*i+q)%n)) ^
                 (x >> ((a*i+r)%n))) & 1) << i for i in range(n))


@lru_cache(maxsize=None)
def inverse_basis(n):
    """Gaussian elimination on images of unit vectors, over GF(2)."""
    basis = {}
    for i in range(n):
        v, w = linear(1 << i, n), 1 << i
        while v:
            p = v.bit_length() - 1
            if p not in basis:
                basis[p] = (v, w)
                break
            u, z = basis[p]
            v, w = v ^ u, w ^ z
    assert len(basis) == n
    return basis


def inverse_linear(y, n=32):
    basis = inverse_basis(n)
    x = 0
    while y:
        v, w = basis[y.bit_length() - 1]
        y, x = y ^ v, x ^ w
    return x


def round_masks(key, tweak, rounds=8):
    """Data-path masks in Algorithm 1: before the key XOR in tweak state."""
    if not 1 <= rounds <= 8:
        raise ValueError('rounds must be 1..8')
    if not 0 <= key < 1 << 128 or not 0 <= tweak < 1 << 64:
        raise ValueError('invalid key or tweak length')
    k = key
    t = tweak ^ (k & MASK64)
    masks = []
    for i in range(rounds - 1):
        rc = i ^ (1 << (i+4))
        k = linear(chichi(k ^ (rc << 96), 128), 128)
        t = linear(chichi(t, 64), 64)
        masks.append(t & MASK32)
        t ^= k & MASK64
    masks.append(linear(t, 64) & MASK32)
    return (key >> 64) & MASK32, masks


def decrypt_with_masks(ciphertext, whitening, masks):
    # The authors define the fast direction as decryption.
    x = ciphertext ^ whitening
    for mask in masks[:-1]:
        x = linear(chichi(x, 32), 32) ^ mask
    return chichi(x, 32) ^ masks[-1]


def decrypt_block(ciphertext, key, tweak, rounds=8):
    return decrypt_with_masks(ciphertext, *round_masks(key, tweak, rounds))


def encrypt_block(plaintext, key, tweak, rounds=8):
    whitening, masks = round_masks(key, tweak, rounds)
    x = inverse_chichi(plaintext ^ masks[-1])
    for mask in reversed(masks[:-1]):
        x = inverse_chichi(inverse_linear(x ^ mask))
    return x ^ whitening


def self_test():
    key = 0xFEDCBA98765432107766554433221100
    tweak = 0x0011223344556677
    c, p = 0x01234567, 0x2E75D127  # Table 6, X column
    assert decrypt_block(c, key, tweak) == p, 'Official decryption vector failed'
    assert encrypt_block(p, key, tweak) == c, 'Official encryption vector failed'
    rng = random.Random(2025)
    for _ in range(50):
        x = rng.getrandbits(32)
        assert inverse_chichi(chichi(x, 32)) == x
        assert inverse_linear(linear(x, 32)) == x
        k, t = rng.getrandbits(128), rng.getrandbits(64)
        assert decrypt_block(encrypt_block(x, k, t), k, t) == x


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--text', default='Applied cryptography at Sharif University.')
    parser.add_argument('--seed', type=int, default=2026)
    args = parser.parse_args()
    self_test()
    rng = random.Random(args.seed)
    key, base = rng.getrandbits(128), rng.getrandbits(64)
    raw = args.text.encode('utf-8')
    pad = 4 - len(raw) % 4
    padded = raw + bytes([pad]) * pad
    out = ['=== CHILOW-32 EXPERIMENT ===', 'Official Table 6 test vector: PASS',
           '50 random round-trip and inverse tests: PASS', f'Seed: {args.seed}',
           f'Key: {key:032X}', f'Base tweak: {base:016X}', f'Plaintext: {args.text}',
           f'Plaintext length (bytes): {len(raw)}', f'Padding bytes: {pad}',
           '', 'Block | Tweak | Plaintext (hex) | Ciphertext (hex) | Recovered (hex)']
    recovered, ciphertext = bytearray(), bytearray()
    for i in range(0, len(padded), 4):
        p = int.from_bytes(padded[i:i+4], 'little')
        t = (base + i//4) & MASK64
        c = encrypt_block(p, key, t)
        q = decrypt_block(c, key, t)
        ciphertext.extend(c.to_bytes(4, 'little'))
        recovered.extend(q.to_bytes(4, 'little'))
        out.append(f'{i//4:5d} | {t:016X} | {padded[i:i+4].hex().upper()} | {c.to_bytes(4,"little").hex().upper()} | {q.to_bytes(4,"little").hex().upper()}')
    assert recovered[-pad:] == bytes([pad])*pad
    result = bytes(recovered[:-pad])
    assert result == raw
    out += ['', f'Ciphertext (hex): {ciphertext.hex().upper()}',
            f'Recovered plaintext: {result.decode("utf-8")}', 'Exact recovery: True',
            'Note: educational per-block tweak use, no authentication; not a production mode.']
    report = '\n'.join(out) + '\n'
    print(report, end='')
    Path('chilow_results.txt').write_text(report, encoding='utf-8')

if __name__ == '__main__':
    main()
