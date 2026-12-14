"""AES-128 integral experiment. Pure Python, standard library only.
State bytes use the FIPS 197 column-major order: index = 4*column + row.
"""
import argparse
import csv
import random
import secrets
from collections import Counter
from functools import reduce
from operator import xor
from pathlib import Path


def gf_mul(a, b):
    """Multiplication in GF(2^8) modulo x^8+x^4+x^3+x+1."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = ((a << 1) ^ (0x11B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return result


def gf_pow(a, n):
    result = 1
    while n:
        if n & 1:
            result = gf_mul(result, a)
        a = gf_mul(a, a)
        n >>= 1
    return result


def rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def make_sbox():
    table = []
    for x in range(256):
        y = gf_pow(x, 254) if x else 0
        table.append(y ^ rotl8(y, 1) ^ rotl8(y, 2) ^ rotl8(y, 3) ^ rotl8(y, 4) ^ 0x63)
    return table


SBOX = make_sbox()
MIX = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))


def expand_key(key):
    """Generate 11 AES-128 round keys (including the initial key)."""
    if len(key) != 16:
        raise ValueError('AES-128 requires exactly 16 key bytes')
    words = [list(key[i:i+4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        temp = words[-1].copy()
        if i % 4 == 0:
            temp = [SBOX[b] for b in temp[1:] + temp[:1]]
            temp[0] ^= rcon
            rcon = gf_mul(rcon, 2)
        words.append([a ^ b for a, b in zip(words[i-4], temp)])
    return [bytes(sum(words[i:i+4], [])) for i in range(0, 44, 4)]


def add_round_key(state, key):
    return [a ^ b for a, b in zip(state, key)]


def sub_bytes(state):
    return [SBOX[b] for b in state]


def shift_rows(state):
    return [state[4*((c+r) % 4)+r] for c in range(4) for r in range(4)]


def mix_columns(state):
    return [reduce(xor, (gf_mul(MIX[r][k], state[4*c+k]) for k in range(4)), 0)
            for c in range(4) for r in range(4)]


def encrypt_and_trace(block, keys):
    """Complete 10-round AES encryption, with snapshots at relevant boundaries."""
    if len(block) != 16:
        raise ValueError('Block must be 16 bytes')
    state = add_round_key(block, keys[0])
    trace = {'input': bytes(block), 'after_initial_ark': bytes(state)}
    for r in range(1, 11):
        state = sub_bytes(state)
        state = shift_rows(state)
        if r != 10:
            trace[f'r{r}_before_mc'] = bytes(state)
            state = mix_columns(state)
            trace[f'r{r}_after_mc'] = bytes(state)
        state = add_round_key(state, keys[r])
        trace[f'r{r}_end'] = bytes(state)
    return bytes(state), trace


def self_test():
    key = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
    block = bytes.fromhex('00112233445566778899aabbccddeeff')
    ciphertext, trace = encrypt_and_trace(block, expand_key(key))
    # Standard AES known-answer vector and first-round intermediate values.
    assert ciphertext.hex() == '69c4e0d86a7b0430d8cdb78070b4c55a'
    assert trace['r1_before_mc'].hex() == '6353e08c0960e104cd70b751bacad0e7'
    assert trace['r1_after_mc'].hex() == '5f72641557f5bc92f7be3b291db9f91a'
    assert trace['r1_end'].hex() == '89d810e8855ace682d1843d8cb128fe4'


def statistics(states):
    result = []
    for j in range(16):
        values = [state[j] for state in states]
        counts = Counter(values)
        total_xor = reduce(xor, values, 0)
        result.append((len(counts), total_xor, max(counts.values())))
    return result


def describe(states):
    """A = all values once; C = constant; B = balanced but neither A nor C."""
    return ''.join('A' if n == 256 else 'C' if n == 1 else 'B' if x == 0 else '?' 
                   for n, x, _ in statistics(states))


def run(seed, active_byte, output):
    self_test()
    if seed is None:
        key = secrets.token_bytes(16)
        base = secrets.token_bytes(16)
    else:
        rng = random.Random(seed)
        key = bytes(rng.randrange(256) for _ in range(16))
        base = bytes(rng.randrange(256) for _ in range(16))
    keys = expand_key(key)
    traces = []
    for value in range(256):
        block = bytearray(base)
        block[active_byte] = value
        _, trace = encrypt_and_trace(block, keys)
        traces.append(trace)
    stages = ['input', 'after_initial_ark', 'r1_before_mc', 'r1_after_mc', 'r1_end',
              'r2_before_mc', 'r2_after_mc', 'r2_end', 'r3_before_mc', 'r3_after_mc',
              'r3_end', 'r4_before_mc', 'r4_end', 'r10_end']
    output.mkdir(parents=True, exist_ok=True)
    lines = ['=== AES-128 INTEGRAL EXPERIMENT ===', 'AES known-answer and round-state tests: PASS',
             f'Seed: {seed if seed is not None else "system randomness"}', f'Key: {key.hex().upper()}', f'Base plaintext: {base.hex().upper()}',
             f'Active byte index: {active_byte}', 'Messages: 256',
             'Byte indexing: index = 4 * column + row (zero-based)', '',
             '=== STATE PROPAGATION ===', 'A=all 256 values once; C=constant; B=balanced, neither A nor C; ?=other',
             'Stage                 | Byte types (indices 0-15) | A | C | B | ?']
    for stage in stages:
        types = describe([t[stage] for t in traces])
        lines.append(f'{stage:21} | {types:25} | {types.count("A"):2} | {types.count("C"):2} | {types.count("B"):2} | {types.count("?"):2}')
    before = statistics([t['r3_before_mc'] for t in traces])
    round4 = statistics([t['r3_end'] for t in traces])
    lines += ['', '=== PER-BYTE RESULTS ===',
              'Byte | Before MC3: distinct / XOR / max freq | Round 4 input: distinct / XOR / max freq']
    for j, (a, b) in enumerate(zip(before, round4)):
        lines.append(f'{j:4} | {a[0]:8} / {a[1]:02X} / {a[2]:8} | {b[0]:8} / {b[1]:02X} / {b[2]:8}')
    all_unique = all(n == 256 for n, _, _ in before)
    all_balanced = all(x == 0 for _, x, _ in round4)
    lines += ['', f'Part 1: all 16 bytes contain every value exactly once: {all_unique}',
              f'Part 2: XOR is zero for every byte at input of round 4: {all_balanced}',
              f'Round 4 input with repeated values: {sum(n < 256 for n, _, _ in round4)}/16 bytes',
              'Round 4 input XOR (16-byte hex): ' + bytes(x for _, x, _ in round4).hex().upper()]
    (output / 'aes_results.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    with (output / 'aes_states.csv').open('w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['active_value_hex', 'plaintext_hex', 'before_MC_round3_hex', 'after_MC_round3_hex',
                         'input_round4_hex', 'ciphertext_hex'])
        for v, t in enumerate(traces):
            writer.writerow([f'{v:02X}'] + [t[s].hex().upper() for s in
                             ('input', 'r3_before_mc', 'r3_after_mc', 'r3_end', 'r10_end')])
    print('\n'.join(lines))
    print(f'\nSaved {output / "aes_results.txt"} and {output / "aes_states.csv"}')
    assert all_unique and all_balanced


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', type=int, default=None, help='Optional reproducible random seed')
    parser.add_argument('--active-byte', type=int, choices=range(16), default=0)
    parser.add_argument('--output', type=Path, default=Path('.'))
    args = parser.parse_args()
    run(args.seed, args.active_byte, args.output)
