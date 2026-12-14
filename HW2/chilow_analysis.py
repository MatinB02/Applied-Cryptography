"""Reduced-round cryptanalysis of the ChiLow-32 data path.
1) One-round chosen-ciphertext recovery of effective round masks.
2) Integral distinguishers using the degree bound of quadratic layers.
"""
import argparse
from itertools import combinations
from pathlib import Path
import random
from chilow32 import chichi, round_masks, decrypt_with_masks, self_test


def derivative_column(i, j):
    """Polar form of the public quadratic permutation on unit vectors."""
    return (chichi((1 << i) ^ (1 << j), 32) ^ chichi(1 << i, 32)
            ^ chichi(1 << j, 32) ^ chichi(0, 32))


def solve_gf2(columns, target):
    """Solve a linear system represented by its columns (integer bit vectors)."""
    basis = {}
    for i, col in enumerate(columns):
        v, w = col, 1 << i
        while v:
            p = v.bit_length() - 1
            if p not in basis:
                basis[p] = (v, w)
                break
            u, z = basis[p]
            v, w = v ^ u, w ^ z
    rank = len(basis)
    answer = 0
    while target:
        p = target.bit_length() - 1
        if p not in basis:
            raise ValueError('Inconsistent system')
        v, w = basis[p]
        target, answer = target ^ v, answer ^ w
    return answer, rank


def recover_one_round(oracle):
    """The attack takes only an oracle, not the actual key or masks."""
    zero = oracle(0)
    target = 0
    for j in range(32):
        delta = oracle(1 << j) ^ zero ^ chichi(1 << j, 32) ^ chichi(0, 32)
        target |= delta << (32*j)
    columns = [sum(derivative_column(i, j) << (32*j) for j in range(32))
               for i in range(32)]
    whitening, rank = solve_gf2(columns, target)
    assert rank == 32, 'Whitening is not uniquely determined'
    final_mask = zero ^ chichi(whitening, 32)
    return whitening, final_mask, rank


def cube_xor(oracle, base, positions):
    """XOR outputs on an affine cube of chosen ciphertexts."""
    fixed = base & ~sum(1 << i for i in positions)
    total = 0
    for assignment in range(1 << len(positions)):
        c = fixed | sum(((assignment >> j) & 1) << i for j, i in enumerate(positions))
        total ^= oracle(c)
    return total


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', type=int, default=2026)
    parser.add_argument('--trials', type=int, default=10)
    args = parser.parse_args()
    if args.trials < 1:
        parser.error('--trials must be positive')
    self_test()
    rng = random.Random(args.seed)
    lines = ['=== CHILOW-32 REDUCED-ROUND CRYPTANALYSIS ===',
             f'Seed: {args.seed}', f'Trials: {args.trials}',
             '', '1. ONE-ROUND EFFECTIVE MASK RECOVERY',
             '33 chosen-ciphertext queries per trial; 1024 linear equations in 32 bits']
    successes = 0
    for trial in range(args.trials):
        k, t = rng.getrandbits(128), rng.getrandbits(64)
        w, masks = round_masks(k, t, 1)
        oracle = lambda c: decrypt_with_masks(c, w, masks)
        recovered_w, recovered_mask, rank = recover_one_round(oracle)
        success = (recovered_w, recovered_mask) == (w, masks[0])
        successes += success
        # Extra queries are only independent verification, not attack input.
        verified = all(oracle(c) == (chichi(c ^ recovered_w, 32) ^ recovered_mask)
                       for c in [rng.getrandbits(32) for _ in range(20)])
        lines.append(f'Trial {trial+1:2d}: rank={rank}, actual W={w:08X}, recovered W={recovered_w:08X}, '
                     f'actual M={masks[0]:08X}, recovered M={recovered_mask:08X}, '
                     f'exact={success}, 20 held-out checks={verified}')
    lines += [f'Mask recovery successes: {successes}/{args.trials}',
              'Recovered masks are not the full 128-bit master key.',
              '', '2. INTEGRAL DISTINGUISHERS',
              'Each row compares reduced and full cipher on the same cube/key/tweak.',
              'Rounds | Cube dimension | Queries per trial | Reduced zero sums | Full zero sums']
    for rounds in (1, 2, 3):
        dim = 2**rounds + 1
        reduced_zero = full_zero = 0
        for trial in range(args.trials):
            k, t, base = rng.getrandbits(128), rng.getrandbits(64), rng.getrandbits(32)
            positions = rng.sample(range(32), dim)
            w, mr = round_masks(k, t, rounds)
            _, mf = round_masks(k, t, 8)
            sr = cube_xor(lambda c: decrypt_with_masks(c, w, mr), base, positions)
            sf = cube_xor(lambda c: decrypt_with_masks(c, w, mf), base, positions)
            reduced_zero += sr == 0
            full_zero += sf == 0
            lines.append(f'  r={rounds}, trial={trial+1:2d}: reduced XOR={sr:08X}; full XOR={sf:08X}')
        lines.append(f'{rounds:6d} | {dim:14d} | {2**dim:17d} | {reduced_zero}/{args.trials} | {full_zero}/{args.trials}')
    lines += ['', 'Theoretical result: for fixed key and tweak, degree <= 2^r;',
              'XOR across a cube of dimension > 2^r is zero for all output bits.',
              'Full-round zero/nonzero counts are empirical, not a proof of security.',
              'Repeated same-tweak queries: relaxed laboratory model, not the original ACE query budget.']
    report = '\n'.join(lines) + '\n'
    print(report, end='')
    Path('chilow_analysis_results.txt').write_text(report, encoding='utf-8')

if __name__ == '__main__':
    main()
