"""Vigenere experiment: a random permutation of A-Z as a 26-letter key.
"""
import argparse
import math
import random
import secrets
from collections import Counter
from functools import lru_cache
from pathlib import Path

ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
FREQ = [8.17, 1.49, 2.78, 4.25, 12.70, 2.23, 2.02, 6.09,
        6.97, 0.15, 0.77, 4.03, 2.41, 6.75, 7.51, 1.93,
        0.10, 5.99, 6.33, 9.06, 2.76, 0.98, 2.36, 0.15,
        1.97, 0.07]
FREQ = [p / sum(FREQ) for p in FREQ]
MAX_LENGTH = 52
TOP_K = 3


def normalize(text):
    return ''.join(c for c in text.upper() if c in ALPHABET)


def transform(text, key, direction):
    return ''.join(ALPHABET[(ord(c) - 65 + direction *
                            (ord(key[i % len(key)]) - 65)) % 26]
                   for i, c in enumerate(text))


def ic(text):
    n = len(text)
    return (sum(f * (f - 1) for f in Counter(text).values()) / (n * (n - 1))
            if n > 1 else 0.0)


def estimate_length(ciphertext):
    scores = [(m, sum(ic(ciphertext[i::m]) for i in range(m)) / m)
              for m in range(1, MAX_LENGTH + 1)]
    peak = max(s for _, s in scores)
    return min(m for m, s in scores if s >= peak - 0.005), scores


def rank_shifts(column):
    n = len(column)
    counts = Counter(column)
    # For a candidate shift k, plaintext letter j corresponds to ciphertext j+k.
    return sorted([(ALPHABET[k], sum((counts[ALPHABET[(j+k) % 26]] - n*p)**2 / (n*p)
                                    for j, p in enumerate(FREQ)))
                   for k in range(26)], key=lambda x: x[1])


def unique_candidates(rankings):
    """Count all distinct-letter keys in the top-3 lists and find the cheapest.

    Each position is assigned one letter. A bitmask records letters already used.
    Memoization avoids recomputing the same subproblem. No plaintext is used.
    """
    options = [tuple((ord(c)-65, cost) for c, cost in r[:TOP_K]) for r in rankings]
    masks = [sum(1 << letter for letter, _ in row) for row in options]

    @lru_cache(None)
    def solve(remaining, used):
        if not remaining:
            return 1, 0.0, ()
        # Choose the remaining position with fewest still-available letters.
        positions = [i for i in range(26) if remaining & (1 << i)]
        i = min(positions, key=lambda j: (masks[j] & ~used).bit_count())
        count, best_cost, best_path = 0, math.inf, ()
        for letter, cost in options[i]:
            bit = 1 << letter
            if used & bit:
                continue
            n, tail_cost, tail = solve(remaining ^ (1 << i), used | bit)
            count += n
            if n and cost + tail_cost < best_cost:
                best_cost, best_path = cost + tail_cost, ((i, letter),) + tail
        return count, best_cost, best_path

    count, cost, pairs = solve((1 << 26) - 1, 0)
    key = ''.join(ALPHABET[letter] for _, letter in sorted(pairs)) if count else None
    return count, key, cost, solve.cache_info().currsize


def attack(ciphertext):
    # Length is estimated from ciphertext only; the generator's key is not passed in.
    m, scores = estimate_length(ciphertext)
    ranks = [rank_shifts(ciphertext[i::m]) for i in range(m)]
    independent = ''.join(r[0][0] for r in ranks)
    # Use the public no-repeat assumption only if the estimate is 26.
    constrained = unique_candidates(ranks) if m == 26 else None
    return m, scores, ranks, independent, constrained


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--text', type=Path, default=Path(__file__).with_name('plaintext.txt'))
    parser.add_argument('--seed', type=int, default=None)
    args = parser.parse_args()
    plaintext = normalize(args.text.read_text(encoding='utf-8-sig'))
    if len(plaintext) < 500:
        parser.error('Use a longer English text (at least 500 letters).')
    seed = args.seed if args.seed is not None else secrets.randbits(64)
    key = ''.join(random.Random(seed).sample(ALPHABET, 26))
    ciphertext = transform(plaintext, key, 1)
    m, scores, ranks, independent, constrained = attack(ciphertext)
    lines = []
    def log(s=''):
        lines.append(str(s))
    log('=== VIGENERE: UNIQUE 26-LETTER KEY ===')
    log(f'Random seed: {seed}')
    log(f'Plaintext length: {len(plaintext)}')
    log(f'Actual key (evaluation only): {key}')
    log(f'Distinct letters: {len(set(key))}')
    log(f'Plaintext preview:  {plaintext[:100]}')
    log(f'Ciphertext preview: {ciphertext[:100]}')
    log('\n=== 1. KEY LENGTH ESTIMATION ===')
    log('Length | Average IC')
    for length, score in scores:
        log(f'{length:6d} | {score:.6f}' + ('  <-- selected' if length == m else ''))
    log(f'Estimated key length: {m}')
    log('\n=== 2. FREQUENCY ANALYSIS ===')
    for i, ranking in enumerate(ranks, 1):
        log(f'Position {i:2d} | ' + ', '.join(f'{c}: {cost:.3f}' for c, cost in ranking[:TOP_K]))
    log(f'Independent best key: {independent}')
    log(f'Independent key has distinct letters: {len(set(independent)) == len(independent)}')
    log('\n=== 3. KEY SPACE REDUCTION ===')
    full = math.factorial(26)
    log(f'Unrestricted 26-letter key space: 26^26 = {26**26:,}')
    log(f'Unique-letter key space: 26! = {full:,}')
    log(f'Bits in unique-letter key space: {math.log2(full):.6f}')
    log(f'Top-3 space before enforcing distinct letters: 3^26 = {3**26:,}')
    recovered = independent
    if constrained is not None:
        count, constrained_key, cost, states = constrained
        log(f'Exact count of distinct-letter top-3 keys: {count:,}')
        log(f'Memoized search states: {states:,}')
        if count:
            recovered = constrained_key
            log(f'Best distinct-letter key: {recovered}')
            log(f'Best total chi-squared score: {cost:.6f}')
            log(f'Conditional reduction factor (26! / count): {full/count:.6e}x')
            log(f'Conditional reduction in bits: {math.log2(full)-math.log2(count):.6f}')
        else:
            log('No distinct-letter key in top-3 lists. Reporting independent estimate only.')
    else:
        log('Length estimate was not 26; constrained count not applicable.')
    log(f'Chi-squared evaluations: {26*m} (plus IC and constrained search)')
    log('\n=== 4. EVALUATION ===')
    recovered_text = transform(ciphertext, recovered, -1)
    log(f'Correct length: {m == 26}')
    log(f'Independent exact key recovered: {independent == key}')
    log(f'True key in top-3 candidate set: {all(c in dict(r[:TOP_K]) for c,r in zip(key,ranks)) if m == 26 else "N/A"}')
    log(f'Final recovered key: {recovered}')
    log(f'Exact key recovered: {recovered == key}')
    log(f'Plaintext character accuracy: {100*sum(a==b for a,b in zip(plaintext,recovered_text))/len(plaintext):.4f}%')
    log(f'Exact plaintext recovered: {recovered_text == plaintext}')
    log(f'Recovered plaintext preview: {recovered_text[:100]}')
    result = '\n'.join(lines) + '\n'
    print(result, end='')
    Path('results26.txt').write_text(result, encoding='utf-8')
    Path('ciphertext26.txt').write_text(ciphertext + '\n', encoding='utf-8')
    Path('recovered_plaintext26.txt').write_text(recovered_text + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
