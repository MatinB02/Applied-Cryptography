"""Vigenere encryption and ciphertext-only frequency attack"""
import argparse
import math
import random
import secrets
from collections import Counter
from pathlib import Path

ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
ENGLISH_FREQ = [8.17, 1.49, 2.78, 4.25, 12.70, 2.23, 2.02, 6.09,
                6.97, 0.15, 0.77, 4.03, 2.41, 6.75, 7.51, 1.93,
                0.10, 5.99, 6.33, 9.06, 2.76, 0.98, 2.36, 0.15,
                1.97, 0.07]
ENGLISH_FREQ = [p / sum(ENGLISH_FREQ) for p in ENGLISH_FREQ]
MAX_LENGTH = 20
TOP_K = 3


def normalize(text):
    return ''.join(c for c in text.upper() if c in ALPHABET)


def transform(text, key, direction):
    # direction = +1 for encryption, -1 for decryption.
    return ''.join(ALPHABET[(ALPHABET.index(c) + direction *
                            ALPHABET.index(key[i % len(key)])) % 26]
                   for i, c in enumerate(text))


def encrypt(plaintext, key):
    return transform(plaintext, key, 1)


def decrypt(ciphertext, key):
    return transform(ciphertext, key, -1)


def index_of_coincidence(text):
    n = len(text)
    if n < 2:
        return 0.0
    return sum(f * (f - 1) for f in Counter(text).values()) / (n * (n - 1))


def split_columns(ciphertext, length):
    return [ciphertext[i::length] for i in range(length)]


def estimate_key_length(ciphertext):
    scores = []
    for length in range(1, MAX_LENGTH + 1):
        columns = split_columns(ciphertext, length)
        avg_ic = sum(map(index_of_coincidence, columns)) / length
        scores.append((length, avg_ic))
    # Correct length and its multiples tend to produce similar high ICs.
    # Choose the smallest length close to the best score (a heuristic).
    best_ic = max(score for _, score in scores)
    guessed = min(length for length, score in scores
                  if score >= best_ic - 0.005)
    return guessed, scores


def chi_squared(text):
    counts = Counter(text)
    n = len(text)
    return sum((counts[c] - n * p) ** 2 / (n * p)
               for c, p in zip(ALPHABET, ENGLISH_FREQ))


def rank_shifts(column):
    # A single-letter Vigenere key is exactly a Caesar cipher.
    scores = [(letter, chi_squared(decrypt(column, letter)))
              for letter in ALPHABET]
    return sorted(scores, key=lambda x: x[1])


def attack(ciphertext):
    # No access to the original plaintext, key, or true key length.
    length, ic_scores = estimate_key_length(ciphertext)
    rankings = [rank_shifts(col) for col in split_columns(ciphertext, length)]
    guessed_key = ''.join(ranking[0][0] for ranking in rankings)
    return guessed_key, ic_scores, rankings


def primitive_key(key):
    # Handles the rare case of a randomly generated repeating key (e.g. ABCABC).
    for length in range(1, len(key) + 1):
        if len(key) % length == 0 and key == key[:length] * (len(key) // length):
            return key[:length]
    return key


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--text', type=Path,
                        default=Path(__file__).with_name('plaintext.txt'))
    parser.add_argument('--key-length', type=int, default=None,
                        help='Fix the generated key length; otherwise randomly choose 5-10.')
    parser.add_argument('--seed', type=int, default=None,
                        help='Repeat an experiment using a previously printed seed.')
    args = parser.parse_args()
    if args.key_length is not None and not 1 <= args.key_length <= MAX_LENGTH:
        parser.error(f'--key-length must be between 1 and {MAX_LENGTH}')
    plaintext = normalize(args.text.read_text(encoding='utf-8-sig'))
    if len(plaintext) < 500:
        parser.error('Use a longer English plaintext (at least 500 letters).')
    seed = args.seed if args.seed is not None else secrets.randbits(64)
    rng = random.Random(seed)
    length = args.key_length if args.key_length is not None else rng.randint(5, 10)
    key = ''.join(rng.choice(ALPHABET) for _ in range(length))
    ciphertext = encrypt(plaintext, key)

    # The attack receives ONLY the ciphertext.
    recovered_key, ic_scores, rankings = attack(ciphertext)
    recovered_plaintext = decrypt(ciphertext, recovered_key)
    m = len(recovered_key)
    full_space = 26 ** m
    reduced_space = TOP_K ** m
    factor = full_space / reduced_space
    reduction = 100 * (1 - reduced_space / full_space)
    unknown_space = sum(26 ** j for j in range(1, MAX_LENGTH + 1))
    true_effective_key = primitive_key(key)
    same_length = len(true_effective_key) == m
    candidate_contains_key = (all(letter in [c for c, _ in ranking[:TOP_K]]
                                  for letter, ranking in zip(true_effective_key, rankings))
                              if same_length else None)
    match = sum(a == b for a, b in zip(plaintext, recovered_plaintext)) / len(plaintext)

    lines = []
    def log(s=''):
        lines.append(str(s))

    log('=== VIGENERE CIPHER EXPERIMENT ===')
    log(f'Random seed: {seed}')
    log(f'Plaintext length (A-Z only): {len(plaintext)}')
    log(f'Generated key length: {length}')
    log(f'Actual key (for evaluation only): {key}')
    log(f'Effective key: {true_effective_key}')
    log(f'Plaintext preview:  {plaintext[:100]}')
    log(f'Ciphertext preview: {ciphertext[:100]}')
    log('\n=== 1. KEY LENGTH ESTIMATION ===')
    log('Length | Average IC')
    for k, ic in ic_scores:
        log(f'{k:6d} | {ic:.6f}' + ('  <-- selected' if k == m else ''))
    log(f'Estimated key length: {m}')
    if max(ic for _, ic in ic_scores) < 0.05:
        log('Warning: no strong IC peak; length estimate may be unreliable.')
    log('\n=== 2. FREQUENCY ANALYSIS (CHI-SQUARED) ===')
    for i, ranking in enumerate(rankings, start=1):
        top = ', '.join(f'{c}: {score:.3f}' for c, score in ranking[:TOP_K])
        log(f'Position {i:2d} | {top}')
    log(f'Recovered key: {recovered_key}')
    log('\n=== 3. KEY SPACE REDUCTION ===')
    log(f'Initial search space for lengths 1-{MAX_LENGTH}: {unknown_space:,}')
    log(f'Full space for selected length: 26^{m} = {full_space:,}')
    log(f'Retaining top {TOP_K} letters per position: {TOP_K}^{m} = {reduced_space:,}')
    log(f'Conditional reduction factor: {factor:,.3f}x')
    log(f'Conditional percentage reduction: {reduction:.9f}%')
    log(f'Conditional reduction in bits: {math.log2(factor):.3f}')
    log(f'Chi-squared evaluations: {26 * m} (plus IC length estimation)')
    log('Note: the reduced candidate set is represented, not exhaustively searched.')
    log('\n=== 4. EVALUATION ===')
    log(f'Effective key length correct: {same_length}')
    log(f'Exact generated key recovered: {recovered_key == key}')
    log(f'Equivalent key recovered: {primitive_key(recovered_key) == true_effective_key}')
    log(f'True key in top-{TOP_K} candidate set: {candidate_contains_key if same_length else "N/A (different effective length)"}')
    log(f'Plaintext character accuracy: {100 * match:.4f}%')
    log(f'Exact plaintext recovered: {recovered_plaintext == plaintext}')
    log(f'Recovered plaintext preview: {recovered_plaintext[:100]}')
    result = '\n'.join(lines) + '\n'
    print(result, end='')
    Path('results.txt').write_text(result, encoding='utf-8')
    Path('ciphertext.txt').write_text(ciphertext + '\n', encoding='utf-8')
    Path('recovered_plaintext.txt').write_text(recovered_plaintext + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
