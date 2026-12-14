# Applied Cryptography — Graduate-Level Coursework

Implementations and experimental analyses of classical and modern symmetric cryptography completed as part of the graduate-level **Applied Cryptography** course at Sharif University of Technology.

- **Instructor:** Dr. Nasour Bagheri
- **Semester:** Fall 2026 (Fall 1405)
- **Author:** Matin Bagheri
- **Status:** Ongoing — currently includes assignments 1–3.

## Assignments

| Assignment | Topic | Technical work |
| --- | --- | --- |
| [HW1](HW1/) | Vigenère cipher | Ciphertext-only frequency analysis, index of coincidence, chi-squared scoring, key-space reduction, and a constrained experiment with a 26-letter permutation key. |
| [HW2](HW2/) | ChiLow-32 | Educational implementation of the tweakable block cipher's data path, validation against the published test vector, reduced-round algebraic mask recovery, and integral distinguishers. |
| [HW3](HW3/) | AES-128 | From-scratch AES implementation, standard known-answer testing, intermediate-state tracing, and experimental verification of integral properties. |

### HW1 — Classical cryptanalysis

- [`vigenere_attack.py`](HW1/vigenere_attack.py): key-length estimation, statistical key recovery, and search-space analysis.
- [`vigenere_unique26.py`](HW1/vigenere_unique26.py): constrained key recovery for a non-repeating 26-letter key.
- Includes sample plaintext, ciphertexts, recovered plaintexts, [experiment results](HW1/results26.txt), and the [written report](HW1/report.pdf).

### HW2 — ChiLow-32 implementation and analysis

- [`chilow32.py`](HW2/chilow32.py): encryption and decryption for the 32-bit data path, with published test-vector validation and randomized round-trip tests.
- [`chilow_analysis.py`](HW2/chilow_analysis.py): reduced-round cryptanalysis experiments, including integral distinguishers for one, two, and three rounds.
- [Implementation results](HW2/chilow_results.txt), [analysis results](HW2/chilow_analysis_results.txt), and [written report](HW2/report.pdf).

The analysis is limited to simplified reduced-round laboratory models. It does not claim recovery of the 128-bit master key or a break of the full-round cipher.

### HW3 — Integral properties of AES-128

- [`aes_integral.py`](HW3/aes_integral.py): standard-library-only implementation of AES-128 with round-state instrumentation.
- Studies 256 structured plaintexts (a lambda set) and verifies full byte coverage before the third-round MixColumns and zero XOR sums at the fourth-round input.
- [Written report](HW3/report.pdf) contains the mathematical explanation and experimental results.

## Running the experiments

Python 3 is required. All five scripts use only the Python standard library; no third-party packages are needed. Run each command from the corresponding assignment directory. The scripts can regenerate experiment outputs, so use a separate copy if you wish to preserve the original submitted results.

```bash
cd HW1
python vigenere_attack.py --key-length 5 --seed 2026
python vigenere_unique26.py --seed 2026
cd ../HW2
python chilow32.py
python chilow_analysis.py
cd ../HW3
python aes_integral.py --seed 2026
```

The AES script generates `aes_results.txt` and `aes_states.csv`. The supplied reports are in Persian, while the code, comments, and experiment output provide an English-language entry point.

## References

- [FIPS 197 — Advanced Encryption Standard (AES)](https://csrc.nist.gov/pubs/fips/197/final)
- Belkheyar et al., [ChiLow and ChiChi: New Constructions for Code Encryption](https://eprint.iacr.org/2025/308), EUROCRYPT 2025.
- [Meet-in-the-Middle Attacks on Full ChiLow](https://eprint.iacr.org/2025/1601) — related work discussed in the HW2 report.

## Scope

These are educational implementations and analyses, not production-ready cryptographic software or independent research publications. The repository will grow as the course progresses.
