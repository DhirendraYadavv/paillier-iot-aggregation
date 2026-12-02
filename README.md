# Paillier Secure Aggregation for IoT Sensor Networks

Reference re-implementation and extension of the experiments in:

> D. Yadav, M. Singh, R. Chundi, S. Senthil, "Lightweight Homomorphic Encryption for Secure and Efficient
> Data Aggregation in IoT-Based Smart Agriculture" (under review).

**Provenance note:** the original experiment code was lost in a disk failure. This repository is a clean
rebuild of the pipeline from the paper's design and parameters, extended with larger keys, an authenticated
mode, and tests. Numbers here will differ slightly from the paper's and are not copied from it.

## Protocol

```
Sensor_i : c_i = Enc_pk(m_i)                       (probabilistic Paillier, g = n+1)
Gateway  : c_agg = prod_i c_i mod n^2              (public key only, no secrets)
Cloud    : sum = Dec_sk(c_agg) = sum_i m_i mod n
```

### Threat model
- Passive eavesdropper on the radio links: sees only IND-CPA ciphertexts (under DCRA).
- Semi-trusted (honest-but-curious) gateway, including collusion among gateways: holds no secret key.
- Trusted cloud holds `sk`. Readings are non-negative integers (scale floats first) with `sum < n`.

### Known limitation: malleability
Paillier is malleable. A malicious gateway can multiply `c_agg` by `Enc(x)` and shift the sum undetected.
`tests/test_protocol.py::test_malleability_is_real_without_auth` demonstrates this. Plain mode is therefore
**confidential but not integrity-protected** (the paper's "tamper resistance" claim only holds with the
extension below).

### Authenticated mode (extension, not in the paper)
Each sensor appends `HMAC-SHA256(k_i, id || round || c_i)` using a key shared only with the cloud. The gateway
forwards every `(c_i, tag_i)` plus `c_agg`; the cloud verifies all tags, recomputes the product, compares it to
`c_agg`, and rejects replays by `(id, round)`.
Trade-off: uplink becomes O(k) instead of O(1), so it gives up the bandwidth benefit of aggregation. It does
not stop a gateway from dropping messages (the cloud sees which are missing but cannot force delivery).
Lower-bandwidth options (homomorphic MACs / signatures, verifiable aggregation) are future work.

## Reproduce
```bash
pip install -r requirements.txt
python -m pytest -q          # 8 tests: correctness, randomness, malleability, tamper/replay detection
python -m paillier_agg.benchmark --rounds 20 --out results
```
Default sweep: key sizes {512, 1024, 2048} x sensors {10, 20, 30, 40, 100} x 50 rounds by default (the results below use 20), plain and auth modes.

## Results
| Key bits | Mode | Sensors | Encrypt ms/sensor (sd) | Gateway agg ms | Cloud ms | Ciphertext B |
|---|---|---|---|---|---|---|
| 512 | plain | 10 | 2.409 (0.3765) | 0.042 | 0.8445 | 128 |
| 512 | auth | 10 | 2.5761 (0.6093) | 0.0443 | 1.0743 | 128 |
| 512 | plain | 20 | 2.7106 (0.2401) | 0.1001 | 1.0208 | 128 |
| 512 | auth | 20 | 2.6579 (0.3232) | 0.0974 | 1.1748 | 128 |
| 512 | plain | 30 | 2.8095 (0.5679) | 0.1432 | 1.0062 | 128 |
| 512 | auth | 30 | 2.7207 (0.4165) | 0.1594 | 1.367 | 128 |
| 512 | plain | 40 | 2.8537 (0.3852) | 0.2072 | 1.0996 | 128 |
| 512 | auth | 40 | 2.5998 (0.3634) | 0.1945 | 1.4576 | 128 |
| 512 | plain | 100 | 3.4675 (0.4238) | 0.6915 | 1.2596 | 128 |
| 512 | auth | 100 | 2.2982 (0.1835) | 0.4451 | 1.8759 | 128 |
| 1024 | plain | 10 | 14.3323 (0.597) | 0.1253 | 4.4287 | 256 |
| 1024 | auth | 10 | 14.4558 (0.7384) | 0.1685 | 4.8217 | 256 |
| 1024 | plain | 20 | 14.687 (0.3697) | 0.2637 | 4.5219 | 256 |
| 1024 | auth | 20 | 15.0648 (1.7495) | 0.2812 | 4.8808 | 256 |
| 1024 | plain | 30 | 17.106 (2.0375) | 0.4928 | 5.1418 | 256 |
| 1024 | auth | 30 | 18.6891 (3.0886) | 0.5087 | 6.6829 | 256 |
| 1024 | plain | 40 | 19.4941 (3.6105) | 0.7335 | 6.035 | 256 |
| 1024 | auth | 40 | 18.8218 (3.4519) | 0.8069 | 7.337 | 256 |
| 1024 | plain | 100 | 15.116 (1.3953) | 1.5981 | 4.6505 | 256 |
| 1024 | auth | 100 | 15.3405 (1.4229) | 1.4999 | 6.8658 | 256 |
| 2048 | plain | 10 | 136.758 (23.3559) | 0.5783 | 38.8344 | 512 |
| 2048 | auth | 10 | 122.8731 (13.2885) | 0.526 | 34.1731 | 512 |
| 2048 | plain | 20 | 112.8097 (18.1135) | 0.8864 | 28.7994 | 512 |
| 2048 | auth | 20 | 103.6913 (7.9906) | 0.9685 | 32.2528 | 512 |
| 2048 | plain | 30 | 104.016 (6.5409) | 1.3681 | 32.8165 | 512 |
| 2048 | auth | 30 | 103.7113 (5.1937) | 1.4657 | 31.3579 | 512 |
| 2048 | plain | 40 | 102.3525 (3.7551) | 1.957 | 30.6202 | 512 |
| 2048 | auth | 40 | 101.6997 (2.9294) | 1.7609 | 30.0281 | 512 |
| 2048 | plain | 100 | 120.3101 (19.5747) | 5.8173 | 35.2801 | 512 |
| 2048 | auth | 100 | 104.7987 (3.7989) | 4.8961 | 36.3393 | 512 |

Environment:

```
Windows-11-10.0.26200-SP0
Intel64 Family 6 Model 165 Stepping 2, GenuineIntel
python 3.14.3
```

Timings use 20 rounds per configuration on a general-purpose Windows laptop. The first full run showed a one-off stall in the 2048-bit / 100-sensor / authenticated configuration (mean 332 ms, sd 916 ms); that configuration was rerun and the rerun values are reported. The original file is kept as `results/benchmark_first_run.csv`.
Report the **2048-bit** rows as the security-relevant ones; 512-bit is below current guidance (about 112-bit
security needs 2048-bit n) and is included only for comparison with the paper.

## Caveats
- Timing is on a general-purpose CPU, **not** a microcontroller. "Lightweight" is not validated on IoT hardware.
- `python-paillier` (`phe`) is pure Python on gmpy2/int arithmetic, so it is not a performance baseline.
  A C/GMP or other library baseline is a worthwhile next step.
- Energy is not measured here; it needs hardware (e.g. Raspberry Pi plus a power meter).
- No side-channel hardening. Not for production use.

## Layout
```
src/paillier_agg/protocol.py   Sensor / Gateway / Cloud, plain + authenticated modes
src/paillier_agg/benchmark.py  sweep, CSV, plots
tests/test_protocol.py         correctness and attack tests
Dockerfile, Makefile, requirements.txt
```
Add a LICENSE (e.g. MIT) before publishing.
