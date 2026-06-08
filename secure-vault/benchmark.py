"""
Benchmark: SM4 and SM3 performance test
Tests encryption/decryption throughput at various file sizes.
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

from core.sm4 import sm4_encrypt_cbc, sm4_decrypt_cbc, key_expansion
from core.sm3 import sm3_hash


def benchmark_sm4(key: bytes, sizes_kb: list, repeat: int = 5):
    print("=" * 60)
    print(f"  SM4-CBC Benchmark  (repeat={repeat} per size)")
    print("=" * 60)
    print(f"{'Size':>10} | {'Enc MB/s':>10} | {'Dec MB/s':>10} | {'Enc ms':>8} | {'Dec ms':>8}")
    print("-" * 60)

    results = []
    for kb in sizes_kb:
        data = os.urandom(kb * 1024)

        # Encrypt
        enc_times = []
        for _ in range(repeat):
            t0 = time.perf_counter()
            iv, ct = sm4_encrypt_cbc(data, key)
            enc_times.append(time.perf_counter() - t0)
        avg_enc = sum(enc_times) / repeat

        # Decrypt
        dec_times = []
        for _ in range(repeat):
            t0 = time.perf_counter()
            sm4_decrypt_cbc(ct, key, iv)
            dec_times.append(time.perf_counter() - t0)
        avg_dec = sum(dec_times) / repeat

        enc_mbps = (kb / 1024) / avg_enc
        dec_mbps = (kb / 1024) / avg_dec
        label = f"{kb} KB" if kb < 1024 else f"{kb//1024} MB"
        print(f"{label:>10} | {enc_mbps:>10.2f} | {dec_mbps:>10.2f} | {avg_enc*1000:>8.1f} | {avg_dec*1000:>8.1f}")
        results.append((kb, avg_enc, avg_dec, enc_mbps, dec_mbps))

    print("=" * 60)
    return results


def benchmark_sm3(sizes_kb: list, repeat: int = 5):
    print()
    print("=" * 60)
    print(f"  SM3 Hash Benchmark  (repeat={repeat} per size)")
    print("=" * 60)
    print(f"{'Size':>10} | {'MB/s':>12} | {'ms':>10}")
    print("-" * 60)

    results = []
    for kb in sizes_kb:
        data = os.urandom(kb * 1024)
        times = []
        for _ in range(repeat):
            t0 = time.perf_counter()
            sm3_hash(data)
            times.append(time.perf_counter() - t0)
        avg = sum(times) / repeat
        mbps = (kb / 1024) / avg
        label = f"{kb} KB" if kb < 1024 else f"{kb//1024} MB"
        print(f"{label:>10} | {mbps:>12.2f} | {avg*1000:>10.1f}")
        results.append((kb, avg, mbps))

    print("=" * 60)
    return results


def benchmark_key_expansion(repeat: int = 1000):
    print()
    print("=" * 60)
    print(f"  SM4 Key Expansion Benchmark  (repeat={repeat})")
    print("=" * 60)
    key = os.urandom(16)
    t0 = time.perf_counter()
    for _ in range(repeat):
        key_expansion(key)
    elapsed = time.perf_counter() - t0
    print(f"  {repeat} key expansions in {elapsed*1000:.1f} ms")
    print(f"  Average: {elapsed/repeat*1e6:.2f} µs per expansion")
    print("=" * 60)


if __name__ == '__main__':
    print("\n国密算法性能测试 / SM4+SM3 Performance Benchmark")
    print(f"Python {sys.version}\n")

    key = os.urandom(16)
    sizes = [1, 4, 16, 64, 256, 1024, 4096]

    sm4_results = benchmark_sm4(key, sizes, repeat=3)
    sm3_results = benchmark_sm3(sizes, repeat=3)
    benchmark_key_expansion(repeat=500)
