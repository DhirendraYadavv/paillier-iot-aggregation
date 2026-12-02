"""Benchmark encryption, aggregation, decryption and ciphertext size.
Writes results/benchmark.csv and (if matplotlib is present) results/*.png.
All numbers are from the machine running this script: laptop/container, NOT an MCU.
"""
import argparse, csv, os, platform, secrets, statistics, time
from .protocol import Cloud, Gateway, Sensor


def run(key_bits, k, rounds, auth):
    cloud = Cloud(key_bits)
    gw = Gateway(cloud.pub)
    sensors = []
    for i in range(k):
        mk = secrets.token_bytes(32) if auth else None
        if auth:
            cloud.enroll(i, mk)
        sensors.append(Sensor(i, cloud.pub, mk))
    enc, agg, cl = [], [], []
    for r in range(rounds):
        readings = [secrets.randbelow(1000) for _ in range(k)]
        items, cts = {}, []
        t_enc = 0.0
        for s, m in zip(sensors, readings):
            t0 = time.perf_counter(); c, tag = s.report(m, r); t_enc += time.perf_counter() - t0
            cts.append(c); items[s.id] = (c, tag)
        enc.append(t_enc / k * 1e3)
        t0 = time.perf_counter(); c_agg = gw.aggregate(cts); agg.append((time.perf_counter() - t0) * 1e3)
        t0 = time.perf_counter()
        total = cloud.verify_and_decrypt(r, c_agg, items) if auth else cloud.decrypt_sum(c_agg)
        cl.append((time.perf_counter() - t0) * 1e3)
        assert total == sum(readings), "correctness check failed"
    ct_bytes = (cloud.pub.nsquare.bit_length() + 7) // 8
    ms = lambda x: round(statistics.mean(x), 4)
    sd = lambda x: round(statistics.stdev(x), 4) if len(x) > 1 else ""
    return dict(key_bits=key_bits, sensors=k, rounds=rounds, mode="auth" if auth else "plain",
                enc_ms_per_sensor=ms(enc), enc_sd=sd(enc), agg_ms=ms(agg), agg_sd=sd(agg),
                cloud_ms=ms(cl), ciphertext_bytes=ct_bytes)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keys", type=int, nargs="+", default=[512, 1024, 2048])
    ap.add_argument("--sensors", type=int, nargs="+", default=[10, 20, 30, 40, 100])
    ap.add_argument("--rounds", type=int, default=50)
    ap.add_argument("--out", default="results")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    rows = []
    for kb in a.keys:
        for k in a.sensors:
            for auth in (False, True):
                row = run(kb, k, a.rounds, auth); rows.append(row); print(row, flush=True)
    path = os.path.join(a.out, "benchmark.csv")
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys()); w.writeheader(); w.writerows(rows)
    with open(os.path.join(a.out, "environment.txt"), "w") as f:
        f.write(f"{platform.platform()}\n{platform.processor()}\npython {platform.python_version()}\n")
    try:
        import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
        for metric, fn in [("enc_ms_per_sensor", "encryption"), ("agg_ms", "aggregation")]:
            plt.figure()
            for kb in a.keys:
                pts = [(r["sensors"], r[metric]) for r in rows if r["key_bits"] == kb and r["mode"] == "plain"]
                plt.plot(*zip(*pts), marker="o", label=f"{kb}-bit")
            plt.xlabel("sensors"); plt.ylabel("ms"); plt.title(fn); plt.legend(); plt.grid(alpha=.3)
            plt.savefig(os.path.join(a.out, f"{fn}.png"), dpi=150); plt.close()
    except ImportError:
        pass
    print("wrote", path)


if __name__ == "__main__":
    main()
