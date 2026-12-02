import csv
rows = list(csv.DictReader(open("results/benchmark.csv")))
print("| Key bits | Mode | Sensors | Encrypt ms/sensor (sd) | Gateway agg ms | Cloud ms | Ciphertext B |")
print("|---|---|---|---|---|---|---|")
for r in rows:
    print(f"| {r['key_bits']} | {r['mode']} | {r['sensors']} | {r['enc_ms_per_sensor']} ({r['enc_sd']}) | {r['agg_ms']} | {r['cloud_ms']} | {r['ciphertext_bytes']} |")