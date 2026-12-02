t = open("README.md", encoding="utf-8").read()
table = open("results/table.md", encoding="utf-8", errors="replace").read().strip()
env = open("results/environment.txt", encoding="utf-8", errors="replace").read().strip()

note = ("Timings use 20 rounds per configuration on a general-purpose Windows laptop. "
        "The first full run showed a one-off stall in the 2048-bit / 100-sensor / authenticated "
        "configuration (mean 332 ms, sd 916 ms); that configuration was rerun and the rerun "
        "values are reported. The original file is kept as `results/benchmark_first_run.csv`.")

old = "Run `make bench` and paste your table here, with the contents of `results/environment.txt`."
assert old in t, "Results line not found"
t = t.replace(old, table + "\n\nEnvironment:\n\n```\n" + env + "\n```\n\n" + note)

lines = []
for line in t.split("\n"):
    if line.startswith("make test"):
        lines.append("python -m pytest -q          # 8 tests: correctness, randomness, malleability, tamper/replay detection")
    elif line.startswith("make bench"):
        lines.append("python -m paillier_agg.benchmark --rounds 20 --out results")
    elif line.strip() in ("# or", "make docker"):
        continue
    else:
        lines.append(line)
t = "\n".join(lines)
t = t.replace("x 50 rounds", "x 50 rounds by default (the results below use 20)")

open("README.md", "w", encoding="utf-8").write(t)
print("README updated")