import csv, shutil
main, rerun = "results/benchmark.csv", "results_rerun/benchmark.csv"
shutil.copy(main, "results/benchmark_first_run.csv")
rows = list(csv.DictReader(open(main)))
new = {(r["key_bits"], r["sensors"], r["mode"]): r for r in csv.DictReader(open(rerun))}
rows = [new.get((r["key_bits"], r["sensors"], r["mode"]), r) for r in rows]
with open(main, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=rows[0].keys()); w.writeheader(); w.writerows(rows)
print(len(rows), "rows written")