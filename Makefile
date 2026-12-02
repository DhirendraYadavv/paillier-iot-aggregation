test:
	PYTHONPATH=src pytest -q
bench:
	PYTHONPATH=src python -m paillier_agg.benchmark --out results
docker:
	docker build -t paillier-iot . && docker run --rm -v $$(pwd)/results:/app/results paillier-iot
