# Convenience targets. Windows users without make: run the commands directly in Git Bash.
.PHONY: all up down test-vulnerable test-secure summary clean-evidence

all:                ## Run every tool against both apps and rebuild evidence/SUMMARY.md
	bash scripts/run-all.sh

up:                 ## Start the lab (vulnerable :8001, secure :8002, both on 127.0.0.1)
	docker compose up -d --build --wait

down:
	docker compose down

test-vulnerable:    ## Security tests vs the vulnerable app (expected to FAIL)
	-TARGET=vulnerable python -m pytest

test-secure:        ## Security tests vs the secure app (must PASS)
	TARGET=secure python -m pytest

summary:
	python scripts/summarise.py
