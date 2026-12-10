.PHONY: install dev api worker migrate seed test lint fmt runner compose-up compose-down

install:
	pip install -e .

dev:
	pip install -e ".[dev]"

api:
	uvicorn fullcowl.api:app --host 0.0.0.0 --port 8000 --reload

worker:
	python -m fullcowl worker

migrate:
	alembic upgrade head

seed:
	python -m fullcowl seed

test:
	pytest -q

lint:
	ruff check fullcowl tests

fmt:
	ruff format fullcowl tests

runner:
	docker build -f deploy/runner/Dockerfile -t ghcr.io/fullcowl/runner:0.2.0 .

compose-up:
	docker compose up --build

compose-down:
	docker compose down -v
