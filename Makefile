.PHONY: help up down reset migrate install lint test

help:
	@echo "VAR — Vulnerability Analysis & Remediation"
	@echo ""
	@echo "  make up          Start all services (infra + VAR)"
	@echo "  make down        Stop all services"
	@echo "  make reset       Stop, wipe volumes, restart"
	@echo "  make infra       Start infrastructure only (postgres, redis, neo4j, minio)"
	@echo "  make migrate     Run Alembic migrations"
	@echo "  make install     Install all Python packages (dev)"
	@echo "  make lint        Run ruff + mypy"
	@echo "  make test        Run pytest"
	@echo "  make logs        Tail all service logs"

up:
	cp -n .env.example .env 2>/dev/null || true
	docker compose up --build -d
	@echo "Orchestrator API: http://localhost:8000/docs"
	@echo "Neo4j browser:    http://localhost:7474"
	@echo "MinIO console:    http://localhost:9001"

down:
	docker compose down

reset:
	docker compose down -v
	docker compose up --build -d

infra:
	docker compose up -d postgres redis neo4j minio

migrate:
	cd migrations && alembic upgrade head

install:
	pip install uv
	uv pip install -e "packages/var-core[dev]"
	@for svc in orchestrator dep-graph planner fix-agent validator git-pr vuln-parser; do \
		uv pip install -e "services/$$svc[dev]"; \
	done

lint:
	ruff check .
	mypy packages/var-core/src services/orchestrator/src

test:
	pytest tests/ -v

logs:
	docker compose logs -f orchestrator dep-graph planner fix-agent validator git-pr vuln-parser
