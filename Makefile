PYTHON ?= $(shell [ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)
EXPERIMENT ?= experiments/ablation.yaml
REPLAY_EXPERIMENT ?= experiments/ablation-replay.yaml
TRAFFIC ?= runs/ablation/+shadow
RUNS_DIR ?= runs/$(basename $(basename $(notdir $(EXPERIMENT))))
# Flags extras repassados ao runner (smoke, pilot, ablation-record, replay).
# Ex.: make pilot ARGS="--tag run2"   -> grava em runs/pilot-run2
#      make pilot ARGS="--list"       -> mostra execucoes pendentes sem rodar
ARGS ?=

.PHONY: help setup venv install test \
	smoke smoke-analyze legacy pilot pilot-analyze \
	detector-up detector-run detector-down \
	ablation-record replay replay-analyze analyze \
	clean clean-runs

help: ## Lista os alvos disponiveis
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | sort | awk -F':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

venv: .venv/bin/python ## Cria o virtualenv (.venv)

.venv/bin/python:
	python3 -m venv .venv

install: venv ## Instala as dependencias Python (host: runner, analise, testes)
	$(PYTHON) -m pip install --upgrade pip
	$(PYTHON) -m pip install -r requirements.txt

setup: install ## Prepara .env + dependencias (primeira vez)
	[ -f .env ] || cp .env.example .env
	@echo "Edite .env e preencha OPENROUTER_API_KEY antes de rodar com um LLM real."

test: ## Testes offline (pytest, sem Docker, LLM mock)
	$(PYTHON) -m pytest -q

## --- Primeiras execucoes (seção 6.3) -----------------------------------

smoke: ## Pipeline completo sem custo de API (LLM mock), ~20 min
	$(PYTHON) -m ips.run experiments/smoke.yaml --set log_prompts=true $(ARGS)

smoke-analyze: ## Analisa os resultados do smoke test
	$(PYTHON) -m ips.analyze runs/smoke

# run.sh nao aceita --set extra (so MODELO_IA/ENFORCEMENT_MODE), entao log_prompts
# nao e forcado aqui; para gravar prompts na condicao legada, use detector-run
# ou rode: python -m ips.run experiments/legacy.yaml --set log_prompts=true --set model=...
legacy: ## Condicao original do estudo (ZAP, bloqueio ativo, LLM real), ~10 min
	./run.sh

pilot: ## Piloto com modelo real: baseline x shadow, 3 cenarios, ~1.5h
	$(PYTHON) -m ips.run experiments/pilot.yaml --only baseline,+shadow --scenarios zap,slowloris,vulhub --set log_prompts=true $(ARGS)

pilot-analyze: ## Analisa os resultados do piloto
	$(PYTHON) -m ips.analyze runs/pilot

## --- Detector manual (seção 6.4) ---------------------------------------

detector-up: ## Sobe laboratorio + trafego benigno (sem o detector)
	COMPOSE_PROFILES=proxy-nginx,es,benign docker compose up -d --build

detector-run: ## Roda o detector manualmente (usa experiments/detector-default.yaml)
	docker compose --profile detector run --rm detector \
		python -m ips.detector --config $${IPS_CONFIG:-experiments/detector-default.yaml} --set log_prompts=true

detector-down: ## Derruba todos os containers do laboratorio
	docker compose --profile '*' down --remove-orphans

## --- Estudo de ablacao completo com replay pareado (seção 6.5) ---------

ablation-record: ## Grava o trafego (modo shadow) do experimento $(EXPERIMENT)
	$(PYTHON) -m ips.run $(EXPERIMENT) --only +shadow --reps 33 --set log_prompts=true $(ARGS)

# ips.replay nao aceita --set (le so o YAML do experimento), entao log_prompts
# precisa estar em `base:` (ou em cada fator) de $(REPLAY_EXPERIMENT) para valer aqui.
replay: ## Reaplica os fatores do detector sobre o trafego gravado em $(TRAFFIC)
	$(PYTHON) -m ips.replay $(REPLAY_EXPERIMENT) --traffic $(TRAFFIC) $(ARGS)

replay-analyze: ## Analisa os resultados do replay pareado
	$(PYTHON) -m ips.analyze runs/ablation-replay

analyze: ## Analisa runs/<nome> (uso: make analyze RUNS=runs/ablation)
	$(PYTHON) -m ips.analyze $(RUNS)

## --- Limpeza -------------------------------------------------------------

clean: detector-down ## Derruba containers e remove volumes/orfaos do laboratorio

clean-runs: ## Remove TODOS os resultados em runs/ (destrutivo)
	rm -rf runs/*
