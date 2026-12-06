.PHONY: install test test-unit test-docker test-all lab-up lab-down lab-test lab-e2e doctor verify-ollama chat demo demo-lab cli-fake
COMPOSE = docker compose -f docker/docker-compose.yml
# Ubuntu has no `python` command, only python3 (inside an activated venv both exist).
PY ?= $(shell command -v python >/dev/null 2>&1 && echo python || echo python3)
install:        ; $(PY) -m pip install -r requirements.txt
test test-unit: ; $(PY) -m pytest -q -m "not real and not llm and not lab"
test-docker:    ; $(COMPOSE) exec -T agent python -m pytest -q -m "not real and not llm and not lab"   # same suite inside the agent container: no venv needed
cli-fake:       ; $(PY) -m agent.cli --fake --mock
demo:           ; $(PY) -m scripts.ddos_demo --fake --mock --yes         # simulated network, no root
lab-up:         ; bash scripts/lab_up.sh
lab-down:       ; bash scripts/lab_down.sh
chat:           ; @$(COMPOSE) ps --status running --services 2>/dev/null | grep -qx agent || { echo "The lab is not running. Start it first with: make lab-up"; exit 1; }; $(COMPOSE) exec agent python -m agent.cli
doctor:         ; bash scripts/lab_doctor.sh
verify-ollama:  ; $(COMPOSE) exec -T agent python -m scripts.verify_ollama
lab-test:       ; $(COMPOSE) exec -T server python -m pytest -q -m real tests/integration
lab-e2e:        ; $(COMPOSE) exec -T agent python -m pytest -q -m lab tests/integration/test_lab_e2e.py
demo-lab:       ; $(COMPOSE) exec agent python -m scripts.ddos_demo --mock --server http://172.30.0.10:8000/mcp --trafficgen http://172.30.0.66:9000 --variants happy,escalation,safety,rollback
