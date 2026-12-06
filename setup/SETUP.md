# NetAssist-MCP — Setup

Tested on Ubuntu. Ollama runs on the host; the lab (server, client, traffic generator, agent) runs in Docker.

## 1. Install Docker

```bash
sudo apt update
sudo apt install -y git python3 python3-pip python3-venv make openssl ca-certificates curl

sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] \
  https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io \
  docker-buildx-plugin docker-compose-plugin

sudo systemctl enable --now docker

sudo usermod -aG docker "$USER"
newgrp docker
```

## 2. Install Ollama and Qwen

```bash
curl -fsSL https://ollama.com/install.sh | sh

sudo systemctl enable --now ollama

ollama pull qwen3:8b
ollama list
```

## 3. Download the code

```bash
git clone https://github.com/tejas-pd/CS331-T015-NetAssist.git

cd CS331-T015-NetAssist/code
```

## 4. Create the lab secrets (once)

```bash
mkdir -p ~/netassist-secrets
[ -f ~/.ssh/id_ed25519.pub ] || ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519
cp ~/.ssh/id_ed25519.pub ~/netassist-secrets/authorized_keys
openssl rand -hex 32 > ~/netassist-secrets/confirm_secret
chmod 600 ~/netassist-secrets/confirm_secret
```

## 5. Let the containers reach Ollama

```bash
sudo bash scripts/setup_ollama_host.sh

cp .env.example .env
```

## 6. Create python environment (for local tests)

```bash
python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -r requirements.txt

make test
```

## 7. Run the lab

```bash
mkdir -p logs state

make lab-up

make doctor
```

## 8. Launch

```bash
make chat
```

Stop the lab with `make lab-down`.
