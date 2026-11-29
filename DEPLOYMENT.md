# Deploying cloudily.xyz

What runs where: **we** run the backend, dashboard, database, file store and aggregator (this document). **Customers** run only the agent (one `docker run`, shown in the dashboard). The agent opens no port.

## 0. Prerequisites
- One Linux host with Docker + Docker Compose (2 vCPU / 4 GB is enough to start), ports 80 and 443 open.
- Two DNS A records pointing at it: `API_DOMAIN` (e.g. `api.cloudily.xyz`) and `APP_DOMAIN` (e.g. `app.cloudily.xyz`).
- A [Privy](https://dashboard.privy.io) app: App ID and App secret. In the Privy dashboard allow your `APP_DOMAIN` as an origin and enable email (and Google) login.
- A Stellar contract (below) and its admin key.
- A container registry for the agent image (`AGENT_IMAGE`), since customers `docker pull` it.

## 1. Deploy the contract (once per network)
```bash
cd soroban && cargo build --release --target wasm32v1-none -p threatshare && cd ..
python scripts/deploy_testnet.py     # prints the contract id; saves CLOUDBOOT_CONTRACT and AGGREGATOR_STELLAR_SECRET to .env
```
`AGGREGATOR_STELLAR_SECRET` is the contract **admin** (only it can commit global models). Store it in a secret manager; only the `aggregator` service gets it. Mainnet is a separate task (see STATUS.md): the script is testnet-only.

## 2. Configure
```bash
cp deploy/.env.example deploy/.env      # fill every value; generate the two secrets as the file explains
```

## 3. Build and publish the agent image
```bash
docker build -t $AGENT_IMAGE .          # repository root
docker push $AGENT_IMAGE
```

## 4. Start the platform
```bash
docker compose --env-file deploy/.env up -d --build
docker compose --env-file deploy/.env ps          # all services healthy
curl https://$API_DOMAIN/health
```
Open `https://$APP_DOMAIN`, sign in, **Fleet -> New enrollment token**, run the shown command on a test server. The node appears within a minute, in dry-run.

The backend refuses to start in production without Privy, the platform signing key and the aggregator token, and with dev login on.

## 5. Operate
- **Backups**: the `pgdata` volume (accounts, nodes, audit log) and the `artifacts` volume (reports/models; reports are disposable after 30 days).
- **Federated rounds**: the `aggregator` service closes a round every `AGGREGATE_EVERY_SEC` (default 1 h). Check `docker compose logs aggregator`.
- **Retention** (backend env): `ARTIFACT_TTL_DAYS` (30), `EVENT_TTL_DAYS` (7). Cleanup runs hourly.
- **Fees**: nodes pay Stellar fees from their own wallets, funded at enrollment by friendbot on testnet. On mainnet there is no friendbot: see "Before mainnet".
- **Revoke a node**: dashboard -> node -> Revoke. Its key stops working immediately.
- **Rotating secrets**: `PLATFORM_SIGNING_SECRET` (nodes pin the public key at enrollment, so rotation means re-enrolling nodes), `AGGREGATOR_TOKEN` (restart backend + aggregator), `PRIVY_APP_SECRET` (restart backend).

## Before real customers / mainnet (not done, see STATUS.md)
Mainnet contract + funded node wallets and a fee policy; Privy signing policies in the Privy dashboard (restrict each wallet to this contract); a TLS/uptime/alerting setup; database migrations (Alembic) instead of create-on-start; an outside security review; terms of service and a data-processing agreement for the hosted service.

## Local stack (no public domain, no HTTPS)
`docker compose -f docker-compose.local.yml up -d --build` runs Postgres, backend (:9000) and dashboard (:3002, dev login) on your machine from the repo-root `.env`. Close a federated round with `docker compose -f docker-compose.local.yml run --rm aggregator`. Needs Docker Desktop running and a deployed testnet contract (`python scripts/deploy_testnet.py`).

## Local development
`python run.py backend` (dev mode: any name logs in, dev wallets unless Privy keys are in `.env`) and `cd dashboard && npm run dev`.
