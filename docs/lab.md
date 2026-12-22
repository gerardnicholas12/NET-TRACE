# Isolated advanced network security laboratory

## Native Windows loopback laboratory

Set LAB_ENABLED=true and restart the worker. In Network Laboratory, choose an HTTP 503, latency, disconnect or healthy state. The worker hosts an actual HTTP service on 127.0.0.1:8765 and probes it every eight seconds by default. Faults expire automatically, and the HTTP failure scenario is correlated and resolved from actual measured responses. The API accepts only the defined fault modes; network traffic stays on loopback.

## Optional isolated FRRouting topology

The topology in infrastructure/lab/compose.yml provides two private-AS origin routers and an observer on a Docker internal network with no external BGP adjacency or published ports. Requires native Docker Compose/Linux or WSL2 with Docker access. The topology was not executed on the Windows development host because Docker was unavailable.

```powershell
docker compose -f infrastructure/lab/compose.yml up -d
.\.venv\Scripts\python.exe -m scripts.frr_lab capture
.\.venv\Scripts\python.exe -m scripts.frr_lab announce-alternate
.\.venv\Scripts\python.exe -m scripts.frr_lab capture
.\.venv\Scripts\python.exe -m scripts.frr_lab withdraw-primary
.\.venv\Scripts\python.exe -m scripts.frr_lab capture
.\.venv\Scripts\python.exe -m scripts.frr_lab restore-primary
.\.venv\Scripts\python.exe -m scripts.frr_lab withdraw-alternate
docker compose -f infrastructure/lab/compose.yml down
```

Allow a few seconds for convergence between configuration changes and capture. The capture command reads actual local FRR routing-table JSON, stores peer state and detected unexpected origin/visibility changes in the Local FRRouting lab scope, and never records RIB snapshots as actual BGP UPDATE messages. It only accepts the two isolated private-AS peers and documentation prefix.

[FRRouting releases](https://github.com/FRRouting/frr/releases) and [FRRouting VTY shell documentation](https://docs.frrouting.org/en/stable-10.0/vtysh.html).

## Synthetic scenarios

In Incident Replay choose **Synthetic lab replay** to run curated routing, DNS, TLS, cloud and service incidents using a virtual clock. These observations remain isolated from the actual HTTP laboratory and FRRouting scope.

