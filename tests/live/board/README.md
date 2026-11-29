# Board and stress tests (live hardware)

Scripts used to test the agent on a real second node (the Arduino Uno Q, Debian aarch64) and to stress it. They need a running local stack
(`docker compose -f docker-compose.local.yml up -d`) and SSH access to the board. Nothing here is part of `pytest`.

Environment: `BOARD_HOST`, `BOARD_USER`, `BOARD_PASSWORD` (passwordless `sudo` on the board), `CLOUDILY_API` (default `http://127.0.0.1:9000`),
`CLOUDBOOT_CONTRACT` for the scripts that enrol agents. Paths on the board assume the agent lives in `/home/arduino/cloudily`.

| Script | What it does |
|---|---|
| `board_test.py` | an agent container on the PC reports an attack; the board agent learns it from the chain and blocks it |
| `multi_device.py` | four agent containers (three enforcing, one dry-run control) with their own firewalls |
| `flood.py` | UDP flood from the PC at 500 to 20,000 packets/s while the board agent captures live |
| `stress_scoring.py` + `loadgen.py` | flows generated on the board from an unknown source, 100 to 1,500 flows/s through capture and scoring |
| `soak.py` | the same load for an hour (`soak.py <dev-user> <minutes> <flows-per-sec>`), one sample per minute |
| `ttl_test.py` | block expiry on a real kernel with a 60 s TTL |
| `bench_local.py`, `bench_cap.py` | run ON the board: detector speed, parser speed |

Results to compare the Rust agent against are in `AGENT_ROADMAP.md` (Phase 2).
