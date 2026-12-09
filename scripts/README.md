# Scripts

- [`mirror_keepass_to_vaultwarden`](mirror_keepass_to_vaultwarden) — builds
  and runs the Rust CLI.
- [`web_frontend.py`](web_frontend.py) — optional loopback-only browser
  interface that sends workflow requests to the Rust CLI. Run it locally with
  `python3 scripts/web_frontend.py`, or use Docker Compose. It is a UI layer,
  not a Python implementation of the synchronization workflows.
- [`test_docker_roundtrip`](test_docker_roundtrip) — provisions a disposable
  local Vaultwarden instance and runs the Rust live integration test. Requires
  Docker Engine/Desktop and Compose; no existing vault or credentials are
  used. Containers and memory-backed test data are removed automatically.
- [`tests/test_docker_entrypoint.sh`](tests/test_docker_entrypoint.sh) — verifies
  that the Docker entrypoint defaults to a non-root process and rejects
  PUID/PGID values of 0. Requires Docker Engine/Desktop.

The retired Python synchronization CLI, its tests, and its dependencies were
removed. Run `cargo test --locked` for the Rust suite and
`PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=scripts python3 scripts/tests/test_web_frontend.py`
for the browser-interface tests.
