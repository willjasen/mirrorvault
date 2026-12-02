# Scripts

- [`mirror_keepass_to_vaultwarden`](mirror_keepass_to_vaultwarden) — builds
  and runs the Rust CLI.
- [`test_docker_roundtrip`](test_docker_roundtrip) — provisions a disposable
  local Vaultwarden instance and runs the Rust live integration test. Requires
  Docker Engine/Desktop and Compose; no existing vault or credentials are
  used. Containers and memory-backed test data are removed automatically.

Run `cargo test` for the offline suite. The live test can also be run in the
disposable Docker environment with `scripts/test_docker_roundtrip`.
