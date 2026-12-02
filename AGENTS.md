# Repository instructions

- Run CodeQL only on pushes to `main`, never on pull requests, schedules, or
  manual dispatch. This keeps pull request feedback fast.
- Keep long-running work current with GitHub `main`: check for upstream commits at
  task start, about every 30 minutes during active work, and before final
  validation. Fetch `origin/main`, inspect any commits not in the working
  branch, and merge `origin/main` into the task branch so upstream changes are
  considered in the work and its validation. Preserve in-progress changes; do
  not reset, discard, or overwrite them to sync. If the merge is unsafe or
  conflicts cannot be resolved confidently, stop and report the blocker.
- When working on a GitHub issue, post concise, meaningful comments on that
  issue at the start of work, on substantive progress or blockers, and when
  work is complete. During active work, post a meaningful update at least every
  five minutes so other tasks can tell the issue is being worked on; avoid
  repetitive comments that add no new information.
- Never write sensitive plaintext to disk. Sensitive data includes credentials,
  Vaultwarden exports, KeePass XML or JSON, passwords and history, attachment
  contents, and sensitive attachment names or metadata.
- Keep sensitive intermediate values in memory. When an external command or
  workflow requires a filesystem artifact, write it only as an age-encrypted,
  ciphertext-signed artifact through `write_secure_temp_artifact()` or
  `write_secure_command_output()`. Read it through
  `read_secure_temp_artifact()` so its ciphertext signature is verified before
  age decrypts and authenticates it.
- When an external CLI requires a path to plaintext, pass the in-memory value
  through `run_command_with_fifo_input()`. Do not create a regular plaintext
  temporary file as a handoff.
- Use opaque temporary filenames when names or metadata may be sensitive. Keep
  any manifest that maps opaque names to sensitive names inside an encrypted,
  signed artifact.
- Remove each run-specific encrypted staging directory in a `finally` path so
  cleanup also occurs during dry runs and failures. Raw
  `vaultwarden-export*.json` files are forbidden, even temporarily.
- Keep only the intended encrypted KeePass backup as persistent workflow output.
