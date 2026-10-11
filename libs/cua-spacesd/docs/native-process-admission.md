# Native process admission source seam

This source change is disabled by default. It is not an activated native input
lease or whole-guest confinement guarantee.

`ProcessManager::new_with_input_authority` accepts the same local
`Arc<NativeInputAuthority>` used by native input dispatch. The ordinary
constructor supplies a disabled authority. A configured enabled instance starts
Unknown, and unclassified executable starts are refused. Tags, executable
arguments, requested users and UIDs do not authenticate agent/operator ownership.

Spawn reservations are taken before the registry execution lock and rechecked
inside it. The existing same-tag registry exclusion is preserved. Successful
spawn permits remain outside the retained entry list: leader exit, tag reuse and
retention sweep cannot release them. Manager destruction preserves enabled orphan
reservations too. Disabled instances cannot become enabled in place, so default
legacy startup does not retain permanent reservations. This intentionally prevents a later Take or successful cleanup
from claiming quiescence where descendant containment is unproven. There is no
implicit stop, resume or kill during Take. A real containment verifier and
reconciliation API are still required to release process lifetime reservations.

Process stdin/PTY chunks, streamed chunks, EOF, shutdown, PTY resize, explicit
signals, timeout signals, disconnect signals and exit-driven stdin teardown use the
shared authority. Each
mutation reserves before waiting for the process input execution lock, converts
to a permit after obtaining that lock, and checks each native poll/event. The
permit survives pending async writes; cleanup must not report availability while
it remains live. This covers cooperating ProcessManager paths, not independent
shell, X11, browser/CDP, noVNC or standalone driver access.

The SDK protocol currently lacks an authenticated guest admission RPC covering
agent lifetime, inbox posting and runner dequeue. The SDK's
`new_with_native_input_admission` and `require_native_input_admission` return an
explicit Unsupported error before admitted execution is promised. A runner
configured with `requireNativeInputAdmission: true` refuses before state writes,
child spawn and inbox mutation. Existing SDK methods remain legacy paths. Run
status, state files and a local SDK lock are not authority. No new RPC or Boolean
receipt is fabricated.

## Local validation and limitations

- Rust formatting, JavaScript syntax and Git whitespace checks passed.
- Exact Unknown-denial/no-write and registry-retention unit tests were added to
  the actual ProcessManager module, but were not executed.
- `cargo check --offline --manifest-path libs/cua-spacesd/Cargo.toml -p
  cua-spacesd-server` stopped during dependency resolution: missing crates.io
  package `ignore`, required by `cua-spacesd-teleport`.
- SDK offline checking stopped while loading the sparse workspace: missing
  `libs/fleet/sdk/Cargo.toml` (`cyclops-sdk`). The read-only mirror was not edited.
- This commit depends on the coordinated provider-api `input_authority` module;
  that module is owned and committed by the separate authority writer.
- No dependency download, live guest input, actual OS spawn, deployment,
  credentials, grants, networking changes, publication or remote push occurred.
