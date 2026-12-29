# Manual Event reader

Use a wallet with an active binding and an installed Event policy. Obtain the
Participant, privacy domain, Runtime target and wallet binding IDs from that
installation. Use the qualified Event HTTP profile for the read budget.

## Private client files

Set `OPENPC_EVENT_READER_HOME` to a canonical absolute directory outside the
checkout that you own with mode `0700`. Use a different directory for each
installation. Keep all files private, including output and terminal logs.
Use only trusted files and binaries. Avoid symlinks inside the directory.

Create `connection.json` there with the actual Identity origin, chain ID and
protected WebSocket endpoint. For example,

```json
{
  "baseUrl": "http://localhost:8080",
  "chainId": "92870",
  "endpoint": "wss://localhost:18545/"
}
```

Use HTTPS for a remote Identity service. Put the trusted Runtime CA certificate
in `ads-ca.pem` and the wallet key in `wallet.env` under `READER_A_PRIVATE_KEY`,
`READER_B_PRIVATE_KEY` or `READER_C_PRIVATE_KEY`, one assignment per line.
Use mode `0600` for private files. The client copies the Compose environment
file into the run directory for local reconciliation. Only use the matching
local Compose project for that operation. Reconcile uncertain lease issuance
with the original owner before retrying.

Install the client dependencies from the repository root. Subscriptions
also need the native evaluator to encode the signed upgrade request.

```sh
npm ci --prefix scripts/operations/event-reader
cargo build --locked -p openpc-policy-compiler --bin openpc-policy-evaluator --target-dir "$OPENPC_EVENT_READER_HOME/cargo"
```

## Read events

Create a private settings file using the fields in
[manual-reader.mjs](manual-reader.mjs). Set `privateDirectory` to a fresh
path such as `runs/reader-a`, `composeEnvFile` to the local environment
file, and `reader` to the alias letter. Both paths resolve from the reader
home. Supply `participantId`, `privacyDomainId`, `runtimeTargetId`,
`walletBindingId`, `contractAddress` and `httpReadBudgetMs`.

```sh
reader=scripts/operations/event-reader/manual-reader.mjs
settings="$OPENPC_EVENT_READER_HOME/settings.json"
node "$reader" --config "$settings" lease
node "$reader" --config "$settings" logs 0x123
node "$reader" --config "$settings" subscribe
```

Replace `0x123` with a canonical block number. Use a new run directory
after lease expiry or a scope change. Without `OPENPC_EVENT_READER_HOME`,
the reader continues to use [the original checkout paths](config.json).
