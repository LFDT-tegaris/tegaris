# OpenPC proto3/gRPC v1

Use `proto/` as the import root. For example, `openpc/common/v1/common.proto`
resolves to `proto/openpc/common/v1/common.proto` in this checkout.

Every request requires mTLS workload identity and the metadata specified
in `grpc-contract.yaml`. This checkout does not include that file. Confirm
the metadata requirements against the applicable contract before integration.
Message fields never replace transport identity. Semantic signature preimages
use PC-CBOR-1. Protobuf carries the wire representation.

`SafeProblemV1` is transported in trailing metadata key `openpc-problem-bin` when the caller is entitled to that detail. A status without this detail remains safe and non-leaking. Server-stream and bidirectional-stream reconnect starts from the caller's durable cursor or receipt ID and reauthorizes; it never assumes continuity from transport position.
