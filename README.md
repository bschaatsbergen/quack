# quack

quack (QUAntum ChecK) opens a TLS connection that offers only post-quantum key
exchanges. If the server accepts, the target is PQC. If it refuses, quack
retries with only classical key exchanges: success there means the target is
reachable but not
PQC, and failure means it could not be checked.

```
$ quack bschaatsbergen.com github.com 1.1.1.1
PQC    bschaatsbergen.com (X25519MLKEM768, TLS 1.3)
NO PQC github.com (X25519, TLS 1.3)
PQC    1.1.1.1 (X25519MLKEM768, TLS 1.3)
```

## Install

```
go install github.com/bschaatsbergen/quack@latest
```

Or download a binary from the [releases page](https://github.com/bschaatsbergen/quack/releases).

## Limitations

- Only the key exchange is checked, not certificate signatures.
- Only the groups Go supports are offered: `X25519MLKEM768`,
  `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, and `MLKEM1024`.
