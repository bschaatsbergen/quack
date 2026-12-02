# quack

Checks whether a website, domain, or IP uses post-quantum (ML-KEM) TLS key exchange.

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

## Usage

```
quack [-k] [-t timeout] [-json] [-version] target...
```

A target is a URL, host, `host:port`, or IP address. The port defaults to 443,
or to the scheme's port for URLs such as `ldaps://`. Targets are checked in
parallel and printed in the order given.

| Flag | Meaning |
|---|---|
| `-k` | Skip certificate verification. Needed for most bare IPs and self-signed hosts. |
| `-t` | Per-handshake timeout (default `5s`). |
| `-json` | Print one JSON object per target. |
| `-version` | Print the version and exit. |

Exit status is 0 when every target is PQC, 1 when any target is not, and 2 when
any target could not be checked.

Color is used only on a terminal and is disabled by `NO_COLOR` or `TERM=dumb`.

### JSON

```
$ quack -json bschaatsbergen.com
{"target":"bschaatsbergen.com","addr":"bschaatsbergen.com:443","verdict":"pqc","group":"X25519MLKEM768","tls_version":"TLS 1.3","cipher":"TLS_AES_128_GCM_SHA256"}
```

`verdict` is `pqc`, `not-pqc`, or `error`.

## How it works

quack opens a TLS connection that offers only post-quantum key exchanges. If
the server accepts, the target is PQC. If it refuses, quack retries with only
classical key exchanges: success there means the target is reachable but not
PQC, and failure means it could not be checked.

The post-quantum key exchanges offered are those Go's `crypto/tls` supports:

- `X25519MLKEM768`
- `SecP256r1MLKEM768`
- `SecP384r1MLKEM1024`
- `MLKEM1024`

Certificates are verified by default so a man-in-the-middle cannot fake the
result.

## Limitations

- Only the key exchange is checked. Certificate signatures on the public web are
  still classical everywhere.
- Servers that support only pre-standard Kyber (`X25519Kyber768Draft00`), pure
  `MLKEM768`, or other draft hybrids report as not PQC, because Go cannot offer
  those groups.

## License

[MIT](LICENSE)
