## What the client needs from a platform: a way to open a connection, entropy
## and a clock.
##
## The package imports no platform. An app builds a `Net.Effects` record from
## its own platform's effects (an adapter) and passes it to `Ldap.connect!`.
## The platform's own connection handle is erased behind the closures of a
## `Net.Connection`, so `Ldap` has no type parameter.
##
## Timeouts are whole milliseconds. `0` means no limit. A platform that cannot
## hold a value saturates it at the longest wait it supports, or waits without
## a limit if it has that form; it never shortens a wait to fit.
Net := [].{
    ## What the client needs from its platform.
    ##
    ## - `connect!` opens a plain TCP connection.
    ## - `connect_tls!` opens a TCP connection and runs a TLS handshake on it
    ##   before any LDAP byte (LDAPS). It checks the server's certificate; there
    ##   is no way to turn that off through this record.
    ## - `random_bytes!(n)` returns exactly `n` bytes from a cryptographic
    ##   source.
    ## - `now_unix_ms!` is the wall clock, in milliseconds since the Unix epoch.
    Effects : {
        connect! : Endpoint => Try(Connection, ConnectErr),
        connect_tls! : Endpoint => Try(Connection, ConnectErr),
        random_bytes! : U64 => Try(List(U8), [EntropyUnavailable]),
        now_unix_ms! : () => Try(I64, [ClockUnavailable]),
    }

    ## Where to connect, and how long to wait. `connect_timeout_ms` bounds the
    ## connect (and, for `connect_tls!`, the handshake). `io_timeout_ms` bounds
    ## each later read or write. `0` means no limit.
    Endpoint : { host : Str, port : U16, connect_timeout_ms : U64, io_timeout_ms : U64 }

    ## An open connection, as closures over the platform's own handle.
    ##
    ## - `read!(max)` returns at least one and at most `max` bytes, or an
    ##   error. End of input is `Err(Closed)`.
    ## - `write!` writes every byte or fails.
    ## - `start_tls!` runs a TLS handshake on this connection (StartTLS) and
    ##   returns the connection to use from then on. Some platforms upgrade into
    ##   a new handle, so always continue on the connection it returns.
    ## - `close!` closes the connection. Closing twice is harmless. Prefer
    ##   making later `read!`/`write!` fail with `Closed` so a stale client
    ##   cannot consume a late reply. A platform that only closes when the
    ##   last copy is released (basic-cli 0.28.1) should document that; apps
    ##   must drop the `Ldap` after errors that call `close!`.
    ## - `tls` is `True` when the bytes on this connection are protected by TLS.
    ##   The client uses it to refuse a referral to a weaker transport.
    Connection := {
        read! : U64 => Try(List(U8), IoErr),
        write! : List(U8) => Try({}, IoErr),
        start_tls! : () => Try(Connection, TlsErr),
        close! : () => {},
        tls : Bool,
    }

    ConnectErr : [NotPermitted, Refused, TimedOut, Unreachable, Interrupted, Tls(TlsErr), Other(Str)]
    TlsErr : [Unsupported, UnknownIssuer, Expired, NameMismatch, HandshakeFailed(Str)]
    IoErr : [Closed, Reset, TimedOut, Interrupted, Other(Str)]

    ## The endpoint for a host and port with timeouts in whole seconds.
    endpoint : Str, U16, U64, U64 -> Endpoint
    endpoint = |host, port, connect_timeout_secs, io_timeout_secs| {
        host,
        port,
        connect_timeout_ms: secs_to_ms(connect_timeout_secs),
        io_timeout_ms: secs_to_ms(io_timeout_secs),
    }

    connect_err_to_str : ConnectErr -> Str
    connect_err_to_str = |err| {
        match err {
            NotPermitted => "not permitted"
            Refused => "refused"
            TimedOut => "timed out"
            Unreachable => "unreachable"
            Interrupted => "interrupted"
            Tls(tls) => "TLS ${Net.tls_err_to_str(tls)}"
            Other(msg) => msg
        }
    }

    tls_err_to_str : TlsErr -> Str
    tls_err_to_str = |err| {
        match err {
            Unsupported => "not supported by this platform"
            UnknownIssuer => "certificate issuer is not trusted"
            Expired => "certificate expired"
            NameMismatch => "certificate does not name the host"
            HandshakeFailed(msg) => "handshake failed: ${msg}"
        }
    }

    io_err_to_str : IoErr -> Str
    io_err_to_str = |err| {
        match err {
            Closed => "connection closed"
            Reset => "connection reset"
            TimedOut => "timed out"
            Interrupted => "interrupted"
            Other(msg) => msg
        }
    }
}

## Seconds to milliseconds, saturating.
secs_to_ms : U64 -> U64
secs_to_ms = |secs| {
    if secs > 18_446_744_073_709_551 {
        18_446_744_073_709_551_615
    } else {
        secs * 1000
    }
}

expect Net.endpoint("h", 389, 5, 30) == { host: "h", port: 389, connect_timeout_ms: 5000, io_timeout_ms: 30000 }
expect Net.endpoint("h", 389, 0, 0).io_timeout_ms == 0
expect Net.endpoint("h", 389, 18_446_744_073_709_552, 1).connect_timeout_ms == 18_446_744_073_709_551_615
expect Net.connect_err_to_str(Tls(NameMismatch)) == "TLS certificate does not name the host"
expect Net.io_err_to_str(Closed) == "connection closed"
