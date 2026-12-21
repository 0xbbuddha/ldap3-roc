## `Net.Effects` over basic-cli 0.29.0.
##
## What basic-cli 0.29.0 cannot do, and so this adapter cannot either:
##
## - StartTLS. There is `Tcp.connect_tls!` for LDAPS, but no way to upgrade an
##   already-open `Tcp.Connection`, so `start_tls!` answers `Err(Unsupported)`.
## - Closing a connection on demand. `close!` is a no-op: basic-cli only
##   closes the socket when the last `Tcp.Connection` copy is released, and
##   Roc forbids shared mutable flags that would poison `read!`/`write!`.
##   After an LDAP error that calls `close!`, drop that `Ldap` value (see
##   `Ldap.keeps_connection`) — reusing it can match a late reply to the next
##   request. Platforms with a real close (e.g. Windows) do not have this gap.
##
## LDAPS uses the bundled WebPKI roots by default. A lab CA goes through
## `BasicCliNet.with_trust(AddPem(pem_bytes))`.
import pf.Duration
import pf.IOErr
import pf.Random
import pf.Tcp
import pf.Tls
import pf.Utc
import ldap3.Net

BasicCliNet := [].{

	## The effects record to pass to `Ldap.connect!`. LDAPS checks the
	## server certificate against the bundled WebPKI roots.
	effects : Net.Effects
	effects = BasicCliNet.with_trust(Default)

	## Like `effects`, but with the given certificate trust. Use `AddPem`
	## for a private CA, or `DangerAcceptInvalidCerts` only in development.
	with_trust : Tls.Trust -> Net.Effects
	with_trust = |trust| {
		connect!: connect!,
		connect_tls!: |endpoint| connect_tls!(endpoint, trust),
		random_bytes!: random_bytes!,
		now_unix_ms!: now_unix_ms!,
	}

	## Open a plain TCP connection.
	connect! : Net.Endpoint => Try(Net.Connection, Net.ConnectErr)
	connect! = |endpoint| {
		options = {
			connect_timeout: duration_from_ms(endpoint.connect_timeout_ms),
			io_timeout: duration_from_ms(endpoint.io_timeout_ms),
		}
		match Tcp.connect!(endpoint.host, endpoint.port, options) {
			Ok(conn) => Ok(BasicCliNet.from_tcp(conn))
			Err(Interrupted) => Err(Interrupted)
			Err(TcpErr(e)) => Err(connect_err(e))
		}
	}

	## Wrap a plain connection the app opened (or accepted) itself.
	from_tcp : Tcp.Connection -> Net.Connection
	from_tcp = |conn| wrap(conn, False)

	## Wrap a TLS connection the app opened itself (from `Tcp.connect_tls!`).
	from_tcp_tls : Tcp.Connection -> Net.Connection
	from_tcp_tls = |conn| wrap(conn, True)

	## A wait in milliseconds as a basic-cli `Duration`. `0` (no limit) and
	## values too large to hold become the longest `Duration` there is.
	duration_from_ms : U64 -> Duration
	duration_from_ms = |ms| {
		if ms == 0 or ms > 18_446_744_073_709 {
			Duration.nanos(18_446_744_073_709_551_615)
		} else {
			Duration.millis(ms)
		}
	}
}

connect_tls! : Net.Endpoint, Tls.Trust => Try(Net.Connection, Net.ConnectErr)
connect_tls! = |endpoint, trust| {
	options = {
		connect_timeout: BasicCliNet.duration_from_ms(endpoint.connect_timeout_ms),
		io_timeout: BasicCliNet.duration_from_ms(endpoint.io_timeout_ms),
		tls: { trust },
	}
	match Tcp.connect_tls!(endpoint.host, endpoint.port, options) {
		Ok(conn) => Ok(BasicCliNet.from_tcp_tls(conn))
		Err(Interrupted) => Err(Interrupted)
		Err(TcpErr(e)) => Err(connect_err(e))
		Err(TlsErr(e)) => Err(Tls(tls_reason(e.reason, e.detail)))
		Err(BadPem(msg)) => Err(Tls(HandshakeFailed(msg)))
	}
}

wrap : Tcp.Connection, Bool -> Net.Connection
wrap = |conn, tls| {
	read!: |max| conn.read_up_to!(max).map_err(read_err),
	write!: |bytes| conn.write_bytes!(bytes).map_err(write_err),
	start_tls!: || Err(Unsupported),
	close!: || {},
	tls,
}

tls_reason : Tls.Reason, Str -> Net.TlsErr
tls_reason = |reason, detail| {
	match reason {
		UnknownIssuer => UnknownIssuer
		Expired => Expired
		NameMismatch => NameMismatch
		Other => HandshakeFailed(detail)
	}
}

random_bytes! : U64 => Try(List(U8), [EntropyUnavailable])
random_bytes! = |count| fill_random!([], count)

fill_random! : List(U8), U64 => Try(List(U8), [EntropyUnavailable])
fill_random! = |acc, count| {
	if List.len(acc) >= count {
		Ok(List.take_first(acc, count))
	} else {
		seed = Random.seed_u64!() ? |_| EntropyUnavailable
		fill_random!(List.concat(acc, u64_le(seed)), count)
	}
}

now_unix_ms! : () => Try(I64, [ClockUnavailable])
now_unix_ms! = || {
	millis = Utc.to_millis_since_epoch(Utc.now!())
	I128.to_i64_try(millis).map_err(|_| ClockUnavailable)
}

u64_le : U64 -> List(U8)
u64_le = |n| List.map([0, 8, 16, 24, 32, 40, 48, 56], |shift| U64.to_u8_wrap(U64.shr_wrap(n, shift)))

connect_err : IOErr -> Net.ConnectErr
connect_err = |e| {
	match e {
		ConnectionRefused => Refused
		TimedOut => TimedOut
		AddrNotAvailable => Unreachable
		NotFound => Unreachable
		PermissionDenied => NotPermitted
		Interrupted => Interrupted
		other => Other(IOErr.to_str(other))
	}
}

read_err : [EndOfInput, Interrupted, TcpErr(IOErr)] -> Net.IoErr
read_err = |e| {
	match e {
		EndOfInput => Closed
		Interrupted => Interrupted
		TcpErr(io) => io_err(io)
	}
}

write_err : [Interrupted, TcpErr(IOErr)] -> Net.IoErr
write_err = |e| {
	match e {
		Interrupted => Interrupted
		TcpErr(io) => io_err(io)
	}
}

io_err : IOErr -> Net.IoErr
io_err = |e| {
	match e {
		ConnectionReset => Reset
		BrokenPipe => Reset
		TimedOut => TimedOut
		Interrupted => Interrupted
		other => Other(IOErr.to_str(other))
	}
}

expect u64_le(0x0102) == [2, 1, 0, 0, 0, 0, 0, 0]
expect BasicCliNet.duration_from_ms(0) == Duration.nanos(18_446_744_073_709_551_615)
expect BasicCliNet.duration_from_ms(250) == Duration.millis(250)
expect tls_reason(UnknownIssuer, "x") == UnknownIssuer
expect tls_reason(Other, "alert") == HandshakeFailed("alert")
