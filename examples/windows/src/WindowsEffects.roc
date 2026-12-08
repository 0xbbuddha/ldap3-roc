import ldap3.Net
import pf.Win

## `Net.Effects` over the Windows platform's `Win.Tcp` and `Win.System`: the
## one place this app's platform effects meet the LDAP package. Every call
## here works only inside a worker task; elsewhere the platform answers
## `WrongContext`, which this adapter reports as `Other`.
##
## The platform upgrades a connection to TLS in place, so after StartTLS
## the app's own `Win.Tcp.Connection` is still the right handle to keep
## and send to the next task.
WindowsEffects := [].{

	## Certificates trusted for TLS beside the Windows store.
	Trust : [None, Pem(List(U8))]

	## The effects record to pass to `Ldap.from_connection` or
	## `Ldap.connect!`.
	effects : Trust -> Net.Effects
	effects = |trust| {
		connect!: |endpoint| match Win.Tcp.connect!(props(endpoint, trust)) {
			Ok(opened) => Ok(WindowsEffects.connection(opened, { tls: False }))
			Err(problem) => Err(connect_failure(problem))
		},
		connect_tls!: |endpoint| match Win.Tcp.connect_tls!(props(endpoint, trust)) {
			Ok(opened) => Ok(WindowsEffects.connection(opened, { tls: True }))
			Err(Tls(problem)) => Err(Tls(tls_failure(problem)))
			Err(NotPermitted) => Err(NotPermitted)
			Err(NameNotFound) => Err(connect_failure(NameNotFound))
			Err(Refused) => Err(Refused)
			Err(Unreachable) => Err(Unreachable)
			Err(TimedOut) => Err(TimedOut)
			Err(TooManyConnections(limit)) => Err(connect_failure(TooManyConnections(limit)))
			Err(Unavailable(code)) => Err(connect_failure(Unavailable(code)))
			Err(WrongContext) => Err(connect_failure(WrongContext))
		},
		random_bytes!: random_bytes!,
		now_unix_ms!: || Win.System.now_ms!().map_err(|_| ClockUnavailable),
	}

	## Wrap a connection the app opened itself, for `Ldap.from_connection`
	## and `Ldap.attach`. Say whether it is already protected by TLS.
	connection : Win.Tcp.Connection, { tls : Bool } -> Net.Connection
	connection = |conn, { tls }| {
		read!: |max| conn.read!(max).map_err(io_failure),
		write!: |bytes| conn.write!(bytes).map_err(io_failure),
		start_tls!: || match conn.start_tls!() {
			Ok({}) => Ok(WindowsEffects.connection(conn, { tls: True }))
			Err(problem) => Err(start_tls_failure(problem))
		},
		close!: || {
			_ = conn.close!()
			{}
		},
		tls,
	}
}

## The platform's connect props for a package endpoint. `0` means no limit:
## the connect budget saturates at its largest value, and reads and writes
## wait `Unlimited`.
props : Net.Endpoint, WindowsEffects.Trust -> Win.Tcp.ConnectProps
props = |endpoint, trust| {
	host: endpoint.host,
	port: endpoint.port,
	connect_timeout: Ms(saturate(if (endpoint.connect_timeout_ms == 0) 4_294_967_295 else endpoint.connect_timeout_ms)),
	io_timeout: if (endpoint.io_timeout_ms == 0) Unlimited else Ms(saturate(endpoint.io_timeout_ms)),
	extra_roots: trust,
}

saturate : U64 -> U32
saturate = |ms| if (ms > 4_294_967_295) 4_294_967_295 else ms.to_u32_wrap()

## Exactly `count` bytes from CNG, which gives at most 65,536 per call.
random_bytes! : U64 => Try(List(U8), [EntropyUnavailable])
random_bytes! = |count| {
	var $bytes = []
	while $bytes.len() < count {
		wanted = (count - $bytes.len()).min(65_536)
		drawn = Win.System.random_bytes!(wanted) ? |_| EntropyUnavailable
		$bytes = $bytes.concat(drawn)
	}
	Ok($bytes)
}

connect_failure : Win.Tcp.ConnectError -> Net.ConnectErr
connect_failure = |problem| match problem {
	NotPermitted => NotPermitted
	NameNotFound => Other("no such host name")
	Refused => Refused
	Unreachable => Unreachable
	TimedOut => TimedOut
	TooManyConnections({ limit }) => Other("the app already holds ${limit.to_str()} connections")
	Unavailable(code) => Other("Windows error ${code.to_str()}")
	WrongContext => Other("called outside a worker task")
}

tls_failure : Win.Tcp.TlsError -> Net.TlsErr
tls_failure = |problem| match problem {
	UnknownIssuer => UnknownIssuer
	Expired => Expired
	NameMismatch => NameMismatch
	HandshakeFailed(status) => HandshakeFailed("Windows status ${status.to_str()}")
}

start_tls_failure : Win.Tcp.StartTlsError -> Net.TlsErr
start_tls_failure = |problem| match problem {
	Tls(failure) => tls_failure(failure)
	UnreadPlaintext({ bytes }) => HandshakeFailed("${bytes.to_str()} bytes arrived before the upgrade")
	AlreadyTls => HandshakeFailed("the connection is already TLS")
	Closed => HandshakeFailed("connection closed")
	Truncated => HandshakeFailed("connection cut short")
	Reset => HandshakeFailed("connection reset")
	TimedOut => HandshakeFailed("timed out")
	TooLarge({ limit }) => HandshakeFailed("a handshake message passed ${limit.to_str()} bytes")
	Unavailable(code) => HandshakeFailed("Windows error ${code.to_str()}")
	WrongContext => HandshakeFailed("called outside a worker task")
}

## `Truncated` is a TLS peer that ended without `close_notify`: what arrived
## may be cut short, so it is an error, not an end.
io_failure : Win.Tcp.IoError -> Net.IoErr
io_failure = |problem| match problem {
	Closed => Closed
	Truncated => Other("the TLS stream ended without close_notify")
	Reset => Reset
	TimedOut => TimedOut
	TooLarge({ limit }) => Other("one read passed ${limit.to_str()} bytes")
	Unavailable(code) => Other("Windows error ${code.to_str()}")
	WrongContext => Other("called outside a worker task")
}

expect saturate(5_000_000_000) == 4_294_967_295
expect props({ host: "h", port: 636, connect_timeout_ms: 0, io_timeout_ms: 0 }, None).io_timeout == Unlimited
expect tls_failure(HandshakeFailed(7)) == HandshakeFailed("Windows status 7")
expect io_failure(Truncated) != Closed
