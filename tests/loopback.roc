## Loopback tests: the client against scripted servers in the same process.
##
##   roc tests/loopback.roc
##
## Each case listens on 127.0.0.1 port 0 and connects through the basic-cli
## adapter. The process has one thread, so a scripted server writes each
## response before the client call that reads it; TCP buffers it until then.
app [main!] {
	ldap3: "../package/main.roc",
	net: "../adapters/basic-cli/main.roc",
	pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.29.0/9WyaGWRAjfxQYBS6Q1BkXR3F1mauDvLUzQDaQmLVAWWC.tar.zst",
}

import pf.Duration
import pf.Env
import pf.Path
import pf.Stdout
import pf.Tcp
import ldap3.Filter
import ldap3.Ldap
import ldap3.Net
import ldap3.Search
import ldap3.Server
import ldap3.ServerPool
import net.BasicCliNet
import LdapWire

main! = |_args| {
	var $failed = 0
	for case in cases {
		if !run_case!(case) {
			$failed = $failed + 1
		}
	}
	failed = $failed
	Stdout.line!("${U64.to_str(List.len(cases) - failed)} passed, ${U64.to_str(failed)} failed")?
	if failed == 0 {
		Ok({})
	} else {
		Err(Exit(1))
	}
}

Case : { name : Str, run! : () => Try({}, Str) }

cases : List(Case)
cases = [
	{ name: "anonymous bind and a two-entry search", run!: anonymous_bind_and_search! },
	{ name: "a response split across reads", run!: split_reads! },
	{ name: "the server closes in the middle of a message", run!: closed_mid_message! },
	{ name: "the server closes between messages", run!: closed_between_messages! },
	{ name: "a read times out", run!: read_timeout! },
	{ name: "detach and attach carry the message id and unread bytes", run!: detach_attach! },
	{ name: "close on error: a read timeout closes the connection", run!: timeout_closes! },
	{ name: "close on error: a reply with another message id closes the connection", run!: wrong_id_closes! },
	{ name: "close on error: an LDAP result does not close the connection", run!: ldap_error_keeps! },
	{ name: "unbind! sends Unbind and closes; close! closes", run!: unbind_and_close! },
	{ name: "an ldaps server connects through connect_tls!", run!: ldaps_uses_connect_tls! },
	{ name: "an ldaps server in a pool connects through connect_tls!", run!: ldaps_pool! },
	{ name: "the basic-cli adapter tries TLS on ldaps", run!: basic_cli_ldaps! },
	{ name: "StartTLS: request, success, then the handshake, then the new connection", run!: start_tls_order! },
	{ name: "StartTLS: bytes after the response are refused before the handshake", run!: start_tls_trailing! },
	{ name: "StartTLS: a refusal leaves the connection open and plain", run!: start_tls_refused! },
	{ name: "StartTLS: the basic-cli adapter answers Unsupported and closes", run!: start_tls_basic_cli! },
	{ name: "referrals: a hop to a weaker transport is refused", run!: referral_weaker_transport! },
	{ name: "referrals: credentials are not forwarded without approval", run!: referral_not_approved! },
	{ name: "referrals: an approved hop binds, searches and closes; the caller keeps its client", run!: referral_approved! },
	{ name: "referrals: an anonymous hop sends no bind", run!: referral_anonymous! },
]

run_case! : Case => Bool
run_case! = |case| {
	match (case.run!)() {
		Ok({}) => {
			_ = Stdout.line!("ok   ${case.name}")
			True
		}
		Err(msg) => {
			_ = Stdout.line!("FAIL ${case.name}: ${msg}")
			False
		}
	}
}

# --- cases ---

anonymous_bind_and_search! : () => Try({}, Str)
anonymous_bind_and_search! = || {
	{ listener, port } = listen!()?
	ldap = open!(BasicCliNet.effects, port, 2000)?
	server = accept!(listener)?
	send!(server, LdapWire.message(1, LdapWire.bind_response(0)))?
	bound = Ldap.bind_anonymous!(ldap) ? |e| "bind: ${Ldap.err_to_str(e)}"
	send!(
		server,
		List.join([
			LdapWire.message(2, LdapWire.search_entry("cn=a,dc=example", [("cn", ["a"])])),
			LdapWire.message(2, LdapWire.search_entry("cn=b,dc=example", [("cn", ["b"])])),
			LdapWire.message(2, LdapWire.search_done(0)),
		]),
	)?
	{ ldap: _, entries } = Ldap.search!(bound, any_search) ? |e| "search: ${Ldap.err_to_str(e)}"
	check(List.map(entries, |e| e.dn) == ["cn=a,dc=example", "cn=b,dc=example"], "entries")?
	tags = received_tags!(server)?
	check(tags == [0x60, 0x63], "requests were ${tags_str(tags)}")
}

split_reads! : () => Try({}, Str)
split_reads! = || {
	{ listener, port } = listen!()?
	ldap = open!(capped_effects(3), port, 2000)?
	server = accept!(listener)?
	send!(
		server,
		List.join([
			LdapWire.message(1, LdapWire.bind_response(0)),
			LdapWire.message(2, LdapWire.search_entry("cn=split,dc=example", [("cn", ["split"]), ("mail", ["s@example", "t@example"])])),
			LdapWire.message(2, LdapWire.search_done(0)),
		]),
	)?
	bound = Ldap.bind_anonymous!(ldap) ? |e| "bind: ${Ldap.err_to_str(e)}"
	{ ldap: _, entries } = Ldap.search!(bound, any_search) ? |e| "search: ${Ldap.err_to_str(e)}"
	tags = received_tags!(server)?
	check(tags == [0x60, 0x63], "requests were ${tags_str(tags)}")?
	match entries {
		[entry] => check(entry.dn == "cn=split,dc=example" and List.len(entry.attributes) == 2, "entry decoded wrongly")
		_ => Err("expected one entry, got ${U64.to_str(List.len(entries))}")
	}
}

closed_mid_message! : () => Try({}, Str)
closed_mid_message! = || {
	{ listener, port } = listen!()?
	whole = LdapWire.message(1, LdapWire.bind_response(0))
	ldap = open!(hang_up_after_write(listener, List.take_first(whole, 5)), port, 2000)?
	match Ldap.bind_anonymous!(ldap) {
		Err(TruncatedMessage) => Ok({})
		Err(e) => Err("expected TruncatedMessage, got ${Ldap.err_to_str(e)}")
		Ok(_) => Err("bind succeeded on half a message")
	}
}

closed_between_messages! : () => Try({}, Str)
closed_between_messages! = || {
	{ listener, port } = listen!()?
	ldap = open!(hang_up_after_write(listener, []), port, 2000)?
	match Ldap.bind_anonymous!(ldap) {
		Err(Io(Closed)) => Ok({})
		Err(e) => Err("expected Io(Closed), got ${Ldap.err_to_str(e)}")
		Ok(_) => Err("bind succeeded with no response")
	}
}

read_timeout! : () => Try({}, Str)
read_timeout! = || {
	{ listener, port } = listen!()?
	ldap = open!(BasicCliNet.effects, port, 200)?
	server = accept!(listener)?
	outcome =
		match Ldap.bind_anonymous!(ldap) {
			Err(Io(TimedOut)) => Ok({})
			Err(e) => Err("expected Io(TimedOut), got ${Ldap.err_to_str(e)}")
			Ok(_) => Err("bind succeeded with no response")
		}
	# Keep the server open until the client has given up.
	_ = received_tags!(server)?
	outcome
}

detach_attach! : () => Try({}, Str)
detach_attach! = || {
	{ listener, port } = listen!()?
	tcp = Tcp.connect!("127.0.0.1", port, { connect_timeout: Duration.seconds(2), io_timeout: Duration.seconds(2) }) ? |_| "connect failed"
	server = accept!(listener)?
	# The bind response and the whole search result arrive in one read.
	send!(
		server,
		List.join([
			LdapWire.message(1, LdapWire.bind_response(0)),
			LdapWire.message(2, LdapWire.search_entry("cn=kept,dc=example", [("cn", ["kept"])])),
			LdapWire.message(2, LdapWire.search_done(0)),
		]),
	)?
	bound = Ldap.bind_anonymous!(Ldap.from_connection(BasicCliNet.effects, BasicCliNet.from_tcp(tcp))) ? |e| "bind: ${Ldap.err_to_str(e)}"
	detached = Ldap.detach(bound)
	check(detached.next_id == 2 and !List.is_empty(detached.buffer) and !detached.tls, "detached state was not carried")?
	# Wrapper lies with tls: False; attach must keep detached.tls (still False here).
	again = Ldap.attach(BasicCliNet.effects, BasicCliNet.from_tcp(tcp), detached)
	{ ldap: _, entries } = Ldap.search!(again, any_search) ? |e| "search: ${Ldap.err_to_str(e)}"
	check(List.map(entries, |e| e.dn) == ["cn=kept,dc=example"], "entries")?
	bytes = server.with_timeout(Duration.millis(500)).read_up_to!(65536) ? |_| "server read failed"
	ids = LdapWire.request_ids(bytes)
	check(ids == [1, 2], "message ids were ${Str.join_with(List.map(ids, I64.to_str), ",")}")
}

timeout_closes! : () => Try({}, Str)
timeout_closes! = || {
	{ listener, port } = listen!()?
	log = log_path!(port)
	ldap = open!(recording(BasicCliNet.effects, log), port, 200)?
	server = accept!(listener)?
	outcome = Ldap.bind_anonymous!(ldap)
	_ = received_tags!(server)?
	match outcome {
		Err(Io(TimedOut)) => expect_log!(log, ["write", "read", "close"])
		Err(e) => Err("expected Io(TimedOut), got ${Ldap.err_to_str(e)}")
		Ok(_) => Err("bind succeeded with no response")
	}
}

wrong_id_closes! : () => Try({}, Str)
wrong_id_closes! = || {
	{ listener, port } = listen!()?
	log = log_path!(port)
	ldap = open!(recording(BasicCliNet.effects, log), port, 2000)?
	server = accept!(listener)?
	# A late reply to some earlier request: message 7, not 1.
	send!(server, LdapWire.message(7, LdapWire.bind_response(0)))?
	outcome = Ldap.bind_anonymous!(ldap)
	_ = received_tags!(server)?
	match outcome {
		Err(UnexpectedOp(_)) => expect_log!(log, ["write", "read", "close"])
		Err(e) => Err("expected UnexpectedOp, got ${Ldap.err_to_str(e)}")
		Ok(_) => Err("bind accepted a reply to another message")
	}
}

ldap_error_keeps! : () => Try({}, Str)
ldap_error_keeps! = || {
	{ listener, port } = listen!()?
	log = log_path!(port)
	ldap = open!(recording(BasicCliNet.effects, log), port, 2000)?
	server = accept!(listener)?
	send!(server, LdapWire.message(1, LdapWire.bind_response(49)))?
	outcome = Ldap.bind!(ldap, "cn=nobody", "wrong")
	_ = received_tags!(server)?
	match outcome {
		Err(LdapError({ result_code: InvalidCredentials, matched_dn: _, diagnostic: _ })) => expect_log!(log, ["write", "read"])
		Err(e) => Err("expected invalidCredentials, got ${Ldap.err_to_str(e)}")
		Ok(_) => Err("bind succeeded with result 49")
	}
}

unbind_and_close! : () => Try({}, Str)
unbind_and_close! = || {
	{ listener, port } = listen!()?
	log = log_path!(port)
	ldap = open!(recording(BasicCliNet.effects, log), port, 2000)?
	server = accept!(listener)?
	Ldap.unbind!(ldap) ? |e| "unbind: ${Ldap.err_to_str(e)}"
	tags = received_tags!(server)?
	check(tags == [0x42], "requests were ${tags_str(tags)}")?
	expect_log!(log, ["write", "close"])?
	Ldap.close!(ldap)
	expect_log!(log, ["write", "close", "close"])
}

ldaps_uses_connect_tls! : () => Try({}, Str)
ldaps_uses_connect_tls! = || {
	{ listener, port } = listen!()?
	ldap = Ldap.connect!(tls_only_effects, Server.ldaps("127.0.0.1").with_port(port)) ? |e| "connect: ${Ldap.err_to_str(e)}"
	server = accept!(listener)?
	send!(server, LdapWire.message(1, LdapWire.bind_response(0)))?
	_ = Ldap.bind_anonymous!(ldap) ? |e| "bind: ${Ldap.err_to_str(e)}"
	tags = received_tags!(server)?
	check(tags == [0x60], "requests were ${tags_str(tags)}")
}

ldaps_pool! : () => Try({}, Str)
ldaps_pool! = || {
	{ listener, port } = listen!()?
	pool = ServerPool.from_servers([Server.ldaps("127.0.0.1").with_port(port)])
	{ ldap, pool: _, server: _ } = Ldap.connect_pool!(tls_only_effects, pool) ? |e| "pool: ${Ldap.err_to_str(e)}"
	server = accept!(listener)?
	send!(server, LdapWire.message(1, LdapWire.bind_response(0)))?
	_ = Ldap.bind_anonymous!(ldap) ? |e| "bind: ${Ldap.err_to_str(e)}"
	tags = received_tags!(server)?
	check(tags == [0x60], "requests were ${tags_str(tags)}")
}

basic_cli_ldaps! : () => Try({}, Str)
basic_cli_ldaps! = || {
	{ listener: _, port } = listen!()?
	# The listener speaks plain TCP, so the handshake must fail. Anything but
	# Unsupported means the adapter is actually calling Tcp.connect_tls!.
	match Ldap.connect!(BasicCliNet.effects, Server.ldaps("127.0.0.1").with_port(port)) {
		Err(Connect(Tls(Unsupported))) => Err("basic-cli adapter still reports TLS as Unsupported")
		Err(Connect(_)) => Ok({})
		Err(e) => Err("expected a TLS connect error, got ${Ldap.err_to_str(e)}")
		Ok(_) => Err("TLS handshake succeeded against a plain TCP listener")
	}
}

start_tls_order! : () => Try({}, Str)
start_tls_order! = || {
	{ listener, port } = listen!()?
	log = log_path!(port)
	ldap = open!(recording(fake_start_tls_effects, log), port, 2000)?
	server = accept!(listener)?
	send!(server, LdapWire.message(1, LdapWire.extended_response(0)))?
	secured = Ldap.start_tls!(ldap) ? |e| "start_tls: ${Ldap.err_to_str(e)}"
	expect_log!(log, ["write", "read", "start_tls"])?
	send!(server, LdapWire.message(2, LdapWire.bind_response(0)))?
	_ = Ldap.bind!(secured, "cn=admin", "secret") ? |e| "bind: ${Ldap.err_to_str(e)}"
	expect_log!(log, ["write", "read", "start_tls", "write", "read"])?
	tags = received_tags!(server)?
	check(tags == [0x77, 0x60], "requests were ${tags_str(tags)}")
}

start_tls_trailing! : () => Try({}, Str)
start_tls_trailing! = || {
	{ listener, port } = listen!()?
	log = log_path!(port)
	ldap = open!(recording(fake_start_tls_effects, log), port, 2000)?
	server = accept!(listener)?
	send!(server, List.concat(LdapWire.message(1, LdapWire.extended_response(0)), [0x16, 0x03, 0x01]))?
	outcome = Ldap.start_tls!(ldap)
	_ = received_tags!(server)?
	match outcome {
		Err(StartTlsTrailingData) => expect_log!(log, ["write", "read", "close"])
		Err(e) => Err("expected StartTlsTrailingData, got ${Ldap.err_to_str(e)}")
		Ok(_) => Err("StartTLS went ahead with bytes buffered")
	}
}

start_tls_refused! : () => Try({}, Str)
start_tls_refused! = || {
	{ listener, port } = listen!()?
	log = log_path!(port)
	ldap = open!(recording(fake_start_tls_effects, log), port, 2000)?
	server = accept!(listener)?
	# 52 = unavailable
	send!(server, LdapWire.message(1, LdapWire.extended_response(52)))?
	outcome = Ldap.start_tls!(ldap)
	_ = received_tags!(server)?
	match outcome {
		Err(LdapError(_)) => expect_log!(log, ["write", "read"])
		Err(e) => Err("expected LdapError, got ${Ldap.err_to_str(e)}")
		Ok(_) => Err("StartTLS succeeded after a refusal")
	}
}

start_tls_basic_cli! : () => Try({}, Str)
start_tls_basic_cli! = || {
	{ listener, port } = listen!()?
	log = log_path!(port)
	ldap = open!(recording(BasicCliNet.effects, log), port, 2000)?
	server = accept!(listener)?
	send!(server, LdapWire.message(1, LdapWire.extended_response(0)))?
	outcome = Ldap.start_tls!(ldap)
	_ = received_tags!(server)?
	match outcome {
		Err(StartTls(Unsupported)) => expect_log!(log, ["write", "read", "start_tls", "close"])
		Err(e) => Err("expected StartTls(Unsupported), got ${Ldap.err_to_str(e)}")
		Ok(_) => Err("basic-cli started TLS")
	}
}

referral_weaker_transport! : () => Try({}, Str)
referral_weaker_transport! = || {
	a = listen!()?
	b = listen!()?
	log = log_path!(a.port)
	effects = hop_effects(b, [], log)
	# The caller's connection is TLS; the referral is plain ldap://.
	ldap = Ldap.connect!(effects, Server.ldaps("127.0.0.1").with_port(a.port)) ? |e| "connect: ${Ldap.err_to_str(e)}"
	server = accept!(a.listener)?
	send!(server, referral_answer(b.port))?
	# Policy stop: keep the local entry, do not open the hop.
	{ ldap: _, entries } = Ldap.search_chase!(ldap, any_search, { ..Ldap.default_referrals, bind: Simple({ dn: "cn=admin", password: "secret" }), forward_to: |_| True }) ? |e| "chase: ${Ldap.err_to_str(e)}"
	_ = received_tags!(server)?
	check(List.map(entries, |e| e.dn) == ["cn=near,dc=example"], "kept local entries, got ${Str.join_with(List.map(entries, |e| e.dn), "; ")}")?
	expect_log!(log, [])
}

referral_not_approved! : () => Try({}, Str)
referral_not_approved! = || {
	a = listen!()?
	b = listen!()?
	log = log_path!(a.port)
	ldap = open!(hop_effects(b, [], log), a.port, 2000)?
	server = accept!(a.listener)?
	send!(server, referral_answer(b.port))?
	{ ldap: _, entries } = Ldap.search_chase!(ldap, any_search, { ..Ldap.default_referrals, bind: Simple({ dn: "cn=admin", password: "secret" }), forward_to: |_| False }) ? |e| "chase: ${Ldap.err_to_str(e)}"
	_ = received_tags!(server)?
	check(List.map(entries, |e| e.dn) == ["cn=near,dc=example"], "kept local entries")?
	expect_log!(log, [])
}

referral_approved! : () => Try({}, Str)
referral_approved! = || {
	a = listen!()?
	b = listen!()?
	log = log_path!(a.port)
	hop_reply = List.join([
		LdapWire.message(1, LdapWire.bind_response(0)),
		LdapWire.message(2, LdapWire.search_entry("cn=far,dc=example", [("cn", ["far"])])),
		LdapWire.message(2, LdapWire.search_done(0)),
	])
	ldap = open!(hop_effects(b, hop_reply, log), a.port, 2000)?
	server = accept!(a.listener)?
	send!(server, referral_answer(b.port))?
	policy = { ..Ldap.default_referrals, bind: Simple({ dn: "cn=admin", password: "secret" }), forward_to: |url| url.host == "127.0.0.1" and url.port == b.port }
	{ ldap: after, entries } = Ldap.search_chase!(ldap, any_search, policy) ? |e| "chase: ${Ldap.err_to_str(e)}"
	check(List.map(entries, |e| e.dn) == ["cn=near,dc=example", "cn=far,dc=example"], "entries were ${Str.join_with(List.map(entries, |e| e.dn), "; ")}")?
	expect_log!(log, ["hop connect", "hop received 96,99,66"])?
	# The caller's client is still on the first server, at message 2.
	send!(server, LdapWire.message(2, LdapWire.bind_response(0)))?
	_ = Ldap.bind_anonymous!(after) ? |e| "bind after chase: ${Ldap.err_to_str(e)}"
	ids = LdapWire.request_ids(server.with_timeout(Duration.millis(500)).read_up_to!(65536) ? |_| "server read failed")
	check(ids == [1, 2], "first server saw ids ${Str.join_with(List.map(ids, I64.to_str), ",")}")
}

referral_anonymous! : () => Try({}, Str)
referral_anonymous! = || {
	a = listen!()?
	b = listen!()?
	log = log_path!(a.port)
	hop_reply = List.join([
		LdapWire.message(1, LdapWire.search_entry("cn=far,dc=example", [("cn", ["far"])])),
		LdapWire.message(1, LdapWire.search_done(0)),
	])
	ldap = open!(hop_effects(b, hop_reply, log), a.port, 2000)?
	server = accept!(a.listener)?
	send!(server, referral_answer(b.port))?
	{ ldap: _, entries } = Ldap.search_chase!(ldap, any_search, Ldap.default_referrals) ? |e| "chase: ${Ldap.err_to_str(e)}"
	_ = received_tags!(server)?
	check(List.len(entries) == 2, "expected 2 entries, got ${U64.to_str(List.len(entries))}")?
	expect_log!(log, ["hop connect", "hop received 99,66"])
}

# --- helpers ---

any_search : Search
any_search = Search.subtree("dc=example", Filter.present("objectClass"), ["cn"])

## The adapter, with every read capped at `cap` bytes to force split reads.
capped_effects : U64 -> Net.Effects
capped_effects = |cap| {
	connect!: |endpoint| {
		conn = BasicCliNet.connect!(endpoint)?
		Ok(capped(conn, cap))
	},
	connect_tls!: BasicCliNet.effects.connect_tls!,
	random_bytes!: BasicCliNet.effects.random_bytes!,
	now_unix_ms!: BasicCliNet.effects.now_unix_ms!,
}

capped : Net.Connection, U64 -> Net.Connection
capped = |conn, cap| {
	read!: |max| (conn.read!)(
		if max < cap {
			max
		} else {
			cap
		},
	),
	write!: conn.write!,
	start_tls!: conn.start_tls!,
	close!: conn.close!,
	tls: conn.tls,
}

## The adapter, with every connection's calls appended to the file `log`, one
## per line: `write`, `read`, `start_tls`, `close`.
recording : Net.Effects, Path -> Net.Effects
recording = |effects, log| {
	connect!: |endpoint| {
		conn = (effects.connect!)(endpoint)?
		Ok(recorded(conn, log))
	},
	connect_tls!: |endpoint| {
		conn = (effects.connect_tls!)(endpoint)?
		Ok(recorded(conn, log))
	},
	random_bytes!: effects.random_bytes!,
	now_unix_ms!: effects.now_unix_ms!,
}

recorded : Net.Connection, Path -> Net.Connection
recorded = |conn, log| {
	read!: |max| {
		note!(log, "read")
		(conn.read!)(max)
	},
	write!: |bytes| {
		note!(log, "write")
		(conn.write!)(bytes)
	},
	start_tls!: || {
		note!(log, "start_tls")
		upgraded = (conn.start_tls!)()?
		Ok(recorded(upgraded, log))
	},
	close!: || {
		note!(log, "close")
		(conn.close!)()
	},
	tls: conn.tls,
}

note! : Path, Str => {}
note! = |log, event| {
	_ = Path.append_utf8!(log, "${event}\n")
	{}
}

## A fresh log file for one case.
log_path! : U16 => Path
log_path! = |port| {
	path = Path.join(Env.temp_dir!(), "ldap3-loopback-${U16.to_str(port)}.log")
	_ = Path.delete!(path)
	path
}

expect_log! : Path, List(Str) => Try({}, Str)
expect_log! = |log, expected| {
	text = Path.read_utf8!(log) ?? ""
	got = List.drop_if(Str.split_on(text, "\n"), Str.is_empty)
	check(got == expected, "calls were [${Str.join_with(got, ", ")}], expected [${Str.join_with(expected, ", ")}]")
}

## Effects whose plain `connect!` refuses and whose `connect_tls!` stands in
## for TLS with a plain connection marked `tls`. The client cannot tell.
tls_only_effects : Net.Effects
tls_only_effects = {
	connect!: |_endpoint| Err(Refused),
	connect_tls!: |endpoint| {
		conn = BasicCliNet.connect!(endpoint)?
		Ok({ read!: conn.read!, write!: conn.write!, start_tls!: conn.start_tls!, close!: conn.close!, tls: True })
	},
	random_bytes!: BasicCliNet.effects.random_bytes!,
	now_unix_ms!: BasicCliNet.effects.now_unix_ms!,
}

## The adapter, with a `start_tls!` that stands in for a handshake by marking
## the same plain connection `tls`.
fake_start_tls_effects : Net.Effects
fake_start_tls_effects = {
	connect!: |endpoint| {
		conn = BasicCliNet.connect!(endpoint)?
		Ok({
			read!: conn.read!,
			write!: conn.write!,
			start_tls!: || Ok({ read!: conn.read!, write!: conn.write!, start_tls!: || Err(HandshakeFailed("already TLS")), close!: conn.close!, tls: True }),
			close!: conn.close!,
			tls: False,
		})
	},
	connect_tls!: BasicCliNet.effects.connect_tls!,
	random_bytes!: BasicCliNet.effects.random_bytes!,
	now_unix_ms!: BasicCliNet.effects.now_unix_ms!,
}

## A search answer from the first server: one entry and a referral to `port`.
referral_answer : U16 -> List(U8)
referral_answer = |port|
	List.join([
		LdapWire.message(1, LdapWire.search_entry("cn=near,dc=example", [("cn", ["near"])])),
		LdapWire.message(1, LdapWire.search_reference(["ldap://127.0.0.1:${U16.to_str(port)}/dc=example"])),
		LdapWire.message(1, LdapWire.search_done(0)),
	])

## Effects for a referral test. A plain connection to the hop server `hop`
## accepts it there, writes `reply`, and when the client closes it logs
## `hop connect` and `hop received <tags>` (what the hop server read). Other
## plain connections pass through; `connect_tls!` stands in for TLS.
hop_effects : { listener : Tcp.Listener, port : U16 }, List(U8), Path -> Net.Effects
hop_effects = |hop, reply, log| {
	connect!: |endpoint| {
		conn = BasicCliNet.connect!(endpoint)?
		if endpoint.port == hop.port {
			note!(log, "hop connect")
			match accept!(hop.listener) {
				Ok(server) => {
					_ = send!(server, reply)
					Ok({
						read!: conn.read!,
						write!: conn.write!,
						start_tls!: conn.start_tls!,
						close!: || {
							tags = received_tags!(server) ?? []
							note!(log, "hop received ${tags_str(tags)}")
							(conn.close!)()
						},
						tls: False,
					})
				}
				Err(msg) => Err(Other(msg))
			}
		} else {
			Ok(conn)
		}
	},
	connect_tls!: tls_only_effects.connect_tls!,
	random_bytes!: BasicCliNet.effects.random_bytes!,
	now_unix_ms!: BasicCliNet.effects.now_unix_ms!,
}

listen! : () => Try({ listener : Tcp.Listener, port : U16 }, Str)
listen! = || {
	listener = Tcp.listen!("127.0.0.1", 0, Duration.seconds(5)) ? |_| "listen failed"
	port = listener.local_port!() ? |_| "local_port failed"
	Ok({ listener, port })
}

open! : Net.Effects, U16, U64 => Try(Ldap, Str)
open! = |effects, port, io_timeout_ms|
	Ldap.open!(effects, "127.0.0.1", port, { connect_timeout_ms: 2000, io_timeout_ms })
		.map_err(|e| "open: ${Ldap.err_to_str(e)}")

accept! : Tcp.Listener => Try(Tcp.Connection, Str)
accept! = |listener|
	listener.accept!({ accept_timeout: After(Duration.seconds(5)), io_timeout: Duration.seconds(5) })
		.map_err(|_| "accept failed")

## The adapter, scripted so that after the client's first write the server
## accepts, reads the request, writes `reply` and closes its side. Closing only
## after reading matters: a socket closed with unread input sends a reset.
hang_up_after_write : Tcp.Listener, List(U8) -> Net.Effects
hang_up_after_write = |listener, reply| {
	connect!: |endpoint| {
		conn = BasicCliNet.connect!(endpoint)?
		Ok({
			read!: conn.read!,
			write!: |bytes| {
				(conn.write!)(bytes)?
				_ = serve_once!(listener, reply)
				Ok({})
			},
			start_tls!: conn.start_tls!,
			close!: conn.close!,
			tls: conn.tls,
		})
	},
	connect_tls!: BasicCliNet.effects.connect_tls!,
	random_bytes!: BasicCliNet.effects.random_bytes!,
	now_unix_ms!: BasicCliNet.effects.now_unix_ms!,
}

serve_once! : Tcp.Listener, List(U8) => Try({}, Str)
serve_once! = |listener, reply| {
	server = accept!(listener)?
	_ = received_tags!(server)?
	send!(server, reply)
}

send! : Tcp.Connection, List(U8) => Try({}, Str)
send! = |server, bytes| server.write_bytes!(bytes).map_err(|_| "server write failed")

## The protocolOp tags of everything the client has sent so far.
received_tags! : Tcp.Connection => Try(List(U8), Str)
received_tags! = |server| {
	bytes = server.with_timeout(Duration.millis(500)).read_up_to!(65536) ? |_| "server read failed"
	Ok(LdapWire.request_tags(bytes))
}

check : Bool, Str -> Try({}, Str)
check = |ok, msg| if ok {
	Ok({})
} else {
	Err(msg)
}

tags_str : List(U8) -> Str
tags_str = |tags| Str.join_with(List.map(tags, U8.to_str), ",")
