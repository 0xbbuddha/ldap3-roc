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
	pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
}

import pf.Duration
import pf.Stdout
import pf.Tcp
import ldap3.Filter
import ldap3.Ldap
import ldap3.Net
import ldap3.Search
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
	check(detached.next_id == 2 and !List.is_empty(detached.buffer), "detached state was not carried")?
	again = Ldap.attach(BasicCliNet.effects, BasicCliNet.from_tcp(tcp), detached)
	{ ldap: _, entries } = Ldap.search!(again, any_search) ? |e| "search: ${Ldap.err_to_str(e)}"
	check(List.map(entries, |e| e.dn) == ["cn=kept,dc=example"], "entries")?
	bytes = server.with_timeout(Duration.millis(500)).read_up_to!(65536) ? |_| "server read failed"
	ids = LdapWire.request_ids(bytes)
	check(ids == [1, 2], "message ids were ${Str.join_with(List.map(ids, I64.to_str), ",")}")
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
