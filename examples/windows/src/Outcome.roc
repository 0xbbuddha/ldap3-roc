import ldap3.Entry
import ldap3.Ldap
import ldap3.Net
import ldap3.Protocol
import pf.Win
import pf.Worker

## What crosses between the page and the worker tasks, as plain records and
## tags, and every message the app shows about how a step went. The LDAP
## package's own types (`Ldap`, `Entry`, `Ldap.Err`) stay inside the tasks:
## they are mapped to these before they cross.
Outcome := [].{

	Transport : [Ldaps, StartTls, Plain]

	## How to sign in. A password the user typed lives only in this request
	## while it travels to the job; the app never stores or logs it.
	Bind : [Anonymous, Simple({ dn : Str, password : Str }), Ntlm({ domain : Str, user : Str, password : Str })]

	ConnectRequest : { host : Str, port : U16, transport : Transport, bind : Bind }

	## An open, bound connection and the client's session on it. The
	## connection is a host-owned handle: it moves to each task it is sent
	## to and comes back in the answer.
	Link : { connection : Win.Tcp.Connection, session : Ldap.Detached, tls : Bool }

	Connected : { link : Link, who : Str, base_dn : Str }

	SearchRequest : { link : Link, base_dn : Str, filter : Str }

	## One entry, ready to show: its name, its most specific object class,
	## and each attribute's values as text.
	Row : { dn : Str, name : Str, kind : Str, attributes : List({ name : Str, values : List(Str) }) }

	## A search the server answered. `Declined` is an LDAP result, such as
	## noSuchObject: the connection is still good.
	Searched : { link : Link, answer : [Entries({ rows : List(Row), referrals : U64 }), Declined(Problem)] }

	## Why a step did not succeed.
	Problem : [
		NotPermitted,
		NameNotFound,
		Refused,
		Unreachable,
		TimedOut,
		TooManyConnections,
		Certificate([UnknownIssuer, Expired, NameMismatch, HandshakeFailed(Str)]),
		StartTlsRefused(Str),
		MissingPassword,
		InvalidCredentials,
		StrongerAuthRequired(Str),
		NoSuchBase,
		TooManyEntries,
		AccessDenied(Str),
		ServerSaid({ code : Str, diagnostic : Str }),
		BadFilter,
		ConnectionLost(Str),
		Garbled(Str),
		NtlmFailed(Str),
		Cancelled,
		Stopped(Str),
	]

	Severity : [Informational, Positive, Warning, Critical]

	Message : { severity : Severity, title : Str, detail : Str }

	## The message for a problem on the server the user asked for. Every
	## outcome the app reports is worded here, and only here.
	describe : Problem, { host : Str, port : U16 } -> Message
	describe = |problem, { host, port }| {
		server = "${host}:${port.to_str()}"
		match problem {
			NotPermitted => warning("This app may not connect to ${server}", "It may open LDAPS on port 636 and LDAP on port 389, on any server you name. Nothing was sent.")
			NameNotFound => critical("No server is called ${host}", "Check the name, or that this PC is on the network that knows it.")
			Refused => critical("${server} refused the connection", "Nothing is listening on that port. Check the port, and whether the server offers this transport.")
			Unreachable => critical("${host} cannot be reached", "There is no network route to it from this PC.")
			TimedOut => critical("${server} did not answer in time", "The server or the network is slow or down.")
			TooManyConnections => critical("Too many connections are open", "Disconnect, then try again.")
			Certificate(UnknownIssuer) => critical("${host}'s certificate is not trusted", "Windows does not trust the authority that issued it. Nothing was sent.")
			Certificate(Expired) => critical("${host}'s certificate has expired", "The server's certificate is outside its validity period. Nothing was sent.")
			Certificate(NameMismatch) => critical("The certificate does not name ${host}", "The server presented a certificate for another name. Connect with a name it lists. Nothing was sent.")
			Certificate(HandshakeFailed(why)) => critical("The TLS handshake with ${host} failed", why)
			StartTlsRefused(why) => critical("${host} refused StartTLS", detail_or(why, "The server would not upgrade the connection. Choose LDAPS instead."))
			MissingPassword => warning("Enter a password", "A simple bind with an empty password signs in anonymously, so it is refused here.")
			InvalidCredentials => critical("The user name or password is wrong", "${host} refused the sign-in (invalidCredentials).")
			StrongerAuthRequired(why) => critical("${host} requires a stronger sign-in", detail_or(why, "Use LDAPS or StartTLS, or NTLM."))
			NoSuchBase => warning("There is no entry at that base DN", "Check the base DN, or leave it empty to use the server's default.")
			TooManyEntries => warning("Too many entries match", "The server stopped before sending them all. Narrow the filter or the base DN.")
			AccessDenied(why) => critical("${host} refused access", detail_or(why, "This account may not read there (insufficientAccessRights)."))
			ServerSaid({ code, diagnostic }) => critical("${host} answered ${code}", diagnostic)
			BadFilter => warning("The filter is not valid", "Write an LDAP filter such as (objectClass=person) or (&(objectClass=user)(cn=a*)).")
			ConnectionLost(why) => critical("The connection to ${host} was lost", why)
			Garbled(why) => critical("${host} sent something this client cannot read", why)
			NtlmFailed(why) => critical("The NTLM sign-in failed", why)
			Cancelled => warning("The search was cancelled", "The connection was in use by the search, so it was closed. Connect again to continue.")
			Stopped(why) => critical("The task stopped", why)
		}
	}

	## How a step that kept the connection went.
	connected : { host : Str, port : U16, transport : Transport, who : Str } -> Message
	connected = |{ host, port, transport, who }| {
		over = match transport {
			Ldaps => "over LDAPS"
			StartTls => "over StartTLS"
			Plain => "without encryption"
		}
		{ severity: Positive, title: "Connected to ${host}:${port.to_str()} ${over}", detail: if (who.is_empty()) "Signed in anonymously." else "Signed in as ${who}." }
	}

	found : U64, U64 -> Message
	found = |count, referrals| {
		entries = if (count == 1) "1 entry" else "${count.to_str()} entries"
		detail = match referrals {
			0 => if (count == 0) "Try a broader filter, or another base DN." else "Select an entry to see its attributes."
			1 => "The server also named a referral to another server. This app never follows referrals."
			_ => "The server also named ${referrals.to_str()} referrals to other servers. This app never follows referrals."
		}
		{ severity: if (count == 0) Informational else Positive, title: "Found ${entries}", detail }
	}

	## Shown before a simple bind's password would travel unencrypted.
	unencrypted : Message
	unencrypted = warning("The password travels unencrypted", "Plain LDAP sends a simple bind's password as written, readable by anyone on the network path. Choose LDAPS or StartTLS.")

	## What to fix in the form before connecting.
	missing_server : Message
	missing_server = warning("Enter a server", "Type the server's name, such as ldap.example.com.")

	bad_port : Message
	bad_port = warning("The port is not a number from 1 to 65535", "Write the server as name or name:port.")

	## A failure after which the client closed the connection.
	closed : Message -> Message
	closed = |message| { ..message, detail: "${message.detail} The connection was closed; connect again to continue." }

	disconnected : Message
	disconnected = { severity: Informational, title: "Disconnected", detail: "The connection was closed." }

	## Why a connect failed, from the platform's own answer.
	from_connect : Win.Tcp.ConnectTlsError -> Problem
	from_connect = |problem| match problem {
		Tls(failure) => Certificate(certificate(failure))
		NotPermitted => NotPermitted
		NameNotFound => NameNotFound
		Refused => Refused
		Unreachable => Unreachable
		TimedOut => TimedOut
		TooManyConnections(_) => TooManyConnections
		Unavailable(code) => ConnectionLost("Windows error ${code.to_str()}")
		WrongContext => Stopped("A connection was opened outside a worker task.")
	}

	## Why an LDAP step failed. Only the LDAP results (`LdapError`) and a bad
	## filter leave the connection open; after any other the client closed it.
	from_ldap : Ldap.Err -> Problem
	from_ldap = |err| match err {
		LdapError({ result_code, matched_dn: _, diagnostic }) =>
			match result_code {
				InvalidCredentials => InvalidCredentials
				StrongerAuthRequired | ConfidentialityRequired | InappropriateAuthentication => StrongerAuthRequired(diagnostic)
				NoSuchObject => NoSuchBase
				SizeLimitExceeded | AdminLimitExceeded => TooManyEntries
				InsufficientAccessRights => AccessDenied(diagnostic)
				code => ServerSaid({ code: Protocol.result_code_to_str(code), diagnostic })
			}
		FilterParse(_) => BadFilter
		EmptyPassword => MissingPassword
		StartTls(Unsupported) => Garbled("this platform cannot upgrade a connection")
		StartTls(UnknownIssuer) => Certificate(UnknownIssuer)
		StartTls(Expired) => Certificate(Expired)
		StartTls(NameMismatch) => Certificate(NameMismatch)
		StartTls(HandshakeFailed(why)) => Certificate(HandshakeFailed(why))
		Io(TimedOut) => TimedOut
		Io(failure) => ConnectionLost(Net.io_err_to_str(failure))
		NtlmErr(_) | NtlmMissingChallenge | SpnegoErr(_) => NtlmFailed(Ldap.err_to_str(err))
		other => Garbled(Ldap.err_to_str(other))
	}

	## Whether the client kept the connection after this error.
	keeps_connection : Ldap.Err -> Bool
	keeps_connection = |err| match err {
		LdapError(_) | FilterParse(_) => Bool.True
		_ => Bool.False
	}

	## Why a task gave no answer: its own failure, or the platform's reason.
	from_worker : Worker.Error(Problem) -> Problem
	from_worker = |error| match error {
		Failed(problem) => problem
		Timeout => TimedOut
		Refused => Stopped("Too much work is already waiting. Try again.")
		Lost(Interrupted) => Stopped("Windows needed the memory back while the task was talking to the server, so the connection was closed.")
		Lost(fault) => Stopped("The worker failed: ${Str.inspect(fault)}.")
		other => Stopped("The answer could not be delivered: ${Str.inspect(other)}.")
	}

	## An entry as plain text. A value that is not UTF-8, such as an
	## objectSid, shows its size.
	row : Entry -> Row
	row = |entry| {
		dn: entry.dn,
		name: first_rdn(entry.dn),
		kind: kind(Entry.object_classes(entry)),
		attributes: entry.attributes.map(
			|attribute| {
				name: attribute.type,
				values: attribute.values.map(
					|bytes| match Str.from_utf8(bytes) {
						Ok(text) => text
						Err(_) => "(${bytes.len().to_str()} bytes)"
					},
				),
			},
		),
	}
}

certificate : Win.Tcp.TlsError -> [UnknownIssuer, Expired, NameMismatch, HandshakeFailed(Str)]
certificate = |failure| match failure {
	UnknownIssuer => UnknownIssuer
	Expired => Expired
	NameMismatch => NameMismatch
	HandshakeFailed(status) => HandshakeFailed("Windows status ${status.to_str()}")
}

warning : Str, Str -> Outcome.Message
warning = |title, detail| { severity: Warning, title, detail }

critical : Str, Str -> Outcome.Message
critical = |title, detail| { severity: Critical, title, detail }

detail_or : Str, Str -> Str
detail_or = |said, otherwise| if (said.trim().is_empty()) otherwise else said

## `uid=alice,ou=people,...` is `alice`. A DN with an escaped comma in its
## first RDN shows up to the comma; this is a label, not a parser.
first_rdn : Str -> Str
first_rdn = |dn| {
	rdn = dn.split_on(",").first() ?? dn
	parts = rdn.split_on("=")
	if (parts.len() < 2) dn else Str.join_with(parts.drop_first(1), "=").trim()
}

## The most specific class is listed last, after its superclasses.
kind : List(Str) -> Str
kind = |classes| classes.drop_if(|class| class == "top").last() ?? ""

expect first_rdn("uid=alice,ou=people,dc=example,dc=test") == "alice"
expect first_rdn("") == ""
expect kind(["top", "person", "organizationalPerson", "inetOrgPerson"]) == "inetOrgPerson"
expect Outcome.keeps_connection(LdapError({ result_code: NoSuchObject, matched_dn: "", diagnostic: "" }))
expect !Outcome.keeps_connection(Io(Closed))
expect Outcome.from_ldap(LdapError({ result_code: InvalidCredentials, matched_dn: "", diagnostic: "" })) == InvalidCredentials
expect Outcome.describe(NotPermitted, { host: "h", port: 3269 }).title == "This app may not connect to h:3269"
