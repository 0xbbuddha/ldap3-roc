app [main, native] {
	ldap3: "../../../package/main.roc",
	pf: platform "../../../../roc-native-windows/platform/main.roc",
}

import Build
import DirectoryStyle
import Outcome exposing [Problem]
import WindowsEffects
import ldap3.Filter
import ldap3.Ldap
import ldap3.Search
import pf.Engine exposing [Elem, Signal]
import pf.Win
import pf.Worker

main : Engine.Program(_)
main = Engine.program_store({}, |_| store, |_| view()).with_workers([connect.registration(), search.registration()])

## The user names the server, so the app may reach any host, but only on
## the LDAP ports. A development build may also reach the test containers
## on this machine (tests/servers), by the names it pre-fills.
native = Win.Features.use([Win.Features.workers, Win.Features.direct3d, Win.Features.tcp({ endpoints: endpoints(Build.config.kind) })])

endpoints : Build.Kind -> List([Exact(Str, U16), AnyHostOn(U16), AnyEndpoint])
endpoints = |kind| match kind {
	Release => [AnyHostOn(636), AnyHostOn(389)]
	Development => [
		AnyHostOn(636),
		AnyHostOn(389),
		Exact("localhost", 47850),
		Exact("localhost", 47851),
		Exact("localhost", 47852),
		Exact("localhost", 47853),
		Exact("127.0.0.1", 47850),
		Exact("127.0.0.1", 47851),
		Exact("127.0.0.1", 47852),
		Exact("127.0.0.1", 47853),
	]
}

# ---------------------------------------------------------------------------
# The LDAP conversation. Two worker tasks hold it: `connect` opens the
# connection and signs in, and `search` runs one search on it. The page keeps
# the connection between them, and it moves to each task and back.
# ---------------------------------------------------------------------------

## Open the connection with `Win.Tcp`, wrap it for the LDAP client, upgrade
## it with StartTLS if asked, and sign in. The answer carries the connection
## and the client's detached session, ready for `search`.
connect : Worker.Task(Outcome.ConnectRequest, Outcome.Connected, Problem)
connect = Worker.task({
	name: "ldap3-roc.example/windows/connect",
	run!: |request| {
		{ host, port, transport, bind: _ } = request
		connection = match transport {
			Ldaps => Win.Tcp.connect_tls!({ host, port, extra_roots: Build.config.extra_roots }) ? Outcome.from_connect
			StartTls | Plain => Win.Tcp.connect!({ host, port, extra_roots: Build.config.extra_roots }) ? |problem| Outcome.from_connect(widen(problem))
		}
		client = Ldap.from_connection(effects, WindowsEffects.connection(connection, { tls: transport == Ldaps }))
		secured = match transport {
			StartTls => Ldap.start_tls!(client) ? |err| starttls_problem(err)
			Ldaps | Plain => client
		}
		bound = sign_in!(secured, request.bind) ? Outcome.from_ldap
		{ ldap: asked, who } = who_am_i!(bound, request.bind)?
		{ ldap: ready, base_dn } = default_base!(asked)?
		Ok({ link: { connection, session: Ldap.detach(ready), tls: transport != Plain }, who, base_dn })
	},
})

## Attach the session to the connection it came from, run one search, and
## send both back. An LDAP result such as noSuchObject leaves the connection
## good, so it comes back too; any other failure has closed it.
search : Worker.Task(Outcome.SearchRequest, Outcome.Searched, Problem)
search = Worker.task({
	name: "ldap3-roc.example/windows/search",
	run!: |request| {
		link = request.link
		client = Ldap.attach(effects, WindowsEffects.connection(link.connection, { tls: link.tls }), link.session)
		filter = Filter.parse(if (request.filter.is_empty()) "(objectClass=*)" else request.filter) ? |_| BadFilter
		query = Search.subtree(request.base_dn, filter, []).with_size_limit(entry_limit)
		match Ldap.search_result!(client, query) {
			Ok({ ldap: after, result }) =>
				Ok({ link: { ..link, session: Ldap.detach(after) }, answer: Entries({ rows: result.entries.map(Outcome.row), referrals: result.referrals.len() }) })
			Err(err) if Outcome.keeps_connection(err) =>
				Ok({ link, answer: Declined(Outcome.from_ldap(err)) })
			Err(err) => Err(Outcome.from_ldap(err))
		}
	},
})

effects = WindowsEffects.effects(Build.config.extra_roots)

## At most this many entries come back from one search.
entry_limit = 500

sign_in! : Ldap, Outcome.Bind => Try(Ldap, Ldap.Err)
sign_in! = |ldap, bind| match bind {
	Anonymous => Ldap.bind_anonymous!(ldap)
	Simple({ dn, password }) => Ldap.bind!(ldap, dn, password)
	Ntlm({ domain, user, password }) => Ldap.bind_ntlm_spnego!(ldap, domain, user, password)
}

## Who the server says we are. A server without "Who am I?" answers an LDAP
## error, which keeps the connection; the app then names the account typed.
who_am_i! : Ldap, Outcome.Bind => Try({ ldap : Ldap, who : Str }, Problem)
who_am_i! = |ldap, bind| match Ldap.who_am_i!(ldap) {
	Ok({ ldap: next, authzid }) => Ok({ ldap: next, who: authzid.drop_prefix("dn:").drop_prefix("u:") })
	Err(WhoAmIMissingValue) => Ok({ ldap, who: typed(bind) })
	Err(err) if Outcome.keeps_connection(err) => Ok({ ldap, who: typed(bind) })
	Err(err) => Err(Outcome.from_ldap(err))
}

## The account the user typed, to name when the server will not say.
typed : Outcome.Bind -> Str
typed = |bind| match bind {
	Anonymous => ""
	Simple({ dn, password: _ }) => dn
	Ntlm({ domain, user, password: _ }) => "${domain}\\${user}"
}

## The server's default naming context, from its Root DSE, to start the
## search from.
default_base! : Ldap => Try({ ldap : Ldap, base_dn : Str }, Problem)
default_base! = |ldap| match Ldap.root_dse!(ldap) {
	Ok({ ldap: next, info }) =>
		Ok({
			ldap: next,
			base_dn: match info.default_naming_context {
				Some(dn) => dn
				None => info.naming_contexts.first() ?? ""
			},
		})
	Err(MissingRootDse) => Ok({ ldap, base_dn: "" })
	Err(err) if Outcome.keeps_connection(err) => Ok({ ldap, base_dn: "" })
	Err(err) => Err(Outcome.from_ldap(err))
}

## A refused StartTLS is the server's answer; anything else is the upgrade.
starttls_problem : Ldap.Err -> Problem
starttls_problem = |err| match err {
	LdapError({ diagnostic, result_code: _, matched_dn: _ }) => StartTlsRefused(diagnostic)
	other => Outcome.from_ldap(other)
}

widen : Win.Tcp.ConnectError -> Win.Tcp.ConnectTlsError
widen = |problem| match problem {
	NotPermitted => NotPermitted
	NameNotFound => NameNotFound
	Refused => Refused
	Unreachable => Unreachable
	TimedOut => TimedOut
	TooManyConnections(limit) => TooManyConnections(limit)
	Unavailable(code) => Unavailable(code)
	WrongContext => WrongContext
}

# ---------------------------------------------------------------------------
# The page.
# ---------------------------------------------------------------------------

## A connection the page holds, and what it was opened to.
## An empty base DN searches from `default_base`, the server's own.
Session : { link : Outcome.Link, host : Str, port : U16, transport : Outcome.Transport, who : Str, default_base : Str }

## A task asked for, or none. `serial` makes a repeat of the same request
## a new ask.
Job(input) : { serial : U64, ask : [Idle, Ask(input)] }

idle : {} -> Job(input)
idle = |{}| { serial: 0, ask: Idle }

store = Engine.store(
	Directory,
	{
		server: Engine.cell(Build.config.server),
		transport: Engine.cell("ldaps"),
		bind: Engine.cell(
			match Build.config.bind {
				Anonymous => "anonymous"
				Simple => "simple"
				Ntlm => "ntlm"
			},
		),
		user: Engine.cell(Build.config.user),
		password: Engine.cell(Build.config.password),
		base_dn: Engine.cell(Build.config.base_dn),
		filter: Engine.cell(Build.config.filter),
		scheme: Engine.cell(Win.Ui.Selection.Selected("system")),
		session: Engine.cell(Offline),
		connecting: Engine.cell(idle({})),
		searching: Engine.cell(idle({})),
		rows: Engine.cell([]),
		searched: Engine.cell(Bool.False),
		selected: Engine.cell(Win.Ui.Selection.NoSelection),
		message: Engine.cell(Quiet),
	}.Engine.Cells,
)

cells = store.cells()

Form : { server : Str, transport : Str, bind : Str, user : Str, password : Str }

## The connect request the form describes, or what to fix first.
request : Form -> Try(Outcome.ConnectRequest, Outcome.Message)
request = |form| {
	transport = transport_of(form.transport)
	{ host, port } = target(form.server, transport)?
	bind = match form.bind {
		"anonymous" => Anonymous
		"ntlm" =>
			match form.user.split_on("\\") {
				[domain, user] => Ntlm({ domain, user, password: form.password })
				_ => Ntlm({ domain: "", user: form.user, password: form.password })
			}
		_ => Simple({ dn: form.user.trim(), password: form.password })
	}
	Ok({ host, port, transport, bind })
}

transport_of : Str -> Outcome.Transport
transport_of = |key| match key {
	"starttls" => StartTls
	"plain" => Plain
	_ => Ldaps
}

## `host`, `host:port` or `[v6]:port`. Without a port, the transport's own.
target : Str, Outcome.Transport -> Try({ host : Str, port : U16 }, Outcome.Message)
target = |text, transport| {
	written = text.trim()
	standard = if (transport == Ldaps) Build.config.ldaps_port else Build.config.ldap_port
	(host, port_text) = match written.split_on("]:") {
		[v6, port] if written.starts_with("[") => (v6.drop_prefix("["), port)
		_ =>
			match written.split_on(":") {
				[name, port] => (name, port)
				_ => (written, "")
			}
	}
	if host.is_empty() {
		Err(Outcome.missing_server)
	} else if port_text.is_empty() {
		Ok({ host, port: standard })
	} else {
		match U16.from_str(port_text) {
			Ok(port) if port > 0 => Ok({ host, port })
			_ => Err(Outcome.bad_port)
		}
	}
}

view : () -> Elem(Engine.StoreRoot(_))
view = || {
	design = DirectoryStyle.{}
	session = cells.session.signal()
	connecting = cells.connecting.signal()
	searching = cells.searching.signal()
	online = session.map(|value| value != Offline)
	busy = { connecting, searching }.Signal.map(|jobs| jobs.connecting.ask != Idle or jobs.searching.ask != Idle)
	form = {
		server: cells.server.signal(),
		transport: cells.transport.signal(),
		bind: cells.bind.signal(),
		user: cells.user.signal(),
		password: cells.password.signal(),
	}.Signal.map(|value| value)
	editable = { online, busy }.Signal.map(|state| !state.online and !state.busy)
	signs_in = cells.bind.signal().map(|bind| bind != "anonymous")
	exposed = form.map(|value| value.transport == "plain" and value.bind == "simple")
	query = { session, base_dn: cells.base_dn.signal(), filter: cells.filter.signal() }.Signal.map(|value| value)
	rows = cells.rows.signal()
	chosen = { rows, selected: cells.selected.signal() }.Signal.map(
		|state| match state.selected {
			Selected(dn) => state.rows.find_first(|row| row.dn == dn) ?? empty_row
			NoSelection => empty_row
		},
	)
	content = Win.Ui.vstack(
		design.page,
		[
			Win.Ui.panel(
				design.header(),
				Win.Ui.hstack(
					design.header_row,
					[
						Win.Ui.asset_image(Engine.const(Win.asset("app-art")), { description: Decorative, width: design.art.width, height: design.art.height }),
						Win.Ui.vstack(
							design.header_text,
							[
								Win.Ui.text_with("Directory", design.title),
								Win.Ui.text_with("Search an LDAP directory with ldap3-roc.", design.subtitle),
							],
						),
						Win.Ui.spacer(),
						Win.Ui.badge(session.map(connection_badge), { tone: session.map(|value| if (value == Offline) Secondary else Positive) }),
					]
						.concat(build_badge(Build.config))
						.append(
							Win.Ui.panel(
								design.appearance_slot,
								Win.Ui.combo_box(
									{ label: "Appearance", selected: cells.scheme.signal(), on_select: Engine.handle(|choice| [cells.scheme.set(choice)]) },
									Win.Ui.options([
										{ key: "system", label: "Windows setting" },
										{ key: "light", label: "Light" },
										{ key: "dark", label: "Dark" },
									]),
								),
							),
						),
				),
			),
			message_bar(),
			Win.Ui.flex(
				1,
				Win.Ui.hstack(
					design.columns,
					[
						Win.Ui.panel(
							design.connection_card,
							Win.Ui.vstack(
								design.card_content,
								[
									Win.Ui.text_with("Connection", design.section),
									Win.Ui.text_field(
										cells.server.signal(),
										{
											label: "Server",
											placeholder: "ldap.example.com",
											enabled: editable,
											tooltip: "A name or address, with :port for a port other than the transport's own.",
											on_input: Engine.handle(|text| [cells.server.set(text)]),
										},
									),
									Win.Ui.radio_group(
										{ label: "Transport", selected: cells.transport.signal(), enabled: editable, on_select: Engine.handle(|key| [cells.transport.set(key)]) },
										Win.Ui.radios([
											{ key: "ldaps", label: "LDAPS, port ${Build.config.ldaps_port.to_str()}" },
											{ key: "starttls", label: "StartTLS, port ${Build.config.ldap_port.to_str()}" },
											{ key: "plain", label: "Plain LDAP, unencrypted, port ${Build.config.ldap_port.to_str()}" },
										]),
									),
									Win.Ui.radio_group(
										{ label: "Sign in", selected: cells.bind.signal(), enabled: editable, on_select: Engine.handle(|key| [cells.bind.set(key)]) },
										Win.Ui.radios([
											{ key: "simple", label: "Simple bind: a DN or user@domain" },
											{ key: "ntlm", label: "NTLM: DOMAIN\\user" },
											{ key: "anonymous", label: "Anonymous" },
										]),
									),
									Win.Ui.text_field(
										cells.user.signal(),
										{
											label: "User",
											placeholder: "uid=alice,ou=people,dc=example,dc=com",
											enabled: { editable, signs_in }.Signal.map(|state| state.editable and state.signs_in),
											on_input: Engine.handle(|text| [cells.user.set(text)]),
										},
									),
									Win.Ui.text_field(
										cells.password.signal(),
										{
											label: "Password",
											input_mode: Password,
											enabled: { editable, signs_in }.Signal.map(|state| state.editable and state.signs_in),
											on_input: Engine.handle(|text| [cells.password.set(text)]),
										},
									),
									Engine.when(
										exposed,
										|| Win.Ui.panel(
											design.note_panel,
											Win.Ui.hstack(
												design.message_row,
												[
													Win.Ui.icon({ glyph: Engine.const(Warning), size: design.message_glyph, tone: Engine.const(Warning) }),
													Win.Ui.flex(
														1,
														Win.Ui.vstack(
															design.message_text,
															[
																Win.Ui.status_text("The password travels unencrypted", { text: design.message_title }),
																Win.Ui.text_with("Plain LDAP sends a simple bind's password as written, readable by anyone on the network path. Choose LDAPS or StartTLS.", design.message_detail),
															],
														),
													),
												],
											),
										),
										|| Win.Ui.vstack({}, []),
									),
									Win.Ui.hstack(
										design.actions,
										[
											Win.Ui.button(
												"Connect",
												{
													emphasis: Accent,
													enabled: editable,
													on_press: Engine.handle_by(
														form,
														|value, _| match request(value) {
															Ok(asked) => [cells.connecting.update(|job| { serial: job.serial + 1, ask: Ask(asked) }), cells.message.set(Quiet)]
															Err(problem) => [cells.message.set(Show(problem))]
														},
													),
												},
											),
											Win.Ui.button(
												"Disconnect",
												{
													enabled: { online, connecting }.Signal.map(|state| state.online and state.connecting.ask == Idle),
													on_press: Engine.handle(
														|_| [
															cells.searching.update(|job| { ..job, ask: Idle }),
															cells.session.set(Offline),
															cells.rows.set([]),
															cells.searched.set(Bool.False),
															cells.selected.set(NoSelection),
															cells.message.set(Show(Outcome.disconnected)),
														],
													),
												},
											),
										],
									),
									Engine.when(
										connecting.map(|job| job.ask != Idle),
										|| Win.Ui.progress_bar(Engine.const(Indeterminate), { label: "Connecting" }),
										|| Win.Ui.vstack({}, []),
									),
								],
							),
						),
						Win.Ui.panel(
							design.search_card,
							Win.Ui.vstack(
								design.card_content,
								[
									Win.Ui.text_with("Search", design.section),
									Win.Ui.hstack(
										design.query_row,
										[
											Win.Ui.flex(
												1,
												Win.Ui.text_field(
													cells.base_dn.signal(),
													{
														label: "Base DN",
														placeholder: "Empty for the server's default",
														enabled: online,
														on_input: Engine.handle(|text| [cells.base_dn.set(text)]),
													},
												),
											),
											Win.Ui.flex(
												1,
												Win.Ui.text_field(
													cells.filter.signal(),
													{
														label: "Filter",
														placeholder: "(objectClass=*)",
														enabled: online,
														feedback: cells.filter.signal().map(filter_feedback),
														on_input: Engine.handle(|text| [cells.filter.set(text)]),
													},
												),
											),
											Win.Ui.button(
												"Search",
												{
													emphasis: Accent,
													enter_action: WindowDefault,
													enabled: { online, busy }.Signal.map(|state| state.online and !state.busy),
													on_press: Engine.handle_by(
														query,
														|value, _| match value.session {
															Online(held) => [
																cells.searching.update(|job| { serial: job.serial + 1, ask: Ask({ link: held.link, base_dn: if (value.base_dn.trim().is_empty()) held.default_base else value.base_dn.trim(), filter: value.filter.trim() }) }),
																cells.message.set(Quiet),
															]
															Offline => []
														},
													),
												},
											),
											Win.Ui.button(
												"Cancel",
												{
													enabled: searching.map(|job| job.ask != Idle),
													on_press: Engine.handle_by(
														session,
														|value, _| [
															cells.searching.update(|job| { ..job, ask: Idle }),
															cells.session.set(Offline),
															cells.message.set(Show(Outcome.describe(Cancelled, where_to(value)))),
														],
													),
												},
											),
										],
									),
									Engine.when(
										searching.map(|job| job.ask != Idle),
										|| Win.Ui.progress_bar(Engine.const(Indeterminate), { label: "Searching" }),
										|| Win.Ui.vstack({}, []),
									),
									Win.Ui.flex(1, results(design, rows, chosen)),
								],
							),
						),
					],
				),
			),
			Engine.watch_latest(
				connecting,
				|job| match job.ask {
					Ask(asked) => [connect.ask(asked)]
					Idle => []
				},
				Engine.react(
					|job, result| {
						done = cells.connecting.update(|current| { ..current, ask: Idle })
						match (job.ask, result) {
							(Ask(asked), Ok(opened)) => [
								done,
								cells.session.set(Online({ link: opened.link, host: asked.host, port: asked.port, transport: asked.transport, who: opened.who, default_base: opened.base_dn })),
								cells.password.set(""),
								cells.base_dn.update(|current| if (current.trim().is_empty()) opened.base_dn else current),
								cells.message.set(Show(Outcome.connected({ host: asked.host, port: asked.port, transport: asked.transport, who: opened.who }))),
							]
							(Ask(asked), Err(error)) => [done, cells.message.set(Show(Outcome.describe(Outcome.from_worker(error), { host: asked.host, port: asked.port })))]
							(Idle, _) => [done]
						}
					},
				),
			),
			Engine.watch_latest(
				{ searching, session }.Signal.map(|value| value),
				|state| match state.searching.ask {
					Ask(asked) => [search.ask(asked)]
					Idle => []
				},
				Engine.react(
					|state, result| {
						done = cells.searching.update(|current| { ..current, ask: Idle })
						place = where_to(state.session)
						keep = |link| cells.session.update(
							|held| match held {
								Online(open) => Online({ ..open, link })
								Offline => Offline
							},
						)
						match result {
							Ok({ link, answer: Entries({ rows: found, referrals }) }) => [
								done,
								keep(link),
								cells.rows.set(found),
								cells.searched.set(Bool.True),
								cells.selected.set(found.first().map_ok(|first| Selected(first.dn)) ?? NoSelection),
								cells.message.set(Show(Outcome.found(found.len(), referrals))),
							]
							Ok({ link, answer: Declined(problem) }) => [
								done,
								keep(link),
								cells.rows.set([]),
								cells.searched.set(Bool.True),
								cells.selected.set(NoSelection),
								cells.message.set(Show(Outcome.describe(problem, place))),
							]
							Err(error) => [
								done,
								cells.session.set(Offline),
								cells.rows.set([]),
								cells.searched.set(Bool.False),
								cells.selected.set(NoSelection),
								cells.message.set(Show(Outcome.closed(Outcome.describe(Outcome.from_worker(error), place)))),
							]
						}
					},
				),
			),
		],
	)
	Win.Ui.window(
		{
			appearance: cells.scheme.signal().map(|choice| DirectoryStyle.appearance(scheme_of(choice))),
			title: session.map(|value| Title(window_title(value))),
			startup: { size: Size(design.window_size) },
			status_bar: StatusBar({
				text: session.map(connection_status),
				trailing: [{ text: { rows, searched: cells.searched.signal() }.Signal.map(|state| if (state.searched) Outcome.found(state.rows.len(), 0).title else ""), width: design.status_width }],
			}),
		},
		content,
	)
}

## A development build says so beside the title.
build_badge : Build.Config -> List(Elem(_))
build_badge = |config| if (config.kind == Development) [Win.Ui.badge(Engine.const(config.label), { tone: Engine.const(Warning) })] else []

## The latest outcome, until the user dismisses it or starts another step.
message_bar : () -> Elem(Engine.StoreRoot(_))
message_bar = || {
	design = DirectoryStyle.{}
	message = cells.message.signal()
	shown = message.map(
		|value| match value {
			Show(said) => said
			Quiet => { severity: Informational, title: "", detail: "" }
		},
	)
	Engine.when(
		message.map(|value| value != Quiet),
		|| Win.Ui.panel(
			design.message_panel,
			Win.Ui.hstack(
				design.message_row,
				[
					Win.Ui.icon({ glyph: shown.map(|said| DirectoryStyle.glyph(said.severity)), size: design.message_glyph, tone: shown.map(|said| DirectoryStyle.tone(said.severity)) }),
					Win.Ui.flex(
						1,
						Win.Ui.vstack(
							design.message_text,
							[
								Win.Ui.status_text(shown.map(|said| said.title), { text: design.message_title }),
								Win.Ui.text_with(shown.map(|said| said.detail), design.message_detail),
							],
						),
					),
					Win.Ui.button("Dismiss", { emphasis: Subtle, icon: Engine.const(IconGlyph(Close)), on_press: Engine.handle(|_| [cells.message.set(Quiet)]) }),
				],
			),
		),
		|| Win.Ui.vstack({}, []),
	)
}

## The entries and the selected entry's attributes, or why there are none.
results : DirectoryStyle, Signal(Engine.StoreRoot(_), List(Outcome.Row)), Signal(Engine.StoreRoot(_), Outcome.Row) -> Elem(Engine.StoreRoot(_))
results = |design, rows, chosen| Engine.when(
	rows.map(|found| !found.is_empty()),
	|| Win.Ui.split_pane(
		design.results,
		Win.Ui.vstack(
			design.pane,
			[
				Win.Ui.list_view(
					{
						label: "Entries",
						visible_rows: design.entry_rows,
						height: Fill,
						columns: [{ key: "name", heading: "Name", width: Weighted(3) }, { key: "kind", heading: "Class", width: Weighted(2) }],
						selected: cells.selected.signal(),
						on_select: Engine.handle(|selection| [cells.selected.set(selection)]),
					},
					[
						Engine.each(
							rows,
							|row| row.dn,
							|line| {
								row = line.item()
								Win.Ui.list_row(
									{ key: row.map(|entry| entry.dn) },
									[
										Win.Ui.list_cell(row.map(|entry| entry.name), { column: "name" }),
										Win.Ui.list_cell(row.map(|entry| entry.kind), { column: "kind", tone: Engine.const(Secondary) }),
									],
								)
							},
						),
					],
				),
			],
		),
		Win.Ui.vstack(
			design.pane,
			[
				Win.Ui.text_with(chosen.map(|row| if (row.dn.is_empty()) "No entry selected" else row.dn), { ..design.pane_heading, overflow: EllipsizeEnd }),
				Win.Ui.list_view(
					{
						label: "Attributes",
						visible_rows: design.entry_rows,
						height: Fill,
						columns: [{ key: "attribute", heading: "Attribute", width: Weighted(2) }, { key: "value", heading: "Value", width: Weighted(3) }],
						selected: Engine.const(NoSelection),
						on_select: Engine.handle(|_| []),
					},
					[
						Engine.each(
							chosen.map(attribute_lines),
							|line| line.key,
							|line| {
								item = line.item()
								Win.Ui.list_row(
									{ key: item.map(|value| value.key) },
									[
										Win.Ui.list_cell(item.map(|value| value.name), { column: "attribute", tone: Engine.const(Secondary) }),
										Win.Ui.list_cell(item.map(|value| value.value), { column: "value" }),
									],
								)
							},
						),
					],
				),
			],
		),
	),
	|| Win.Ui.panel(
		design.empty_panel,
		Win.Ui.vstack(
			design.empty_content,
			[
				Win.Ui.icon({ glyph: Engine.const(Search), size: design.empty_glyph, tone: Engine.const(Secondary) }),
				Win.Ui.text_with({ session: cells.session.signal(), searched: cells.searched.signal() }.Signal.map(empty_title), design.empty_title),
				Win.Ui.text_with({ session: cells.session.signal(), searched: cells.searched.signal() }.Signal.map(empty_detail), design.empty_detail),
			],
		),
	),
)

empty_row : Outcome.Row
empty_row = { dn: "", name: "", kind: "", attributes: [] }

## One line per value; the attribute's name heads its first line.
attribute_lines : Outcome.Row -> List({ key : Str, name : Str, value : Str })
attribute_lines = |row| row.attributes.fold(
	[],
	|lines, attribute| attribute.values.fold(
		{ lines, first: Bool.True },
		|state, value| {
			lines: state.lines.append({ key: "${lines.len().to_str()}/${state.lines.len().to_str()}", name: if (state.first) attribute.name else "", value }),
			first: Bool.False,
		},
	).lines,
)

empty_title = |state| match (state.session, state.searched) {
	(Offline, _) => "Not connected"
	(Online(_), Bool.False) => "Ready to search"
	(Online(_), Bool.True) => "No entries match"
}

empty_detail = |state| match (state.session, state.searched) {
	(Offline, _) => "Connect to a server to search its directory."
	(Online(_), Bool.False) => "Enter a base DN and a filter, then choose Search."
	(Online(_), Bool.True) => "Try a broader filter, or another base DN."
}

filter_feedback : Str -> Win.Ui.Feedback
filter_feedback = |text|
	if text.trim().is_empty() {
		Clear
	} else {
		match Filter.parse(text.trim()) {
			Ok(_) => Clear
			Err(_) => Invalid("Not an LDAP filter, such as (objectClass=person)")
		}
	}

where_to = |value| match value {
	Online(held) => { host: held.host, port: held.port }
	Offline => { host: "the server", port: 0 }
}

connection_badge = |value| match value {
	Online(_) => "Connected"
	Offline => "Not connected"
}

connection_status = |value| match value {
	Online(held) => {
		over = match held.transport {
			Ldaps => "LDAPS"
			StartTls => "StartTLS"
			Plain => "plain LDAP, not encrypted"
		}
		who = if (held.who.is_empty()) "anonymous" else held.who
		"${held.host}:${held.port.to_str()} over ${over}, as ${who}"
	}
	Offline => "Not connected"
}

window_title = |value| match value {
	Online(held) => "Directory: ${held.host}"
	Offline => "Directory"
}

scheme_of = |choice| match choice {
	Selected("light") => Light
	Selected("dark") => Dark
	_ => FollowSystem
}

expect Engine.mounts(main) > 0
expect target("ldap.example.com", Ldaps) == Ok({ host: "ldap.example.com", port: Build.config.ldaps_port })
expect target("ldap.example.com:3269", Ldaps) == Ok({ host: "ldap.example.com", port: 3269 })
expect target("[::1]:636", Plain) == Ok({ host: "::1", port: 636 })
expect target("h:0", Plain).is_err()
expect attribute_lines({ dn: "d", name: "", kind: "", attributes: [{ name: "cn", values: ["a", "b"] }] }).map(|line| line.name) == ["cn", ""]
