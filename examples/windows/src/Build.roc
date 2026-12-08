import "../config/selected/build.txt" as build_text : Str
import "../config/selected/extra-roots.pem" as extra_roots_pem : List(U8)

## The values this build was made with. Before Roc runs, the platform's
## launcher copies one variant folder from config/ to config/selected/:
## config/release/ unless you pass --config, and config/dev/ for a `dev`
## session. Only this module reads those files; the rest of the app sees
## typed values, parsed at compile time, so a bad file fails the build.
Build := [].{
	Kind : [Release, Development]

	Config : {
		kind : Kind,

		## Shown beside the title in a development build.
		label : Str,

		## What the form starts with. A release build starts empty.
		server : Str,
		ldaps_port : U16,
		ldap_port : U16,
		bind : [Anonymous, Simple, Ntlm],
		user : Str,
		password : Str,
		base_dn : Str,
		filter : Str,

		## Certificates trusted for TLS beside the Windows store, for every
		## connection this build opens. They add trust; they remove no check.
		extra_roots : [None, Pem(List(U8))],
	}

	config : Config
	config = checked(parse(build_text, extra_roots_pem))

	parse : Str, List(U8) -> Config
	parse = |text, pem| {
		values = fields(text, ["kind", "label", "server", "ldaps_port", "ldap_port", "bind", "user", "password", "base_dn", "filter"])
		{
			kind: match value(values, "kind") {
				"release" => Release
				"development" => Development
				_ => crash "build.txt: kind must be release or development"
			},
			label: value(values, "label"),
			server: value(values, "server"),
			ldaps_port: port(values, "ldaps_port"),
			ldap_port: port(values, "ldap_port"),
			bind: match value(values, "bind") {
				"anonymous" => Anonymous
				"simple" => Simple
				"ntlm" => Ntlm
				_ => crash "build.txt: bind must be anonymous, simple or ntlm"
			},
			user: value(values, "user"),
			password: value(values, "password"),
			base_dn: value(values, "base_dn"),
			filter: value(values, "filter"),
			extra_roots: roots(pem),
		}
	}

	## A shipping build names no server and carries no account. The check
	## runs at compile time with the rest of `config`, so it fails the build.
	checked : Config -> Config
	checked = |candidate|
		if candidate.kind == Release and !(candidate.server.is_empty() and candidate.user.is_empty() and candidate.password.is_empty()) {
			crash "build.txt: a release build must not pre-fill a server or an account"
		} else if candidate.kind == Development and candidate.extra_roots == None {
			crash "extra-roots.pem: a dev build needs the test containers' CA; copy tests/servers/certs/ca.crt to config/dev/extra-roots.pem"
		} else {
			candidate
		}

	## An empty file trusts nothing extra. Anything else must be PEM
	## certificates, and never a private key.
	roots : List(U8) -> [None, Pem(List(U8))]
	roots = |pem| {
		text = Str.from_utf8(pem) ?? crash "extra-roots.pem: not UTF-8 text"
		if text.trim().is_empty() {
			None
		} else if text.contains("PRIVATE KEY") {
			crash "extra-roots.pem: holds a private key; trust needs only the CA certificate"
		} else if !text.contains("-----BEGIN CERTIFICATE-----") {
			crash "extra-roots.pem: expected PEM certificates; copy tests/servers/certs/ca.crt here"
		} else {
			Pem(pem)
		}
	}

	port : List((Str, Str)), Str -> U16
	port = |found, key| match U16.from_str(value(found, key)) {
		Ok(number) if number > 0 => number
		_ => crash "build.txt: ${key} must be a port from 1 to 65535"
	}

	## `key = value` lines. Blank lines and lines starting with `#` are
	## skipped. Each of `keys` must appear exactly once, and nothing else.
	fields : Str, List(Str) -> List((Str, Str))
	fields = |text, keys| {
		var $found = []
		for line in text.split_on("\n") {
			trimmed = line.trim()
			if !trimmed.is_empty() and !trimmed.starts_with("#") {
				parts = trimmed.split_on("=")
				key = (parts.first() ?? "").trim()
				if parts.len() < 2 or !keys.contains(key) {
					crash "build.txt: expected one of ${Str.join_with(keys, ", ")} as key = value, found ${trimmed}"
				}
				if $found.any(|(seen, _)| seen == key) {
					crash "build.txt: ${key} is set twice"
				}
				$found = $found.append((key, Str.join_with(parts.drop_first(1), "=").trim()))
			}
		}
		for key in keys {
			if !$found.any(|(seen, _)| seen == key) {
				crash "build.txt: ${key} is missing"
			}
		}
		$found
	}

	value : List((Str, Str)), Str -> Str
	value = |found, key| found.find_first(|(seen, _)| seen == key).map_ok(|(_, text)| text) ?? ""
}

expect Build.parse("kind = release\nlabel =\nserver =\nldaps_port = 636\nldap_port = 389\nbind = simple\nuser =\npassword =\nbase_dn =\nfilter =", []).extra_roots == None
expect Build.parse("kind = development\nlabel = Dev\nserver = localhost\nldaps_port = 47851\nldap_port = 47850\nbind = ntlm\nuser = u\npassword = p\nbase_dn = dc=a,dc=b\nfilter = (cn=*)", "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n".to_utf8()).base_dn == "dc=a,dc=b"
