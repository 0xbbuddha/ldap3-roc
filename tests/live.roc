## Live tests against the test directory servers in tests/servers.
##
##   tests/servers/start.sh          # once: build and start both containers
##   roc tests/live.roc              # both servers
##   roc tests/live.roc openldap     # one server
##   roc tests/live.roc samba
##
## OpenLDAP listens on 127.0.0.1:47850 and Samba on 127.0.0.1:47852. Every
## account and password here is a test value seeded in tests/servers.
##
## Not exercised here:
## - StartTLS, because basic-cli 0.29.0 cannot upgrade an open socket
##   (a case only checks that the adapter answers Unsupported).
## - NTLM over Sicily (`bind_ntlm!`, `bind_ntlm_hash!`): Samba does not
##   implement Microsoft's Sicily bind and answers with a protocol error. The
##   same NTLMv2 messages are exercised through GSS-SPNEGO.
## - Anything only Windows does: Samba is not Active Directory on Windows
##   (channel binding, signing policy, Kerberos, the full AD schema).
app [main!] {
	ldap3: "../package/main.roc",
	net: "../adapters/basic-cli/main.roc",
	pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.29.0/9WyaGWRAjfxQYBS6Q1BkXR3F1mauDvLUzQDaQmLVAWWC.tar.zst",
}

import pf.OsStr
import pf.Path
import pf.Stdout
import pf.Tls
import ldap3.Change
import ldap3.Dn
import ldap3.Entry
import ldap3.Filter
import ldap3.Ldap
import ldap3.Net
import ldap3.Ntlm
import ldap3.Search
import ldap3.Server
import net.BasicCliNet

main! : List(OsStr) => Try({}, _)
main! = |args| {
	only =
		match List.first(args) {
			Ok(os) => OsStr.to_str_try(os) ?? ""
			Err(_) => ""
		}
	selected = List.keep_if(cases, |case| only == "" or case.server == only)
	var $failed = 0
	for case in selected {
		match (case.run!)() {
			Ok({}) => {
				Stdout.line!("ok   [${case.server}] ${case.name}")?
			}
			Err(msg) => {
				Stdout.line!("FAIL [${case.server}] ${case.name}: ${msg}")?
				$failed = $failed + 1
			}
		}
	}
	failed = $failed
	Stdout.line!("${U64.to_str(List.len(selected) - failed)} passed, ${U64.to_str(failed)} failed")?
	if failed == 0 {
		Ok({})
	} else {
		Err(Exit(1))
	}
}

Case : { server : Str, name : Str, run! : () => Try({}, Str) }

cases : List(Case)
cases = [
	{ server: "openldap", name: "anonymous bind and the root DSE", run!: ol_root_dse! },
	{ server: "openldap", name: "simple bind and Who Am I?", run!: ol_simple_bind! },
	{ server: "openldap", name: "a failed bind is invalidCredentials and keeps the connection", run!: ol_failed_bind! },
	{ server: "openldap", name: "search with paging", run!: ol_paging! },
	{ server: "openldap", name: "add, compare, modify, rename, delete", run!: ol_write_cycle! },
	{ server: "openldap", name: "detach and attach round trip", run!: ol_detach_attach! },
	{ server: "openldap", name: "an anonymous referral chase", run!: ol_referral_chase! },
	{ server: "openldap", name: "credentials are not forwarded to an unapproved referral", run!: ol_referral_refused! },
	{ server: "openldap", name: "LDAPS with the throwaway test CA", run!: ol_ldaps! },
	{ server: "openldap", name: "StartTLS answers Unsupported on basic-cli", run!: ol_start_tls_unsupported! },
	{ server: "samba", name: "simple bind with a UPN", run!: smb_simple_bind! },
	{ server: "samba", name: "LDAPS with the throwaway test CA", run!: smb_ldaps! },
	{ server: "samba", name: "NTLMv2 bind through SASL GSS-SPNEGO", run!: smb_spnego! },
	{ server: "samba", name: "GSS-SPNEGO NTLMv2 with the NT hash (pass-the-hash)", run!: smb_spnego_hash! },
	{ server: "samba", name: "a failed NTLM bind is an LDAP error", run!: smb_ntlm_wrong! },
	{ server: "samba", name: "Active Directory helpers", run!: smb_ad_helpers! },
]

# --- OpenLDAP ---

ol_base = "dc=example,dc=test"

alice_dn = "uid=alice,ou=people,dc=example,dc=test"

admin_dn = "cn=admin,dc=example,dc=test"

openldap : Server
openldap = Server.ldap("127.0.0.1").with_port(47850).with_timeouts(5, 10)

ol_root_dse! : () => Try({}, Str)
ol_root_dse! = || {
	ldap = connect!(openldap)?
	bound = Ldap.bind_anonymous!(ldap) ? |e| fail("bind", e)
	{ ldap: after, info } = Ldap.root_dse!(bound) ? |e| fail("root_dse", e)
	check(List.contains(info.naming_contexts, ol_base), "namingContexts were ${Str.join_with(info.naming_contexts, "; ")}")?
	Ldap.unbind!(after).map_err(|e| fail("unbind", e))
}

ol_simple_bind! : () => Try({}, Str)
ol_simple_bind! = || {
	ldap = connect!(openldap)?
	bound = Ldap.bind!(ldap, alice_dn, "alice-password") ? |e| fail("bind", e)
	{ ldap: after, authzid } = Ldap.who_am_i!(bound) ? |e| fail("who_am_i", e)
	check(authzid == "dn:${alice_dn}", "authzid was ${authzid}")?
	Ldap.unbind!(after).map_err(|e| fail("unbind", e))
}

ol_failed_bind! : () => Try({}, Str)
ol_failed_bind! = || {
	ldap = connect!(openldap)?
	match Ldap.bind!(ldap, alice_dn, "wrong-password") {
		Err(LdapError({ result_code: InvalidCredentials, matched_dn: _, diagnostic: _ })) => {}
		Err(e) => return Err(fail("bad bind", e))
		Ok(_) => return Err("bind with a wrong password succeeded")
	}
	# A completed LDAP result leaves the connection open and usable.
	bound = Ldap.bind!(ldap, alice_dn, "alice-password") ? |e| fail("bind after failure", e)
	Ldap.unbind!(bound).map_err(|e| fail("unbind", e))
}

ol_paging! : () => Try({}, Str)
ol_paging! = || {
	ldap = connect!(openldap)?
	bound = Ldap.bind_anonymous!(ldap) ? |e| fail("bind", e)
	base_dn = "ou=items,${ol_base}"
	filter = Filter.eq("objectClass", "device")
	{ ldap: after_page, entries: first, cookie } =
		Ldap.search_page!(bound, { base_dn, scope: SingleLevel, filter, attributes: ["cn"], page_size: 10, cookie: [] })
			? |e| fail("first page", e)
	check(List.len(first) == 10, "first page held ${U64.to_str(List.len(first))}")?
	check(!List.is_empty(cookie), "no cookie after the first page")?
	{ ldap: after_all, entries: all } =
		Ldap.search_paged_all!(after_page, { base_dn, scope: SingleLevel, filter, attributes: ["cn"], page_size: 10 })
			? |e| fail("all pages", e)
	check(List.len(all) == 25, "all pages held ${U64.to_str(List.len(all))}")?
	Ldap.unbind!(after_all).map_err(|e| fail("unbind", e))
}

ol_write_cycle! : () => Try({}, Str)
ol_write_cycle! = || {
	ldap = connect!(openldap)?
	bound = Ldap.bind!(ldap, alice_dn, "alice-password") ? |e| fail("bind", e)
	dn = "cn=widget,ou=scratch,${ol_base}"
	renamed = "cn=gadget,ou=scratch,${ol_base}"
	# Leftovers from an interrupted run.
	clean = delete_if_present!(delete_if_present!(bound, dn)?, renamed)?
	added =
		Ldap.add!(
			clean,
			dn,
			[
				{ type: "objectClass", values: [Str.to_utf8("device")] },
				{ type: "cn", values: [Str.to_utf8("widget")] },
				{ type: "description", values: [Str.to_utf8("first")] },
			],
		)
			? |e| fail("add", e)
	{ ldap: after_true, matched: is_first } = Ldap.compare_bool!(added, dn, "description", "first") ? |e| fail("compare", e)
	check(is_first, "compare true answered false")?
	after_false =
		match Ldap.compare!(after_true, dn, "description", "second") {
			Err(CompareFalse) => after_true
			Err(e) => return Err(fail("compare false", e))
			Ok(_) => return Err("compare false answered true")
		}
	modified = Ldap.modify!(after_false, dn, [Change.replace("description", ["second"])]) ? |e| fail("modify", e)
	{ ldap: after_get, entry } = Ldap.get!(modified, dn, ["description"]) ? |e| fail("get", e)
	match entry {
		Some(e) => check(Entry.get(e, "description") == Some("second"), "description not replaced")?
		None => return Err("added entry not found")
	}
	moved = Ldap.rename!(after_get, dn, "cn=gadget", True, None) ? |e| fail("rename", e)
	{ ldap: after_exists, exists } = Ldap.exists!(moved, renamed) ? |e| fail("exists", e)
	check(exists, "renamed entry not found")?
	deleted = Ldap.delete!(after_exists, renamed) ? |e| fail("delete", e)
	{ ldap: done, exists: still } = Ldap.exists!(deleted, renamed) ? |e| fail("exists after delete", e)
	check(!still, "deleted entry still there")?
	Ldap.unbind!(done).map_err(|e| fail("unbind", e))
}

ol_detach_attach! : () => Try({}, Str)
ol_detach_attach! = || {
	conn = BasicCliNet.connect!(Server.endpoint(openldap)) ? |e| "connect: ${Net.connect_err_to_str(e)}"
	bound = Ldap.bind!(Ldap.from_connection(BasicCliNet.effects, conn), alice_dn, "alice-password") ? |e| fail("bind", e)
	detached = Ldap.detach(bound)
	again = Ldap.attach(BasicCliNet.effects, conn, detached)
	{ ldap: after, authzid } = Ldap.who_am_i!(again) ? |e| fail("who_am_i after attach", e)
	check(authzid == "dn:${alice_dn}", "authzid after attach was ${authzid}")?
	Ldap.unbind!(after).map_err(|e| fail("unbind", e))
}

ol_referral_chase! : () => Try({}, Str)
ol_referral_chase! = || {
	ldap = connect!(openldap)?
	bound = Ldap.bind_anonymous!(ldap) ? |e| fail("bind", e)
	req = Search.subtree(ol_base, Filter.eq("uid", "alice"), ["uid"])
	{ ldap: after, entries } = Ldap.search_chase!(bound, req, Ldap.default_referrals) ? |e| fail("search_chase", e)
	# Alice once directly, and once more through ou=elsewhere's referral.
	check(List.map(entries, |e| e.dn) == [alice_dn, alice_dn], "entries were ${Str.join_with(List.map(entries, |e| e.dn), "; ")}")?
	Ldap.unbind!(after).map_err(|e| fail("unbind", e))
}

ol_referral_refused! : () => Try({}, Str)
ol_referral_refused! = || {
	ldap = connect!(openldap)?
	bound = Ldap.bind!(ldap, alice_dn, "alice-password") ? |e| fail("bind", e)
	req = Search.subtree(ol_base, Filter.eq("uid", "alice"), ["uid"])
	policy = { ..Ldap.default_referrals, bind: Simple({ dn: alice_dn, password: "alice-password" }) }
	# Unapproved hop: keep local hits, do not forward credentials.
	{ ldap: after, entries } = Ldap.search_chase!(bound, req, policy) ? |e| fail("search_chase", e)
	check(List.map(entries, |e| e.dn) == [alice_dn], "expected only the local hit, got ${Str.join_with(List.map(entries, |e| e.dn), "; ")}")?
	Ldap.unbind!(after).map_err(|e| fail("unbind", e))
}

ol_ldaps! : () => Try({}, Str)
ol_ldaps! = || {
	effects = test_tls_effects!()?
	ldap = Ldap.connect!(effects, Server.ldaps("127.0.0.1").with_port(47851).with_timeouts(5, 10)) ? |e| fail("ldaps connect", e)
	bound = Ldap.bind!(ldap, alice_dn, "alice-password") ? |e| fail("ldaps bind", e)
	{ ldap: after, authzid } = Ldap.who_am_i!(bound) ? |e| fail("who_am_i", e)
	check(authzid == "dn:${alice_dn}", "authzid was ${authzid}")?
	Ldap.unbind!(after).map_err(|e| fail("unbind", e))
}

ol_start_tls_unsupported! : () => Try({}, Str)
ol_start_tls_unsupported! = || {
	ldap = connect!(openldap)?
	match Ldap.start_tls!(ldap) {
		Err(StartTls(Unsupported)) => Ok({})
		Err(e) => Err(fail("start_tls", e))
		Ok(_) => Err("basic-cli started TLS")
	}
}

# --- Samba AD ---

smb_ldaps! : () => Try({}, Str)
smb_ldaps! = || {
	effects = test_tls_effects!()?
	ldap = Ldap.connect!(effects, Server.ldaps("127.0.0.1").with_port(47853).with_timeouts(5, 10)) ? |e| fail("ldaps connect", e)
	bound = Ldap.bind!(ldap, "alice@example.test", "Alice-Passw0rd!") ? |e| fail("ldaps bind", e)
	{ ldap: after, authzid } = Ldap.who_am_i!(bound) ? |e| fail("who_am_i", e)
	check(Str.contains(authzid, "alice") or Str.contains(authzid, "Alice"), "authzid was ${authzid}")?
	Ldap.unbind!(after).map_err(|e| fail("unbind", e))
}

ad_base = Dn.from_domain("example.test")

samba : Server
samba = Server.ldap("127.0.0.1").with_port(47852).with_timeouts(5, 10)

smb_simple_bind! : () => Try({}, Str)
smb_simple_bind! = || {
	ldap = connect!(samba)?
	bound = Ldap.bind_upn!(ldap, "alice", "example.test", "Alice-Passw0rd!") ? |e| fail("bind", e)
	{ ldap: after, authzid } = Ldap.who_am_i!(bound) ? |e| fail("who_am_i", e)
	check(Str.contains(Str.with_ascii_lowercased(authzid), "alice"), "authzid was ${authzid}")?
	Ldap.unbind!(after).map_err(|e| fail("unbind", e))
}

smb_spnego! : () => Try({}, Str)
smb_spnego! = || ntlm_case!(|ldap| Ldap.bind_ntlm_spnego!(ldap, "EXAMPLE", "alice", "Alice-Passw0rd!"))

smb_spnego_hash! : () => Try({}, Str)
smb_spnego_hash! = || ntlm_case!(|ldap| Ldap.bind_ntlm_spnego_hash!(ldap, "EXAMPLE", "alice", Ntlm.nt_hash_hex("Alice-Passw0rd!")))

## Bind with `bind!`, then check the server says we are EXAMPLE\alice.
ntlm_case! : (Ldap => Try(Ldap, Ldap.Err)) => Try({}, Str)
ntlm_case! = |bind!| {
	ldap = connect!(samba)?
	bound = bind!(ldap) ? |e| fail("bind", e)
	{ ldap: after, authzid } = Ldap.who_am_i!(bound) ? |e| fail("who_am_i", e)
	check(Str.with_ascii_lowercased(authzid) == "u:example\\alice", "authzid was ${authzid}")?
	Ldap.unbind!(after).map_err(|e| fail("unbind", e))
}

smb_ntlm_wrong! : () => Try({}, Str)
smb_ntlm_wrong! = || {
	ldap = connect!(samba)?
	match Ldap.bind_ntlm_spnego!(ldap, "EXAMPLE", "alice", "not-the-password") {
		Err(LdapError({ result_code: InvalidCredentials, matched_dn: _, diagnostic: _ })) => Ok({})
		Err(e) => Err(fail("bind", e))
		Ok(_) => Err("NTLM bind with a wrong password succeeded")
	}
}

smb_ad_helpers! : () => Try({}, Str)
smb_ad_helpers! = || {
	ldap = connect!(samba)?
	bound = Ldap.bind_ntlm_spnego!(ldap, "EXAMPLE", "alice", "Alice-Passw0rd!") ? |e| fail("bind", e)
	{ ldap: after_dse, info } = Ldap.root_dse!(bound) ? |e| fail("root_dse", e)
	check(info.default_naming_context == Some(ad_base), "defaultNamingContext was not ${ad_base}")?
	{ ldap: after_user, entry: user } = Ldap.find_user!(after_dse, ad_base, "alice", []) ? |e| fail("find_user", e)
	check(Entry.get(user, "sAMAccountName") == Some("alice"), "find_user found someone else")?
	{ ldap: after_group, entry: group } = Ldap.find_group!(after_user, ad_base, "staff", []) ? |e| fail("find_group", e)
	{ ldap: after_members, members } = Ldap.group_members!(after_group, group.dn) ? |e| fail("group_members", e)
	check(List.len(members) == 2, "staff had ${U64.to_str(List.len(members))} members")?
	{ ldap: after_groups, groups } = Ldap.user_groups!(after_members, user.dn) ? |e| fail("user_groups", e)
	check(List.contains(groups, group.dn), "alice's memberOf lacks staff")?
	{ ldap: after_nested, entries: nested } = Ldap.user_groups_nested!(after_groups, ad_base, user.dn, []) ? |e| fail("user_groups_nested", e)
	check(List.any(nested, |g| g.dn == group.dn), "nested groups lack staff")?
	{ ldap: done, entries: admins } = Ldap.find_admin_users!(after_nested, ad_base, []) ? |e| fail("find_admin_users", e)
	check(!List.is_empty(admins), "no adminCount=1 users")?
	Ldap.unbind!(done).map_err(|e| fail("unbind", e))
}

# --- helpers ---

connect! : Server => Try(Ldap, Str)
connect! = |server| Ldap.connect!(BasicCliNet.effects, server).map_err(|e| fail("connect", e))

## Trust the throwaway CA written by tests/servers/make-certs.sh.
test_tls_effects! : () => Try(Net.Effects, Str)
test_tls_effects! = || {
	pem = Path.read_bytes!(Path.utf8("tests/servers/certs/ca.crt")) ? |_| "missing tests/servers/certs/ca.crt (run tests/servers/start.sh)"
	Ok(BasicCliNet.with_trust(AddPem(pem)))
}

delete_if_present! : Ldap, Str => Try(Ldap, Str)
delete_if_present! = |ldap, dn| {
	match Ldap.delete!(ldap, dn) {
		Ok(next) => Ok(next)
		Err(LdapError({ result_code: NoSuchObject, matched_dn: _, diagnostic: _ })) => Ok(ldap)
		Err(e) => Err(fail("cleanup delete", e))
	}
}

fail : Str, Ldap.Err -> Str
fail = |what, e| "${what}: ${Ldap.err_to_str(e)}"

check : Bool, Str -> Try({}, Str)
check = |ok, msg| if ok {
	Ok({})
} else {
	Err(msg)
}
