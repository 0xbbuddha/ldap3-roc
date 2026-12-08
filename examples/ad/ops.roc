## Filter.to_str, compare_bool, filetime, Info.has_*, Server.from_url.
##
##   roc examples/ad/ops.roc
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
    ldap3: "../../package/main.roc",
    net: "../../adapters/basic-cli/main.roc",
}

import pf.OsStr
import pf.Stdout
import ldap3.Ad
import ldap3.Control
import ldap3.Dn
import ldap3.Entry
import ldap3.Filter
import ldap3.Info
import ldap3.Ldap
import ldap3.Search
import ldap3.Server
import net.BasicCliNet

main! : List(OsStr) => Try({}, _)
main! = |_args| {
    server = Server.from_url("ldap://10.1.10.11:389/") ? |e| BadUrl(e)
    Stdout.line!("server: ${Server.uri(server)}")?

    f =
        Filter.all_of(
            [
                Filter.eq("objectClass", "user"),
                Filter.starts_with("sAMAccountName", "ho"),
                Filter.parse(Ad.filter_bit_and("userAccountControl", Ad.uac_normal_account)) ? |e| BadFilter(e),
            ],
        )
    Stdout.line!("filter: ${Filter.to_str(f)}")?

    opened = Ldap.connect!(BasicCliNet.effects, server) ? |e| OpenFailed(e)
    bound = Ldap.bind!(opened, "hodor@north.sevenkingdoms.local", "hodor") ? |e| BindFailed(e)

    { ldap: after_info, info } = Ldap.root_dse!(bound) ? |e| InfoFailed(e)
    Stdout.line!("paged control: ${bool_str(Info.has_control(info, Control.paged_results_oid))}")?
    Stdout.line!("whoami ext: ${bool_str(Info.has_extension(info, Ldap.who_am_i_oid))}")?
    Stdout.line!("sasl gssapi: ${bool_str(Info.has_sasl(info, "GSSAPI"))}")?

    base = Dn.from_domain("north.sevenkingdoms.local")
    { ldap: after_search, entries } =
        Ldap.search!(
            after_info,
            Search.subtree(
                base,
                Filter.parse(Dn.eq_filter("sAMAccountName", "hodor")) ? |e| BadFilter(e),
                [
                    "cn",
                    "sAMAccountName",
                    "pwdLastSet",
                    "accountExpires",
                    "userAccountControl",
                    "whenCreated",
                    "lastLogonTimestamp",
                    "servicePrincipalName",
                ],
            ),
        ) ? |e| SearchFailed(e)

    match List.first(entries) {
        Ok(hodor) => {
            Stdout.line!("dn: ${hodor.dn}")?
            { ldap: after_cmp, matched } =
                Ldap.compare_bool!(after_search, hodor.dn, "sAMAccountName", "hodor") ? |e| CmpFailed(e)
            Stdout.line!("compare sAMAccountName=hodor: ${bool_str(matched)}")?

            match Ad.pwd_last_set_unix(hodor) {
                Some(secs) => Stdout.line!("pwdLastSet unix: ${U64.to_str(secs)}")?
                None => Stdout.line!("pwdLastSet: unset")?
            }
            Stdout.line!("account never expires: ${bool_str(Ad.account_never_expires(hodor))}")?
            match Ad.when_created_unix(hodor) {
                Some(secs) => Stdout.line!("whenCreated unix: ${U64.to_str(secs)}")?
                None => {}
            }
            match Ad.last_logon_unix(hodor) {
                Some(secs) => Stdout.line!("lastLogon unix: ${U64.to_str(secs)}")?
                None => Stdout.line!("lastLogon: none/never")?
            }
            for spn in Ad.spns(hodor) {
                parsed = Ad.parse_spn(spn)
                Stdout.line!("spn: ${parsed.service}/${parsed.host}")?
            }

            match Entry.get_int(hodor, "userAccountControl") {
                Some(uac) => Stdout.line!("uac: ${I64.to_str(uac)}")?
                None => {}
            }

            Ldap.unbind!(after_cmp) ? |e| UnbindFailed(e)
        }
        Err(_) => {
            Stdout.line!("hodor missing")?
            Ldap.unbind!(after_search) ? |e| UnbindFailed(e)
        }
    }
    Ok({})
}

bool_str : Bool -> Str
bool_str = |b| if b { "true" } else { "false" }
