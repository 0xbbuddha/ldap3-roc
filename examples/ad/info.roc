## Live check against north.sevenkingdoms.local (Winterfell lab).
##
##   roc examples/ad-north.roc
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
    ldap3: "../../package/main.roc",
    net: "../../adapters/basic-cli/main.roc",
}

import pf.OsStr
import pf.Stdout
import ldap3.Entry
import ldap3.Info
import ldap3.Ldap
import ldap3.Server
import net.BasicCliNet

main! : List(OsStr) => Try({}, _)
main! = |_args| {
    server = Server.ldap("10.1.10.11")
    Stdout.line!("== ${Server.uri(server)} ==")?

    opened = Ldap.connect!(BasicCliNet.effects, server) ? |e| OpenFailed(e)
    bound = Ldap.bind!(opened, "hodor@north.sevenkingdoms.local", "hodor") ? |e| BindFailed(e)
    Stdout.line!("bind: OK")?

    { ldap: after_dse, info } = Ldap.root_dse!(bound) ? |e| RootDseFailed(e)
    Stdout.line!("")?
    Stdout.line!("-- Root DSE --")?
    Stdout.line!(Info.to_str(info))?

    base =
        match info.default_naming_context {
            Some(nc) => nc
            None => "DC=north,DC=sevenkingdoms,DC=local"
        }

    { ldap: after_who, authzid } = Ldap.who_am_i!(after_dse) ? |e| WhoAmIFailed(e)
    Stdout.line!("")?
    Stdout.line!("whoami: ${authzid}")?

    { ldap: after_search, entries } =
        Ldap.search_filter!(
            after_who,
            base,
            "(sAMAccountName=hodor)",
            WholeSubtree,
            ["cn", "sAMAccountName", "memberOf", "userPrincipalName"],
        )
            ? |e| SearchFailed(e)

    Stdout.line!("")?
    Stdout.line!("-- user hodor --")?
    Stdout.line!("entries: ${U64.to_str(List.len(entries))}")?
    for entry in entries {
        Stdout.line!("dn: ${entry.dn}")?
        print_attr!(entry, "cn")?
        print_attr!(entry, "sAMAccountName")?
        print_attr!(entry, "userPrincipalName")?
        for group in Entry.get_values(entry, "memberOf") {
            Stdout.line!("memberOf: ${group}")?
        }
    }

    # Group Stark members (lab sanity check)
    { ldap: after_group, entries: stark } =
        Ldap.search_filter!(
            after_search,
            base,
            "(memberOf=CN=Stark,CN=Users,DC=north,DC=sevenkingdoms,DC=local)",
            WholeSubtree,
            ["cn", "sAMAccountName"],
        )
            ? |e| GroupSearchFailed(e)

    Stdout.line!("")?
    Stdout.line!("-- Stark members --")?
    for entry in stark {
        cn =
            match Entry.get(entry, "cn") {
                Some(v) => v
                None => "?"
            }
        Stdout.line!("- ${cn} (${entry.dn})")?
    }

    Ldap.unbind!(after_group) ? |e| UnbindFailed(e)
    Stdout.line!("")?
    Stdout.line!("done.")?
    Ok({})
}

print_attr! : Entry, Str => Try({}, _)
print_attr! = |entry, name| {
    match Entry.get(entry, name) {
        Some(v) => Stdout.line!("${name}: ${v}")
        None => Ok({})
    }
}
