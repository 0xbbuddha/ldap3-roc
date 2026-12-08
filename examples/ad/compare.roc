## Compare + Search builder against Winterfell.
##
##   roc examples/ad/compare.roc
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
    ldap3: "../../package/main.roc",
    net: "../../adapters/basic-cli/main.roc",
}

import pf.OsStr
import pf.Stdout
import ldap3.Dn
import ldap3.Filter
import ldap3.Ldap
import ldap3.Protocol
import ldap3.Search
import ldap3.Server
import net.BasicCliNet

main! : List(OsStr) => Try({}, _)
main! = |_args| {
    base = Dn.from_domain("north.sevenkingdoms.local")
    opened = Ldap.connect!(BasicCliNet.effects, Server.ldap("10.1.10.11")) ? |e| OpenFailed(e)
    bound = Ldap.bind!(opened, "hodor@north.sevenkingdoms.local", "hodor") ? |e| BindFailed(e)

    req =
        Search.subtree(base, Filter.parse(Dn.eq_filter("sAMAccountName", "hodor")) ? |e| BadFilter(e), ["cn", "sAMAccountName"])
    { ldap: after_search, entries } = Ldap.search!(bound, req) ? |e| SearchFailed(e)

    dn =
        match List.first(entries) {
            Ok(e) => e.dn
            Err(_) => {
                return Err(UserNotFound)
            }
        }
    Stdout.line!("dn: ${dn}")?

    after_true = Ldap.compare!(after_search, dn, "sAMAccountName", "hodor") ? |e| CompareTrueFailed(e)
    Stdout.line!("compare sAMAccountName=hodor: TRUE")?

    match Ldap.compare!(after_true, dn, "sAMAccountName", "not-hodor") {
        Err(CompareFalse) => Stdout.line!("compare sAMAccountName=not-hodor: FALSE")?
        Ok(_) => Stdout.line!("compare unexpectedly true")?
        Err(e) => {
            return Err(CompareFalseFailed(e))
        }
    }

    # DIGEST-MD5: prefer ldap/<dc-fqdn>. AD often needs reversible pwd storage.
    opened2 = Ldap.connect!(BasicCliNet.effects, Server.ldap("10.1.10.11")) ? |e| Open2Failed(e)
    match Ldap.bind_digest_md5!(opened2, "hodor", "hodor", "ldap/winterfell.north.sevenkingdoms.local") {
        Ok(sess) => {
            Stdout.line!("DIGEST-MD5 bind: OK")?
            Ldap.unbind!(sess) ? |e| UnbindDigestFailed(e)
        }
        Err(LdapError({ result_code, matched_dn: _, diagnostic })) =>
            Stdout.line!(
                "DIGEST-MD5: ${Protocol.result_code_to_str(result_code)} (${diagnostic})",
            )?
        Err(_) => Stdout.line!("DIGEST-MD5: failed")?
    }

    Ldap.unbind!(after_true) ? |e| UnbindFailed(e)
    Ok({})
}
