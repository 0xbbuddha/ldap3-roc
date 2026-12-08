## Extra AD features: SID/GUID/UAC, controls, sort, pool.
##
##   roc examples/ad/more.roc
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
import ldap3.Ldap
import ldap3.Ldif
import ldap3.Search
import ldap3.Server
import ldap3.ServerPool
import net.BasicCliNet

main! : List(OsStr) => Try({}, _)
main! = |_args| {
    base = Dn.from_domain("north.sevenkingdoms.local")

    pool = ServerPool.from_hosts(["10.1.10.11", "127.0.0.1"])
    { conn, pool: _, server } = ServerPool.connect_next!(BasicCliNet.effects, pool) ? |e| PoolFailed(e)
    Stdout.line!("pool connected: ${Server.uri(server)}")?

    # Rebuild Ldap from raw conn - use normal connect for bind path
    opened = Ldap.connect!(BasicCliNet.effects, Server.ldap("10.1.10.11")) ? |e| OpenFailed(e)
    bound = Ldap.bind!(opened, "hodor@north.sevenkingdoms.local", "hodor") ? |e| BindFailed(e)

    req =
        Search.subtree(
            base,
            Filter.parse(Dn.eq_filter("sAMAccountName", "hodor")) ? |e| BadFilter(e),
            ["cn", "objectSid", "objectGUID", "userAccountControl", "memberOf"],
        )

    { ldap: after, entries } =
        Ldap.search_with_controls!(
            bound,
            req,
            [Ad.domain_scope, Control.sort_by("cn")],
        )
            ? |e| SearchFailed(e)

    Stdout.line!("entries: ${U64.to_str(List.len(entries))}")?
    for entry in entries {
        Stdout.line!("dn: ${entry.dn}")?
        match Ad.sid_of(entry) {
            Some(sid) => Stdout.line!("objectSid: ${sid}")?
            None => Stdout.line!("objectSid: (missing)")?
        }
        match Ad.guid_of(entry) {
            Some(guid) => Stdout.line!("objectGUID: ${guid}")?
            None => Stdout.line!("objectGUID: (missing)")?
        }
        match Ad.uac_of(entry) {
            Some(uac) => {
                disabled = if Ad.uac_has(uac, Ad.uac_account_disable) { "yes" } else { "no" }
                Stdout.line!("uac: ${U32.to_str(uac)} disabled=${disabled}")?
            }
            None => {}
        }
        Stdout.line!("")?
        Stdout.line!(Ldif.from_entry(entry))?
    }

    Stdout.line!("LDIF delete sample:")?
    Stdout.line!(Ldif.change_delete("CN=nobody,CN=Users,${base}"))?

    # abandon a fresh message id (harmless if nothing pending)
    after2 = Ldap.abandon!(after, 99) ? |e| AbandonFailed(e)
    Stdout.line!("abandon sent")?

    Ldap.unbind!(after2) ? |e| UnbindFailed(e)
    # silence unused conn from pool probe
    _ = conn
    Ok({})
}
