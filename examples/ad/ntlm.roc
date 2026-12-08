## NTLM Sicily + GSS-SPNEGO binds (password and pass-the-hash).
##
##   roc examples/ad/ntlm.roc
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
    ldap3: "../../package/main.roc",
    net: "../../adapters/basic-cli/main.roc",
}

import pf.OsStr
import pf.Stdout
import ldap3.Dn
import ldap3.Entry
import ldap3.Ldap
import ldap3.Ntlm
import ldap3.Server
import net.BasicCliNet

main! : List(OsStr) => Try({}, _)
main! = |_args| {
    host = "10.1.10.11"
    domain = "NORTH"
    user = "hodor"
    password = "hodor"
    base = Dn.from_domain("north.sevenkingdoms.local")
    nt_hash = Ntlm.nt_hash_hex(password)
    Stdout.line!("NT hash: ${nt_hash}")?

    # 1) Sicily NTLM (go-ldap style)
    opened = Ldap.connect!(BasicCliNet.effects, Server.ldap(host)) ? |e| SicilyOpen(Ldap.err_to_str(e))
    bound = Ldap.bind_ntlm!(opened, domain, user, password) ? |e| SicilyBind(Ldap.err_to_str(e))
    { ldap: after_who, authzid } = Ldap.who_am_i!(bound) ? |e| SicilyWho(Ldap.err_to_str(e))
    Stdout.line!("sicily whoami: ${authzid}")?
    Ldap.unbind!(after_who) ? |e| SicilyUnbind(Ldap.err_to_str(e))

    # 2) Sicily pass-the-hash
    opened2 = Ldap.connect!(BasicCliNet.effects, Server.ldap(host)) ? |e| HashOpen(Ldap.err_to_str(e))
    bound2 = Ldap.bind_ntlm_hash!(opened2, domain, user, nt_hash) ? |e| HashBind(Ldap.err_to_str(e))
    { ldap: after_user, entry: me } =
        Ldap.find_user!(bound2, base, user, ["sAMAccountName", "memberOf"]) ? |e| HashFind(Ldap.err_to_str(e))
    Stdout.line!("pth user: ${me.dn}")?
    Ldap.unbind!(after_user) ? |e| HashUnbind(Ldap.err_to_str(e))

    # 3) SASL GSS-SPNEGO + NTLM
    opened3 = Ldap.connect!(BasicCliNet.effects, Server.ldap(host)) ? |e| SpnegoOpen(Ldap.err_to_str(e))
    bound3 = Ldap.bind_ntlm_spnego!(opened3, domain, user, password) ? |e| SpnegoBind(Ldap.err_to_str(e))
    { ldap: after_groups, entries: groups } = Ldap.user_groups_nested!(bound3, base, me.dn, []) ? |e| Nested(Ldap.err_to_str(e))
    Stdout.line!("nested groups: ${U64.to_str(List.len(groups))}")?
    { ldap: after_admin, entries: admins } = Ldap.find_admin_users!(after_groups, base, ["sAMAccountName"]) ? |e| Admins(Ldap.err_to_str(e))
    Stdout.line!("adminCount users: ${U64.to_str(List.len(admins))}")?
    for e in admins {
        sam =
            match Entry.get(e, "sAMAccountName") {
                Some(s) => s
                None => "?"
            }
        Stdout.line!("  admin: ${sam}")?
    }
    Ldap.unbind!(after_admin) ? |e| SpnegoUnbind(Ldap.err_to_str(e))

    Ok({})
}
