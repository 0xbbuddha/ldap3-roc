## Library helpers meant for tools: find_user, groups, err_to_str, bind_upn.
##
##   roc examples/ad/toolish.roc
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
    ldap3: "../../package/main.roc",
    net: "../../adapters/basic-cli/main.roc",
}

import pf.OsStr
import pf.Stdout
import ldap3.Ad
import ldap3.Auth
import ldap3.Dn
import ldap3.Ldap
import ldap3.Server
import net.BasicCliNet

main! : List(OsStr) => Try({}, _)
main! = |_args| {
    base = Dn.from_domain("north.sevenkingdoms.local")
    opened = Ldap.connect!(BasicCliNet.effects, Server.ldap("10.1.10.11")) ? |e| OpenFailed(Ldap.err_to_str(e))

    bound =
        match Ldap.bind_upn!(opened, "hodor", "north.sevenkingdoms.local", "hodor") {
            Ok(b) => b
            Err(e) => {
                Stdout.line!("bind_upn failed: ${Ldap.err_to_str(e)}")?
                opened2 = Ldap.connect!(BasicCliNet.effects, Server.ldap("10.1.10.11")) ? |e2| Open2(Ldap.err_to_str(e2))
                Ldap.bind_netbios!(opened2, "NORTH", "hodor", "hodor") ? |e2| BindFailed(Ldap.err_to_str(e2))
            }
        }

    Stdout.line!("bound as ${Auth.upn("hodor", "north.sevenkingdoms.local")}")?

    { ldap: after_user, entry: user } =
        Ldap.find_user!(bound, base, "hodor", []) ? |e| FindUser(Ldap.err_to_str(e))
    Stdout.line!("user dn: ${user.dn}")?

    { ldap: after_groups, groups } = Ldap.user_groups!(after_user, user.dn) ? |e| Groups(Ldap.err_to_str(e))
    Stdout.line!("memberOf count: ${U64.to_str(List.len(groups))}")?

    { ldap: after_da, entry: da } =
        Ldap.find_group!(after_groups, base, "Domain Admins", Ad.group_attrs) ? |e| FindGroup(Ldap.err_to_str(e))
    { ldap: after_members, members } = Ldap.group_members!(after_da, da.dn) ? |e| Members(Ldap.err_to_str(e))
    Stdout.line!("Domain Admins members: ${U64.to_str(List.len(members))}")?

    Ldap.unbind!(after_members) ? |e| Unbind(Ldap.err_to_str(e))
    Ok({})
}
