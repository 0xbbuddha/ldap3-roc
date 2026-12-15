## ldap3-style client example.
##
##   roc examples/quickstart.roc [host] [port] [bind_dn] [password] [base_dn] [filter]
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
    ldap3: "../package/main.roc",
    net: "../adapters/basic-cli/main.roc",
}

import pf.OsStr
import pf.Stdout
import ldap3.Entry
import ldap3.Ldap
import ldap3.Ldif
import ldap3.Protocol
import ldap3.Server
import net.BasicCliNet

main! : List(OsStr) => Try({}, _)
main! = |args| {
    # basic-cli passes only app args (no program name) - see Env.program_name!.
    host = arg_or(args, 0, "127.0.0.1")
    port_str = arg_or(args, 1, "389")
    bind_dn = arg_or(args, 2, "")
    password = arg_or(args, 3, "")
    base_dn = arg_or(args, 4, "")
    filter = arg_or(args, 5, "(objectClass=*)")

    port = U16.from_str(port_str) ? |_| BadPort(port_str)
    server = Server.ldap(host).with_port(port)

    Stdout.line!("Connecting to ${Server.uri(server)} ...")?

    opened = Ldap.connect!(BasicCliNet.effects, server) ? |e| OpenFailed(e)
    bound = Ldap.bind!(opened, bind_dn, password) ? |e| BindFailed(e)
    Stdout.line!("Bind OK")?

    { ldap: after_search, entries } =
        Ldap.search_filter!(bound, base_dn, filter, WholeSubtree, ["cn", "objectClass", "mail"])
            ? |e| SearchFailed(e)

    Stdout.line!("Got ${U64.to_str(List.len(entries))} entr(y/ies)")?
    for entry in entries {
        Stdout.line!("- ${entry.dn}")?
        match Entry.get(entry, "cn") {
            Some(cn) => Stdout.line!("    cn: ${cn}")?
            None => {}
        }
    }

    Stdout.line!("")?
    Stdout.line!("LDIF dump:")?
    Stdout.line!(Ldif.from_entries(entries))?

    Ldap.unbind!(after_search) ? |e| UnbindFailed(e)
    Stdout.line!("Unbound.")?
    Ok({})
}

arg_or : List(OsStr), U64, Str -> Str
arg_or = |args, index, default| {
    match List.get(args, index) {
        Ok(os) => {
            match OsStr.to_str_try(os) {
                Ok(s) if !Str.is_empty(s) => s
                _ => default
            }
        }
        Err(_) => default
    }
}
