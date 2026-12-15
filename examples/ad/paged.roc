## Paged search live test against north.sevenkingdoms.local
##
##   roc examples/ad-paged.roc
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
    ldap3: "../../package/main.roc",
    net: "../../adapters/basic-cli/main.roc",
}

import pf.OsStr
import pf.Stdout
import ldap3.Entry
import ldap3.Filter
import ldap3.Ldap
import ldap3.Server
import net.BasicCliNet

main! : List(OsStr) => Try({}, _)
main! = |_args| {
    opened = Ldap.connect!(BasicCliNet.effects, Server.ldap("10.1.10.11")) ? |e| OpenFailed(e)
    bound = Ldap.bind!(opened, "hodor@north.sevenkingdoms.local", "hodor") ? |e| BindFailed(e)

    base = "DC=north,DC=sevenkingdoms,DC=local"
    filter = Filter.parse("(objectClass=user)") ? |e| BadFilter(e)

    # Page-by-page
    Stdout.line!("-- pages of 3 --")?
    { ldap: after_manual, total: manual_total } = walk_pages!(bound, base, filter, 3, [], 0, 1) ? |e| e

    # All pages helper
    { ldap: after_all, entries } =
        Ldap.search_paged_all!(
            after_manual,
            {
                base_dn: base,
                scope: WholeSubtree,
                filter,
                attributes: ["cn", "sAMAccountName"],
                page_size: 5,
            },
        )
            ? |e| PagedAllFailed(e)

    Stdout.line!("")?
    Stdout.line!("manual walk total: ${U64.to_str(manual_total)}")?
    Stdout.line!("search_paged_all total: ${U64.to_str(List.len(entries))}")?
    for entry in List.take_first(entries, 5) {
        cn =
            match Entry.get(entry, "cn") {
                Some(v) => v
                None => "?"
            }
        Stdout.line!("  ${cn}")?
    }
    Stdout.line!("  ...")?

    Ldap.unbind!(after_all) ? |e| UnbindFailed(e)
    Ok({})
}

walk_pages! : Ldap, Str, Filter, U32, List(U8), U64, U64 => Try({ ldap : Ldap, total : U64 }, _)
walk_pages! = |ldap, base, filter, page_size, cookie, total, page_no| {
    { ldap: next, entries, cookie: next_cookie } =
        Ldap.search_page!(
            ldap,
            {
                base_dn: base,
                scope: WholeSubtree,
                filter,
                attributes: ["cn"],
                page_size,
                cookie,
            },
        )
            ? |e| PageFailed(e)

    names =
        Str.join_with(
            List.map(
                entries,
                |e| {
                    match Entry.get(e, "cn") {
                        Some(v) => v
                        None => "?"
                    }
                },
            ),
            ", ",
        )
    Stdout.line!("page ${U64.to_str(page_no)} (${U64.to_str(List.len(entries))}): ${names}")?

    new_total = total + List.len(entries)
    if List.is_empty(next_cookie) {
        Ok({ ldap: next, total: new_total })
    } else {
        walk_pages!(next, base, filter, page_size, next_cookie, new_total, page_no + 1)
    }
}
