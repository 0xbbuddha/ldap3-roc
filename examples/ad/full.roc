## Broad exercise of new helpers: Url, Schema, get/exists, range, Dn, controls.
##
##   roc examples/ad/full.roc
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
    ldap3: "../../package/main.roc",
    net: "../../adapters/basic-cli/main.roc",
}

import pf.OsStr
import pf.Stdout
import ldap3.Ad
import ldap3.Attr
import ldap3.Control
import ldap3.Dn
import ldap3.Entry
import ldap3.Filter
import ldap3.Ldap
import ldap3.Ranged
import ldap3.Schema
import ldap3.Search
import ldap3.Server
import ldap3.Url
import net.BasicCliNet

main! : List(OsStr) => Try({}, _)
main! = |_args| {
    url = Url.parse("ldap://10.1.10.11:389/DC=north,DC=sevenkingdoms,DC=local?cn?sub?(objectClass=user)") ? |_| BadUrl
    Stdout.line!("url: ${Url.to_str(url)}")?

    base = Dn.from_domain("north.sevenkingdoms.local")
    opened = Ldap.connect!(BasicCliNet.effects, Server.ldap("10.1.10.11")) ? |e| OpenFailed(e)
    bound = Ldap.bind!(opened, "hodor@north.sevenkingdoms.local", "hodor") ? |e| BindFailed(e)

    { ldap: after_info, info } = Ldap.root_dse!(bound) ? |e| InfoFailed(e)
    Stdout.line!(info.to_str())?

    { ldap: after_schema, entry: schema_entry } = Ldap.schema!(after_info, None) ? |e| SchemaFailed(e)
    ocs = Schema.object_classes_of(schema_entry)
    Stdout.line!("objectClasses in schema: ${U64.to_str(List.len(ocs))}")?
    match Schema.find_object_class(ocs, "user") {
        Some(oc) => {
            Stdout.line!("user MUST count: ${U64.to_str(List.len(oc.must))}")?
            Stdout.line!("user MAY count: ${U64.to_str(List.len(oc.may))}")?
        }
        None => Stdout.line!("user class not found")?
    }
    Stdout.line!("bit-and filter: ${Ad.filter_bit_and("userAccountControl", Ad.uac_account_disable)}")?

    # locate hodor DN
    { ldap: after_search, entries } =
        Ldap.search!(
            after_schema,
            Search.subtree(
                base,
                Filter.parse(Dn.eq_filter("sAMAccountName", "hodor")) ? |e| BadFilter(e),
                ["cn", "memberOf", "objectClass", "userAccountControl"],
            ),
        ) ? |e| SearchFailed(e)

    match List.first(entries) {
        Ok(hodor) => {
            Stdout.line!("hodor dn: ${hodor.dn}")?
            Stdout.line!("classes: ${Str.join_with(Entry.object_classes(hodor), ", ")}")?
            Stdout.line!("has user class: ${bool_str(Entry.has_class(hodor, "user"))}")?
            match Dn.parent(hodor.dn) {
                Some(p) => Stdout.line!("parent: ${p}")?
                None => {}
            }

            { ldap: after_exists, exists } = Ldap.exists!(after_search, hodor.dn) ? |e| ExistsFailed(e)
            Stdout.line!("exists: ${bool_str(exists)}")?

            { ldap: after_get, entry } = Ldap.get!(after_exists, hodor.dn, ["cn", "sAMAccountName"]) ? |e| GetFailed(e)
            match entry {
                Some(e) => {
                    match Entry.get(e, "cn") {
                        Some(cn) => Stdout.line!("get cn: ${cn}")?
                        None => {}
                    }
                }
                None => Stdout.line!("get: missing")?
            }

            # Domain Admins often has many members - exercise range helpers on a group if present
            { ldap: after_group, entries: groups } =
                Ldap.search!(
                    after_get,
                    Search.subtree(
                        base,
                        Filter.parse("(cn=Domain Admins)") ? |e| BadFilter(e),
                        [Attr.with_range_open("member", 0), "cn"],
                    ),
                ) ? |e| GroupFailed(e)

            match List.first(groups) {
                Ok(g) => {
                    Stdout.line!("group: ${g.dn}")?
                    match Ranged.find(g, "member") {
                        Some({ low, high, values, desc }) => {
                            Stdout.line!("ranged ${desc}: low=${U64.to_str(low)} n=${U64.to_str(List.len(values))}")?
                            match Ranged.next_request("member", { low, high }) {
                                Some(next_attr) => Stdout.line!("next attr: ${next_attr}")?
                                None => Stdout.line!("range complete")?
                            }
                        }
                        None => {
                            n = List.len(Ranged.values(g, "member"))
                            Stdout.line!("member (plain): ${U64.to_str(n)}")?
                        }
                    }
                    { ldap: after_ranged, values } = Ldap.get_ranged!(after_group, g.dn, "member") ? |e| RangeFailed(e)
                    Stdout.line!("get_ranged member count: ${U64.to_str(List.len(values))}")?
                    after_ctrl =
                        Ldap.search_with_controls!(
                            after_ranged,
                            Search.of_dn(hodor.dn, ["cn"]),
                            [Ad.domain_scope, Control.dont_use_copy, Control.pre_read(["cn"])],
                        ) ? |e| CtrlFailed(e)
                    Ldap.unbind!(after_ctrl.ldap) ? |e| UnbindFailed(e)
                }
                Err(_) => {
                    Stdout.line!("Domain Admins not found")?
                    Ldap.unbind!(after_group) ? |e| UnbindFailed(e)
                }
            }
        }
        Err(_) => {
            Stdout.line!("hodor not found")?
            Ldap.unbind!(after_search) ? |e| UnbindFailed(e)
        }
    }

    Stdout.line!("Ad filters: ${Ad.filter_enabled_user}")?
    Ok({})
}

bool_str : Bool -> Str
bool_str = |b| if b { "true" } else { "false" }
