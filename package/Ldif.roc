## LDIF content + change records (RFC 2849).
import Binary
import Entry
import Protocol

Ldif := [Content, Change].{
    ## Serialize entries as LDIF content (version: 1).
    from_entries : List(Entry) -> Str
    from_entries = |entries| {
        header = "version: 1\n"
        body = Str.join_with(List.map(entries, entry_to_ldif), "\n")
        if List.is_empty(entries) {
            "${header}\n"
        } else {
            "${header}\n${body}\n"
        }
    }

    from_entry : Entry -> Str
    from_entry = |entry| Ldif.from_entries([entry])

    ## LDIF change: add
    change_add : Str, List(Protocol.Attribute) -> Str
    change_add = |dn, attributes| {
        lines =
            List.prepend(
                List.join(List.map(attributes, attr_lines)),
                "dn: ${safe_text(dn)}\nchangetype: add",
            )
        Str.join_with(lines, "\n").concat("\n")
    }

    ## LDIF change: delete
    change_delete : Str -> Str
    change_delete = |dn| "dn: ${safe_text(dn)}\nchangetype: delete\n"

    ## LDIF change: modify (replace one attribute)
    change_modify_replace : Str, Str, List(Str) -> Str
    change_modify_replace = |dn, attr, values| {
        value_lines = List.map(values, |v| "${attr}: ${safe_text(v)}")
        body = Str.join_with(List.prepend(value_lines, "replace: ${attr}"), "\n")
        "dn: ${safe_text(dn)}\nchangetype: modify\n${body}\n-\n"
    }

    ## LDIF change: modify (add values)
    change_modify_add : Str, Str, List(Str) -> Str
    change_modify_add = |dn, attr, values| {
        value_lines = List.map(values, |v| "${attr}: ${safe_text(v)}")
        body = Str.join_with(List.prepend(value_lines, "add: ${attr}"), "\n")
        "dn: ${safe_text(dn)}\nchangetype: modify\n${body}\n-\n"
    }

    ## LDIF change: modify (delete attribute or values)
    change_modify_delete : Str, Str, List(Str) -> Str
    change_modify_delete = |dn, attr, values| {
        value_lines = List.map(values, |v| "${attr}: ${safe_text(v)}")
        body =
            if List.is_empty(values) {
                "delete: ${attr}"
            } else {
                Str.join_with(List.prepend(value_lines, "delete: ${attr}"), "\n")
            }
        "dn: ${safe_text(dn)}\nchangetype: modify\n${body}\n-\n"
    }

    ## LDIF change: modrdn
    change_modrdn : Str, Str, Bool, [None, Some(Str)] -> Str
    change_modrdn = |dn, newrdn, deleteold, newsuperior| {
        flag = if deleteold { "1" } else { "0" }
        base = "dn: ${safe_text(dn)}\nchangetype: modrdn\nnewrdn: ${safe_text(newrdn)}\ndeleteoldrdn: ${flag}"
        match newsuperior {
            Some(sup) => "${base}\nnewsuperior: ${safe_text(sup)}\n"
            None => "${base}\n"
        }
    }
}

entry_to_ldif : Entry -> Str
entry_to_ldif = |entry| {
    dn_line = "dn: ${safe_text(entry.dn)}"
    attr_lines_all = List.join(List.map(entry.attributes, attr_lines))
    Str.join_with(List.prepend(attr_lines_all, dn_line), "\n")
}

attr_lines : Protocol.Attribute -> List(Str)
attr_lines = |attr| {
    List.map(
        attr.values,
        |raw| {
            match Str.from_utf8(raw) {
                Ok(text) if is_safe_text(text) => "${attr.type}: ${text}"
                _ => "${attr.type}:: ${Binary.to_hex(raw)}"
            }
        },
    )
}

is_safe_text : Str -> Bool
is_safe_text = |value| {
    bytes = Str.to_utf8(value)
    !List.any(bytes, |b| b < 0x20 or b > 0x7E or b == ':' or b == '<')
        and !Str.starts_with(value, " ")
        and !Str.ends_with(value, " ")
}

safe_text : Str -> Str
safe_text = |value| {
    if is_safe_text(value) {
        value
    } else {
        Binary.to_hex(Str.to_utf8(value))
    }
}

expect {
    e = Entry.empty("cn=bob,dc=example,dc=com").with_attribute("cn", ["bob"])
    text = Ldif.from_entry(e)
    Str.contains(text, "dn: cn=bob,dc=example,dc=com") and Str.contains(text, "cn: bob")
}
expect Str.contains(Ldif.change_delete("cn=x"), "changetype: delete")
expect Str.contains(Ldif.change_modify_add("cn=x", "member", ["cn=y"]), "add: member")
expect Str.contains(Ldif.change_modrdn("cn=a,dc=x", "cn=b", True, None), "changetype: modrdn")
