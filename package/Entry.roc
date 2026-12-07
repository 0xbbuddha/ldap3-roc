## LDAP entry abstraction (ldap3 Entry / go-ldap Entry style).
## Attribute values are raw bytes; use `get` for UTF-8 text and `get_bytes` for binary.
import Protocol

Entry := {
    dn : Str,
    attributes : List(Protocol.Attribute),
}.{
    from_search : { dn : Str, attributes : List(Protocol.Attribute) } -> Entry
    from_search = |row| { dn: row.dn, attributes: row.attributes }

    empty : Str -> Entry
    empty = |dn| { dn, attributes: [] }

    ## First UTF-8 value of an attribute (case-insensitive), if decodable.
    get : Entry, Str -> [None, Some(Str)]
    get = |entry, attr_type| {
        match Entry.get_values(entry, attr_type) {
            [v, ..] => Some(v)
            [] => None
        }
    }

    ## All UTF-8-decodable values (skips binary/invalid UTF-8).
    get_values : Entry, Str -> List(Str)
    get_values = |entry, attr_type| {
        List.keep_oks(
            List.map(Entry.get_bytes_values(entry, attr_type), Str.from_utf8),
            |x| x,
        )
    }

    ## First raw value.
    get_bytes : Entry, Str -> [None, Some(List(U8))]
    get_bytes = |entry, attr_type| {
        match Entry.get_bytes_values(entry, attr_type) {
            [v, ..] => Some(v)
            [] => None
        }
    }

    ## All raw octet values.
    get_bytes_values : Entry, Str -> List(List(U8))
    get_bytes_values = |entry, attr_type| {
        needle = ascii_lower(attr_type)
        List.fold(
            entry.attributes,
            [],
            |acc, attr| {
                if ascii_lower(attr.type) == needle {
                    List.concat(acc, attr.values)
                } else {
                    acc
                }
            },
        )
    }

    has_attr : Entry, Str -> Bool
    has_attr = |entry, attr_type| {
        needle = ascii_lower(attr_type)
        List.any(entry.attributes, |attr| ascii_lower(attr.type) == needle)
    }

    with_attribute : Entry, Str, List(Str) -> Entry
    with_attribute = |entry, attr_type, values| {
        {
            dn: entry.dn,
            attributes: List.append(
                entry.attributes,
                { type: attr_type, values: List.map(values, Str.to_utf8) },
            ),
        }
    }

    with_bytes_attribute : Entry, Str, List(List(U8)) -> Entry
    with_bytes_attribute = |entry, attr_type, values| {
        {
            dn: entry.dn,
            attributes: List.append(entry.attributes, { type: attr_type, values }),
        }
    }

    attribute_types : Entry -> List(Str)
    attribute_types = |entry| List.map(entry.attributes, |a| a.type)

    ## `objectClass` values (UTF-8).
    object_classes : Entry -> List(Str)
    object_classes = |entry| Entry.get_values(entry, "objectClass")

    ## First value parsed as I64 when possible.
    get_int : Entry, Str -> [None, Some(I64)]
    get_int = |entry, attr_type| {
        match Entry.get(entry, attr_type) {
            Some(s) => {
                match I64.from_str(s) {
                    Ok(v) => Some(v)
                    Err(_) => None
                }
            }
            None => None
        }
    }

    ## True if `objectClass` contains `class_name` (case-insensitive).
    has_class : Entry, Str -> Bool
    has_class = |entry, class_name| {
        needle = ascii_lower(class_name)
        List.any(Entry.object_classes(entry), |c| ascii_lower(c) == needle)
    }

    ## Drop an attribute type (case-insensitive); leaves others untouched.
    without_attr : Entry, Str -> Entry
    without_attr = |entry, attr_type| {
        needle = ascii_lower(attr_type)
        {
            dn: entry.dn,
            attributes: List.drop_if(entry.attributes, |a| ascii_lower(a.type) == needle),
        }
    }

    ## Build Replace/Delete changes for attributes that differ.
    ## Attributes only in `before` -> Delete; changed/new in `after` -> Replace.
    diff_changes : Entry, Entry -> List(Protocol.Change)
    diff_changes = |before, after| {
        after_types = List.map(after.attributes, |a| ascii_lower(a.type))
        deletes =
            List.map(
                List.keep_if(
                    before.attributes,
                    |a| !list_has(after_types, ascii_lower(a.type)),
                ),
                |a| { operation: Delete, attribute: { type: a.type, values: [] } },
            )
        upserts =
            List.map(
                List.keep_if(
                    after.attributes,
                    |a| Entry.get_bytes_values(before, a.type) != a.values,
                ),
                |a| { operation: Replace, attribute: a },
            )
        List.concat(deletes, upserts)
    }
}

list_has : List(Str), Str -> Bool
list_has = |xs, needle| List.any(xs, |x| x == needle)

ascii_lower : Str -> Str
ascii_lower = |s| {
    bytes =
        List.map(
            Str.to_utf8(s),
            |b| {
                if b >= 'A' and b <= 'Z' {
                    b + 32
                } else {
                    b
                }
            },
        )
    match Str.from_utf8(bytes) {
        Ok(out) => out
        Err(_) => s
    }
}

expect {
    e =
        Entry.empty("cn=alice,dc=example,dc=com")
            .with_attribute("cn", ["alice"])
            .with_attribute("mail", ["a@ex.com", "b@ex.com"])
            .with_attribute("objectClass", ["top", "person"])
            .with_attribute("uidNumber", ["1000"])
            .with_bytes_attribute("objectSid", [[1, 2, 3]])
    Entry.get(e, "CN") == Some("alice")
        and Entry.get_values(e, "mail") == ["a@ex.com", "b@ex.com"]
        and Entry.get_bytes(e, "objectSid") == Some([1, 2, 3])
        and Entry.has_class(e, "Person")
        and Entry.get_int(e, "uidNumber") == Some(1000)
}
expect {
    before = Entry.empty("cn=a").with_attribute("cn", ["a"]).with_attribute("desc", ["old"])
    after = Entry.empty("cn=a").with_attribute("cn", ["a"]).with_attribute("mail", ["a@x"])
    changes = Entry.diff_changes(before, after)
    List.len(changes) == 2
}
