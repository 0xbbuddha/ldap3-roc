## LDIF content + change records (RFC 2849).
import Internal/Crypto/Binary
import Entry
import Protocol

Ldif := [Content, Change].{
    ParseErr : [Empty, MissingDn, BadBase64, BadHex, BadUtf8]

    Record : [
        Content(Entry),
        ChangeAdd({ dn : Str, attributes : List(Protocol.Attribute) }),
        ChangeDelete(Str),
        ChangeModify({ dn : Str, raw_body : Str }),
        ChangeModrdn({ dn : Str, newrdn : Str, deleteoldrdn : Bool, newsuperior : [None, Some(Str)] }),
    ]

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

    ## Parse LDIF content/change records (version line optional). Folded lines unsupported.
    parse : Str -> Try(List(Record), ParseErr)
    parse = |text| {
        blocks = split_records(text)
        var $out = []
        var $err = None
        for block in blocks {
            if $err == None {
                match parse_record(block) {
                    Ok(None) => {}
                    Ok(Some(rec)) => {
                        $out = List.append($out, rec)
                    }
                    Err(e) => {
                        $err = Some(e)
                    }
                }
            }
        }
        match $err {
            Some(e) => Err(e)
            None => Ok($out)
        }
    }

    ## Content entries only (skips changetype records).
    parse_entries : Str -> Try(List(Entry), ParseErr)
    parse_entries = |text| {
        records = Ldif.parse(text) ? |e| e
        Ok(
            List.keep_oks(
                List.map(
                    records,
                    |r| {
                        match r {
                            Content(e) => Ok(e)
                            _ => Err({})
                        }
                    },
                ),
                |x| x,
            ),
        )
    }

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
                _ => "${attr.type}:: ${Binary.to_base64(raw)}"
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
        Binary.to_base64(Str.to_utf8(value))
    }
}

split_records : Str -> List(Str)
split_records = |text| {
    lines = split_lines(text)
    var $blocks = []
    var $cur = []
    for line in lines {
        if Str.is_empty(line) {
            if !List.is_empty($cur) {
                $blocks = List.append($blocks, Str.join_with($cur, "\n"))
                $cur = []
            }
        } else if Str.starts_with(line, "version:") or Str.starts_with(line, "version: ") {
            {}
        } else {
            $cur = List.append($cur, line)
        }
    }
    if !List.is_empty($cur) {
        $blocks = List.append($blocks, Str.join_with($cur, "\n"))
    }
    $blocks
}

parse_record : Str -> Try([None, Some(Ldif.Record)], Ldif.ParseErr)
parse_record = |block| {
    lines = split_lines(block)
    if List.is_empty(lines) {
        Ok(None)
    } else {
        fields = parse_fields(lines) ? |e| e
        dn = find_field(fields, "dn") ? |_| MissingDn
        match find_field_opt(fields, "changetype") {
            None => {
                attrs = fields_to_attrs(fields, ["dn"]) ? |e| e
                Ok(Some(Content({ dn, attributes: attrs })))
            }
            Some("add") => {
                attrs = fields_to_attrs(fields, ["dn", "changetype"]) ? |e| e
                Ok(Some(ChangeAdd({ dn, attributes: attrs })))
            }
            Some("delete") => Ok(Some(ChangeDelete(dn)))
            Some("modify") => Ok(Some(ChangeModify({ dn, raw_body: block })))
            Some("modrdn") | Some("moddn") => {
                newrdn = find_field(fields, "newrdn") ? |_| MissingDn
                deleteold =
                    match find_field_opt(fields, "deleteoldrdn") {
                        Some("0") => False
                        _ => True
                    }
                newsuperior =
                    match find_field_opt(fields, "newsuperior") {
                        Some(s) => Some(s)
                        None => None
                    }
                Ok(Some(ChangeModrdn({ dn, newrdn, deleteoldrdn: deleteold, newsuperior })))
            }
            Some(_) => Ok(Some(ChangeModify({ dn, raw_body: block })))
        }
    }
}

parse_fields : List(Str) -> Try(List({ name : Str, value : List(U8) }), Ldif.ParseErr)
parse_fields = |lines| {
    var $out = []
    var $err = None
    for line in lines {
        if $err == None {
            match parse_line(line) {
                Ok(field) => {
                    $out = List.append($out, field)
                }
                Err(e) => {
                    $err = Some(e)
                }
            }
        }
    }
    match $err {
        Some(e) => Err(e)
        None => Ok($out)
    }
}

parse_line : Str -> Try({ name : Str, value : List(U8) }, Ldif.ParseErr)
parse_line = |line| {
    bytes = Str.to_utf8(line)
    match find_sep(bytes) {
        None => Err(MissingDn)
        Some({ at, base64 }) => {
            name = match Str.from_utf8(List.sublist(bytes, { start: 0, len: at })) {
                Ok(s) => s
                Err(_) => ""
            }
            raw = List.drop_first(bytes, at + (if base64 { 2 } else { 1 }))
            # skip one optional space after :
            value_bytes =
                match List.get(raw, 0) {
                    Ok(' ') => List.drop_first(raw, 1)
                    _ => raw
                }
            if base64 {
                text = match Str.from_utf8(value_bytes) {
                    Ok(s) => s
                    Err(_) => ""
                }
                decoded = Binary.from_base64(text) ? |_| BadBase64
                Ok({ name, value: decoded })
            } else {
                Ok({ name, value: value_bytes })
            }
        }
    }
}

find_sep : List(U8) -> [None, Some({ at : U64, base64 : Bool })]
find_sep = |bytes| {
    var $i = 0.U64
    var $found = None
    while $found == None and $i < List.len(bytes) {
        match List.get(bytes, $i) {
            Ok(':') => {
                base64 =
                    match List.get(bytes, $i + 1) {
                        Ok(':') => True
                        _ => False
                    }
                $found = Some({ at: $i, base64 })
            }
            _ => {
                $i = $i + 1
            }
        }
    }
    $found
}

find_field : List({ name : Str, value : List(U8) }), Str -> Try(Str, [Missing])
find_field = |fields, want| {
    match find_field_opt(fields, want) {
        Some(s) => Ok(s)
        None => Err(Missing)
    }
}

find_field_opt : List({ name : Str, value : List(U8) }), Str -> [None, Some(Str)]
find_field_opt = |fields, want| {
    var $found = None
    for f in fields {
        if $found == None and ascii_eq_ignore(f.name, want) {
            match Str.from_utf8(f.value) {
                Ok(s) => {
                    $found = Some(s)
                }
                Err(_) => {}
            }
        }
    }
    $found
}

fields_to_attrs : List({ name : Str, value : List(U8) }), List(Str) -> Try(List(Protocol.Attribute), Ldif.ParseErr)
fields_to_attrs = |fields, skip| {
    var $attrs = []
    for f in fields {
        if !List.any(skip, |s| ascii_eq_ignore(f.name, s)) {
            $attrs = append_attr($attrs, f.name, f.value)
        }
    }
    Ok($attrs)
}

append_attr : List(Protocol.Attribute), Str, List(U8) -> List(Protocol.Attribute)
append_attr = |attrs, name, value| {
    var $out = []
    var $done = False
    for a in attrs {
        if !$done and ascii_eq_ignore(a.type, name) {
            $out = List.append($out, { type: a.type, values: List.append(a.values, value) })
            $done = True
        } else {
            $out = List.append($out, a)
        }
    }
    if $done {
        $out
    } else {
        List.append($out, { type: name, values: [value] })
    }
}

ascii_eq_ignore : Str, Str -> Bool
ascii_eq_ignore = |a, b| {
    aa = Str.to_utf8(a)
    bb = Str.to_utf8(b)
    if List.len(aa) != List.len(bb) {
        False
    } else {
        var $i = 0.U64
        var $ok = True
        while $ok and $i < List.len(aa) {
            x = match List.get(aa, $i) {
                Ok(v) => v
                Err(_) => 0
            }
            y = match List.get(bb, $i) {
                Ok(v) => v
                Err(_) => 0
            }
            if lower(x) != lower(y) {
                $ok = False
            }
            $i = $i + 1
        }
        $ok
    }
}

lower : U8 -> U8
lower = |b| if b >= 'A' and b <= 'Z' { b + 32 } else { b }

split_lines : Str -> List(Str)
split_lines = |text| {
    bytes = Str.to_utf8(text)
    var $out = []
    var $cur = []
    for b in bytes {
        if b == '\n' {
            line = match Str.from_utf8($cur) {
                Ok(s) => trim_cr(s)
                Err(_) => ""
            }
            $out = List.append($out, line)
            $cur = []
        } else {
            $cur = List.append($cur, b)
        }
    }
    if !List.is_empty($cur) {
        line = match Str.from_utf8($cur) {
            Ok(s) => trim_cr(s)
            Err(_) => ""
        }
        $out = List.append($out, line)
    }
    $out
}

trim_cr : Str -> Str
trim_cr = |s| {
    bytes = Str.to_utf8(s)
    n = List.len(bytes)
    if n > 0 {
        match List.get(bytes, n - 1) {
            Ok('\r') => {
                match Str.from_utf8(List.sublist(bytes, { start: 0, len: n - 1 })) {
                    Ok(x) => x
                    Err(_) => s
                }
            }
            _ => s
        }
    } else {
        s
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
expect {
    text = "version: 1\n\ndn: cn=bob,dc=x\ncn: bob\n\ndn: cn=x\nchangetype: delete\n"
    match Ldif.parse(text) {
        Ok([Content(e), ChangeDelete("cn=x")]) => e.dn == "cn=bob,dc=x"
        _ => False
    }
}
expect {
    # binary via base64
    text = "dn: cn=bin,dc=x\ncn:: Ym9i\n"
    match Ldif.parse_entries(text) {
        Ok([e]) => Entry.get_bytes(e, "cn") == Some([0x62, 0x6f, 0x62])
        _ => False
    }
}
