## Distinguished Name / domain helpers (ldap3-style utilities).
Dn := [Helpers].{
    ## `north.sevenkingdoms.local` -> `DC=north,DC=sevenkingdoms,DC=local`
    from_domain : Str -> Str
    from_domain = |domain| {
        parts =
            List.map(
                split_dot(domain),
                |label| "DC=${label}",
            )
        Str.join_with(parts, ",")
    }

    ## go-ldap `EscapeFilter` / RFC 4515.
    escape : Str -> Str
    escape = |value| Dn.escape_filter(value)

    ## Escape a value for use inside an RFC 4515 filter assertion.
    escape_filter : Str -> Str
    escape_filter = |value| {
        bytes = Str.to_utf8(value)
        out =
            List.fold(
                bytes,
                [],
                |acc, b| {
                    if b == '*' {
                        List.concat(acc, Str.to_utf8("\\2a"))
                    } else if b == '(' {
                        List.concat(acc, Str.to_utf8("\\28"))
                    } else if b == ')' {
                        List.concat(acc, Str.to_utf8("\\29"))
                    } else if b == '\\' {
                        List.concat(acc, Str.to_utf8("\\5c"))
                    } else if b == 0 {
                        List.concat(acc, Str.to_utf8("\\00"))
                    } else {
                        List.append(acc, b)
                    }
                },
            )
        match Str.from_utf8(out) {
            Ok(s) => s
            Err(_) => value
        }
    }

    ## Build `(attr=value)` with proper filter escaping.
    eq_filter : Str, Str -> Str
    eq_filter = |attr, value| "(${attr}=${Dn.escape_filter(value)})"

    ## go-ldap-style DN value escape (RFC 4514).
    escape_dn : Str -> Str
    escape_dn = |value| Dn.escape_value(value)

    ## Escape a value for use inside a DN RDN (RFC 4514).
    escape_value : Str -> Str
    escape_value = |value| {
        bytes = Str.to_utf8(value)
        out =
            List.fold(
                bytes,
                [],
                |acc, b| {
                    if b == ',' or b == '+' or b == '"' or b == '\\' or b == '<' or b == '>' or b == ';' or b == '=' or b == '#' or b == 0 {
                        List.concat(acc, ['\\', b])
                    } else {
                        List.append(acc, b)
                    }
                },
            )
        match Str.from_utf8(out) {
            Ok(s) => s
            Err(_) => value
        }
    }

    ## `attr=value` RDN with escaping.
    rdn : Str, Str -> Str
    rdn = |attr, value| "${attr}=${Dn.escape_value(value)}"

    ## Split a DN into RDNs (comma-separated, ignoring escaped commas).
    explode : Str -> List(Str)
    explode = |dn| {
        bytes = Str.to_utf8(dn)
        var $acc = []
        var $cur = []
        var $esc = False
        for b in bytes {
            if $esc {
                $cur = List.append($cur, b)
                $esc = False
            } else if b == '\\' {
                $cur = List.append($cur, b)
                $esc = True
            } else if b == ',' {
                chunk = match Str.from_utf8($cur) {
                    Ok(str) => trim_spaces(str)
                    Err(_) => ""
                }
                if !Str.is_empty(chunk) {
                    $acc = List.append($acc, chunk)
                }
                $cur = []
            } else {
                $cur = List.append($cur, b)
            }
        }
        last = match Str.from_utf8($cur) {
            Ok(str) => trim_spaces(str)
            Err(_) => ""
        }
        if Str.is_empty(last) {
            $acc
        } else {
            List.append($acc, last)
        }
    }

    ## Parent DN (everything after the first RDN), or `None` for a single-RDN DN.
    parent : Str -> [None, Some(Str)]
    parent = |dn| {
        parts = Dn.explode(dn)
        match parts {
            [_, .. as rest] if !List.is_empty(rest) => Some(Str.join_with(rest, ","))
            _ => None
        }
    }

    ## Leaf RDN (first component).
    leaf : Str -> [None, Some(Str)]
    leaf = |dn| {
        match Dn.explode(dn) {
            [first, ..] => Some(first)
            [] => None
        }
    }
}

trim_spaces : Str -> Str
trim_spaces = |s| {
    bytes = Str.to_utf8(s)
    start = count_leading_spaces(bytes, 0)
    end = List.len(bytes) - count_trailing_spaces(bytes, List.len(bytes))
    if end <= start {
        ""
    } else {
        match Str.from_utf8(List.sublist(bytes, { start, len: end - start })) {
            Ok(out) => out
            Err(_) => s
        }
    }
}

count_leading_spaces : List(U8), U64 -> U64
count_leading_spaces = |bytes, i| {
    if i >= List.len(bytes) {
        i
    } else {
        match List.get(bytes, i) {
            Ok(b) if b == ' ' => count_leading_spaces(bytes, i + 1)
            _ => i
        }
    }
}

count_trailing_spaces : List(U8), U64 -> U64
count_trailing_spaces = |bytes, end| {
    if end == 0 {
        0
    } else {
        match List.get(bytes, end - 1) {
            Ok(b) if b == ' ' => 1 + count_trailing_spaces(bytes, end - 1)
            _ => 0
        }
    }
}

split_dot : Str -> List(Str)
split_dot = |s| {
    bytes = Str.to_utf8(s)
    var $acc = []
    var $cur = []
    for b in bytes {
        if b == '.' {
            chunk = match Str.from_utf8($cur) {
                Ok(str) => str
                Err(_) => ""
            }
            $acc = List.append($acc, chunk)
            $cur = []
        } else {
            $cur = List.append($cur, b)
        }
    }
    last = match Str.from_utf8($cur) {
        Ok(str) => str
        Err(_) => ""
    }
    List.append($acc, last)
}

expect Dn.from_domain("north.sevenkingdoms.local") == "DC=north,DC=sevenkingdoms,DC=local"
expect Dn.escape_filter("a*b(c)") == "a\\2ab\\28c\\29"
expect Dn.escape("a*b") == "a\\2ab"
expect Dn.eq_filter("cn", "a*b") == "(cn=a\\2ab)"
expect Dn.escape_value("Smith, John") == "Smith\\, John"
expect Dn.escape_dn("a,b") == "a\\,b"
expect Dn.rdn("cn", "a,b") == "cn=a\\,b"
expect Dn.explode("CN=hodor,CN=Users,DC=north,DC=local") == ["CN=hodor", "CN=Users", "DC=north", "DC=local"]
expect Dn.parent("CN=hodor,CN=Users,DC=x") == Some("CN=Users,DC=x")
expect Dn.leaf("CN=hodor,CN=Users,DC=x") == Some("CN=hodor")
