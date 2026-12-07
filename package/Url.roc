## LDAP URL parsing (RFC 4516) - `ldap://host:port/dn?attrs?scope?filter`.
Url := {
    scheme : [Ldap, Ldaps],
    host : Str,
    port : U16,
    dn : Str,
    attributes : List(Str),
    scope : [Base, One, Sub],
    filter : Str,
}.{
    ParseErr : [Empty, BadScheme, BadPort]

    ## Parse `ldap[s]://host[:port][/dn[?attrs[?scope[?filter]]]]`.
    parse : Str -> Try(Url, ParseErr)
    parse = |raw| {
        if Str.is_empty(raw) {
            Err(Empty)
        } else if Str.starts_with(raw, "ldaps://") {
            parse_rest(Ldaps, drop_prefix(raw, "ldaps://"), 636)
        } else if Str.starts_with(raw, "ldap://") {
            parse_rest(Ldap, drop_prefix(raw, "ldap://"), 389)
        } else {
            Err(BadScheme)
        }
    }

    ## Rebuild a canonical URL (filter left as-is, no re-escaping).
    to_str : Url -> Str
    to_str = |url| {
        scheme =
            match url.scheme {
                Ldap => "ldap"
                Ldaps => "ldaps"
            }
        scope =
            match url.scope {
                Base => "base"
                One => "one"
                Sub => "sub"
            }
        attrs = Str.join_with(url.attributes, ",")
        "${scheme}://${url.host}:${U16.to_str(url.port)}/${url.dn}?${attrs}?${scope}?${url.filter}"
    }
}

parse_rest : [Ldap, Ldaps], Str, U16 -> Try(Url, Url.ParseErr)
parse_rest = |scheme, rest, default_port| {
    { left: host_port, right: after_slash } = split_once(rest, '/')
    { host, port } = parse_host_port(host_port, default_port) ? |e| e
    parts = split_q(after_slash)
    dn = at_part(parts, 0)
    attributes =
        if Str.is_empty(at_part(parts, 1)) {
            []
        } else {
            split_comma(at_part(parts, 1))
        }
    scope = parse_scope(at_part(parts, 2))
    raw_filter = at_part(parts, 3)
    filter =
        if Str.is_empty(raw_filter) {
            "(objectClass=*)"
        } else {
            raw_filter
        }
    Ok({ scheme, host, port, dn, attributes, scope, filter })
}

parse_host_port : Str, U16 -> Try({ host : Str, port : U16 }, Url.ParseErr)
parse_host_port = |host_port, default_port| {
    { left, right } = split_once(host_port, ':')
    if Str.is_empty(right) {
        Ok({ host: left, port: default_port })
    } else {
        match U16.from_str(right) {
            Ok(p) => Ok({ host: left, port: p })
            Err(_) => Err(BadPort)
        }
    }
}

parse_scope : Str -> [Base, One, Sub]
parse_scope = |s| {
    lower = ascii_lower(s)
    if lower == "one" or lower == "onelevel" {
        One
    } else if lower == "sub" or lower == "subtree" {
        Sub
    } else {
        Base
    }
}

at_part : List(Str), U64 -> Str
at_part = |parts, i| {
    match List.get(parts, i) {
        Ok(s) => s
        Err(_) => ""
    }
}

drop_prefix : Str, Str -> Str
drop_prefix = |s, prefix| {
    sb = Str.to_utf8(s)
    pb = Str.to_utf8(prefix)
    if List.starts_with(sb, pb) {
        match Str.from_utf8(List.drop_first(sb, List.len(pb))) {
            Ok(out) => out
            Err(_) => s
        }
    } else {
        s
    }
}

split_once : Str, U8 -> { left : Str, right : Str }
split_once = |s, sep| {
    bytes = Str.to_utf8(s)
    idx = find_byte(bytes, sep)
    match idx {
        Some(i) => {
            left = match Str.from_utf8(List.sublist(bytes, { start: 0, len: i })) {
                Ok(x) => x
                Err(_) => ""
            }
            right = match Str.from_utf8(List.drop_first(bytes, i + 1)) {
                Ok(x) => x
                Err(_) => ""
            }
            { left, right }
        }
        None => { left: s, right: "" }
    }
}

find_byte : List(U8), U8 -> [None, Some(U64)]
find_byte = |bytes, sep| {
    var $i = 0.U64
    var $found = None
    for b in bytes {
        if $found == None and b == sep {
            $found = Some($i)
        }
        $i = $i + 1
    }
    $found
}

split_q : Str -> List(Str)
split_q = |s| {
    bytes = Str.to_utf8(s)
    var $acc = []
    var $cur = []
    for b in bytes {
        if b == '?' {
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

split_comma : Str -> List(Str)
split_comma = |s| {
    bytes = Str.to_utf8(s)
    var $acc = []
    var $cur = []
    for b in bytes {
        if b == ',' {
            chunk = match Str.from_utf8($cur) {
                Ok(str) => str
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
        Ok(str) => str
        Err(_) => ""
    }
    if Str.is_empty(last) {
        $acc
    } else {
        List.append($acc, last)
    }
}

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
    match Url.parse("ldap://10.1.10.11:389/DC=north,DC=local?cn,mail?sub?(cn=hodor)") {
        Ok(u) =>
            u.host == "10.1.10.11"
                and u.port == 389
                and u.dn == "DC=north,DC=local"
                and u.attributes == ["cn", "mail"]
                and u.scope == Sub
                and u.filter == "(cn=hodor)"
        Err(_) => False
    }
}

expect {
    match Url.parse("ldaps://dc.example.com/") {
        Ok(u) => u.port == 636 and u.scheme == Ldaps and u.filter == "(objectClass=*)"
        Err(_) => False
    }
}
