## LDAP search filters (RFC 4511 section 4.5.1), encoded as BER.
import Internal/Wire/Ber
import Dn

Filter := [
    And(List(Filter)),
    Or(List(Filter)),
    Not(Filter),
    EqualityMatch({ attribute : Str, value : Str }),
    Substrings({ attribute : Str, initial : [None, Some(Str)], any : List(Str), final : [None, Some(Str)] }),
    GreaterOrEqual({ attribute : Str, value : Str }),
    LessOrEqual({ attribute : Str, value : Str }),
    Present(Str),
    ApproxMatch({ attribute : Str, value : Str }),
    ExtensibleMatch({ matching_rule : [None, Some(Str)], attribute : [None, Some(Str)], value : Str, dn_attributes : Bool }),
].{
    is_eq : _
    all_of : List(Filter) -> Filter
    all_of = |filters| And(filters)

    any_of : List(Filter) -> Filter
    any_of = |filters| Or(filters)

    negate : Filter -> Filter
    negate = |filter| Not(filter)

    eq : Str, Str -> Filter
    eq = |attribute, value| EqualityMatch({ attribute, value })

    present : Str -> Filter
    present = |attribute| Present(attribute)

    ge : Str, Str -> Filter
    ge = |attribute, value| GreaterOrEqual({ attribute, value })

    le : Str, Str -> Filter
    le = |attribute, value| LessOrEqual({ attribute, value })

    approx : Str, Str -> Filter
    approx = |attribute, value| ApproxMatch({ attribute, value })

    ## `(attr=*value*)`
    contains : Str, Str -> Filter
    contains = |attribute, value|
        Substrings({ attribute, initial: None, any: [value], final: None })

    ## `(attr=value*)`
    starts_with : Str, Str -> Filter
    starts_with = |attribute, value|
        Substrings({ attribute, initial: Some(value), any: [], final: None })

    ## `(attr=*value)`
    ends_with : Str, Str -> Filter
    ends_with = |attribute, value|
        Substrings({ attribute, initial: None, any: [], final: Some(value) })

    ## Full substring control.
    substrings : Str, [None, Some(Str)], List(Str), [None, Some(Str)] -> Filter
    substrings = |attribute, initial, any, final|
        Substrings({ attribute, initial, any, final })

    ## Extensible match `(attr:rule:=value)` / `(:dn:rule:=value)`.
    extensible : {
        matching_rule : [None, Some(Str)],
        attribute : [None, Some(Str)],
        value : Str,
        dn_attributes : Bool,
    } -> Filter
    extensible = |opts|
        ExtensibleMatch(opts)

    ## Serialize back to an RFC 4515 string.
    to_str : Filter -> Str
    to_str = |filter| filter_to_str(filter)

    ## Encode a filter to BER bytes (without an outer LDAPMessage).
    encode : Filter -> List(U8)
    encode = |filter| encode_filter(filter)

    ParseErr : [
        Empty,
        Unexpected(U8),
        Unclosed,
        TrailingJunk,
        EmptyAttribute,
        BadEscape,
        BadUtf8({ problem : Utf8Problem, index : U64 }),
    ]

    ## Parse an RFC 4515 filter string, e.g. `(cn=alice)` or `(&(ou=IT)(cn=a*))`.
    parse : Str -> Try(Filter, ParseErr)
    parse = |text| {
        bytes = Str.to_utf8(text)
        if List.is_empty(bytes) {
            Err(Empty)
        } else {
            { filter, rest } = parse_filter(bytes) ? |e| e
            if List.is_empty(rest) {
                Ok(filter)
            } else {
                Err(TrailingJunk)
            }
        }
    }
}

encode_filter : Filter -> List(U8)
encode_filter = |filter| {
    match filter {
        And(filters) =>
            Ber.encode_context_constructed(0, List.map(filters, encode_filter))
        Or(filters) =>
            Ber.encode_context_constructed(1, List.map(filters, encode_filter))
        Not(inner) =>
            Ber.encode_context_constructed(2, [encode_filter(inner)])
        EqualityMatch({ attribute, value }) =>
            Ber.encode_context_constructed(
                3,
                [Ber.encode_octet_str(attribute), Ber.encode_octet_str(value)],
            )
        Substrings({ attribute, initial, any, final }) => {
            parts = substring_parts(initial, any, final)
            Ber.encode_context_constructed(
                4,
                [Ber.encode_octet_str(attribute), Ber.encode_sequence(parts)],
            )
        }
        GreaterOrEqual({ attribute, value }) =>
            Ber.encode_context_constructed(
                5,
                [Ber.encode_octet_str(attribute), Ber.encode_octet_str(value)],
            )
        LessOrEqual({ attribute, value }) =>
            Ber.encode_context_constructed(
                6,
                [Ber.encode_octet_str(attribute), Ber.encode_octet_str(value)],
            )
        Present(attribute) =>
            Ber.encode_context_primitive(7, Str.to_utf8(attribute))
        ApproxMatch({ attribute, value }) =>
            Ber.encode_context_constructed(
                8,
                [Ber.encode_octet_str(attribute), Ber.encode_octet_str(value)],
            )
        ExtensibleMatch({ matching_rule, attribute, value, dn_attributes }) => {
            parts = extensible_parts(matching_rule, attribute, value, dn_attributes)
            Ber.encode_context_constructed(9, parts)
        }
    }
}

substring_parts : [None, Some(Str)], List(Str), [None, Some(Str)] -> List(List(U8))
substring_parts = |initial, any, final| {
    var $parts = []
    match initial {
        Some(s) => {
            $parts = List.append($parts, Ber.encode_context_primitive(0, Str.to_utf8(s)))
        }
        None => {}
    }
    for chunk in any {
        $parts = List.append($parts, Ber.encode_context_primitive(1, Str.to_utf8(chunk)))
    }
    match final {
        Some(s) => {
            $parts = List.append($parts, Ber.encode_context_primitive(2, Str.to_utf8(s)))
        }
        None => {}
    }
    $parts
}

extensible_parts : [None, Some(Str)], [None, Some(Str)], Str, Bool -> List(List(U8))
extensible_parts = |matching_rule, attribute, value, dn_attributes| {
    var $parts = []
    match matching_rule {
        Some(rule) => {
            $parts = List.append($parts, Ber.encode_context_primitive(1, Str.to_utf8(rule)))
        }
        None => {}
    }
    match attribute {
        Some(attr) => {
            $parts = List.append($parts, Ber.encode_context_primitive(2, Str.to_utf8(attr)))
        }
        None => {}
    }
    $parts = List.append($parts, Ber.encode_context_primitive(3, Str.to_utf8(value)))
    if dn_attributes {
        $parts = List.append($parts, Ber.encode_context_primitive(4, [0xFF]))
    } else {
        {}
    }
    $parts
}

filter_to_str : Filter -> Str
filter_to_str = |filter| {
    match filter {
        And(filters) => "(&${Str.join_with(List.map(filters, filter_to_str), "")})"
        Or(filters) => "(|${Str.join_with(List.map(filters, filter_to_str), "")})"
        Not(inner) => "(!${filter_to_str(inner)})"
        EqualityMatch({ attribute, value }) => "(${attribute}=${Dn.escape_filter(value)})"
        GreaterOrEqual({ attribute, value }) => "(${attribute}>=${Dn.escape_filter(value)})"
        LessOrEqual({ attribute, value }) => "(${attribute}<=${Dn.escape_filter(value)})"
        Present(attribute) => "(${attribute}=*)"
        ApproxMatch({ attribute, value }) => "(${attribute}~=${Dn.escape_filter(value)})"
        Substrings({ attribute, initial, any, final }) =>
            "(${attribute}=${substr_pattern(initial, any, final)})"
        ExtensibleMatch({ matching_rule, attribute, value, dn_attributes }) => {
            dn = if dn_attributes { ":dn" } else { "" }
            rule =
                match matching_rule {
                    Some(r) => ":${r}"
                    None => ""
                }
            attr =
                match attribute {
                    Some(a) => a
                    None => ""
                }
            "(${attr}${dn}${rule}:=${Dn.escape_filter(value)})"
        }
    }
}

substr_pattern : [None, Some(Str)], List(Str), [None, Some(Str)] -> Str
substr_pattern = |initial, any, final| {
    init =
        match initial {
            Some(s) => Dn.escape_filter(s)
            None => ""
        }
    mid = Str.join_with(List.map(any, |s| Dn.escape_filter(s)), "*")
    fin =
        match final {
            Some(s) => Dn.escape_filter(s)
            None => ""
        }
    # Always surround any-parts with *; empty ends still produce leading/trailing *
    if List.is_empty(any) and initial == None and final == None {
        "*"
    } else if List.is_empty(any) {
        "${init}*${fin}"
    } else {
        "${init}*${mid}*${fin}"
    }
}

expect Filter.encode(Filter.eq("cn", "alice")) == [
    0xA3,
    0x0B,
    0x04,
    0x02,
    0x63,
    0x6E,
    0x04,
    0x05,
    0x61,
    0x6C,
    0x69,
    0x63,
    0x65,
]
expect Filter.encode(Filter.present("objectClass")) == [
    0x87,
    0x0B,
    0x6F,
    0x62,
    0x6A,
    0x65,
    0x63,
    0x74,
    0x43,
    0x6C,
    0x61,
    0x73,
    0x73,
]

parse_filter : List(U8) -> Try({ filter : Filter, rest : List(U8) }, Filter.ParseErr)
parse_filter = |bytes| {
    match bytes {
        ['(', .. as after] => {
            { filter, rest } = parse_filtercomp(after) ? |e| e
            match rest {
                [')', .. as rest2] => Ok({ filter, rest: rest2 })
                [] => Err(Unclosed)
                [b, ..] => Err(Unexpected(b))
            }
        }
        [] => Err(Empty)
        [b, ..] => Err(Unexpected(b))
    }
}

parse_filtercomp : List(U8) -> Try({ filter : Filter, rest : List(U8) }, Filter.ParseErr)
parse_filtercomp = |bytes| {
    match bytes {
        ['&', .. as after] => {
            { filters, rest } = parse_filterlist(after) ? |e| e
            Ok({ filter: And(filters), rest })
        }
        ['|', .. as after] => {
            { filters, rest } = parse_filterlist(after) ? |e| e
            Ok({ filter: Or(filters), rest })
        }
        ['!', .. as after] => {
            { filter, rest } = parse_filter(after) ? |e| e
            Ok({ filter: Not(filter), rest })
        }
        _ => parse_item(bytes)
    }
}

parse_filterlist : List(U8) -> Try({ filters : List(Filter), rest : List(U8) }, Filter.ParseErr)
parse_filterlist = |bytes| {
    var $remaining = bytes
    var $filters = []
    var $done = False
    while !$done {
        match $remaining {
            ['(', ..] => {
                { filter, rest } = parse_filter($remaining) ? |e| e
                $filters = List.append($filters, filter)
                $remaining = rest
            }
            _ => {
                $done = True
            }
        }
    }
    Ok({ filters: $filters, rest: $remaining })
}

parse_item : List(U8) -> Try({ filter : Filter, rest : List(U8) }, Filter.ParseErr)
parse_item = |bytes| {
    match find_colon_eq(bytes) {
        Some(idx) => parse_extensible_item(bytes, idx)
        None => parse_simple_item(bytes)
    }
}

parse_simple_item : List(U8) -> Try({ filter : Filter, rest : List(U8) }, Filter.ParseErr)
parse_simple_item = |bytes| {
    { attr, rest: after_attr } = read_attribute(bytes) ? |e| e
    match after_attr {
        ['=', '*', .. as rest] => Ok({ filter: Present(attr), rest })
        ['~', '=', .. as after] => {
            { value, rest } = read_assertion_value(after) ? |e| e
            Ok({ filter: ApproxMatch({ attribute: attr, value }), rest })
        }
        ['>', '=', .. as after] => {
            { value, rest } = read_assertion_value(after) ? |e| e
            Ok({ filter: GreaterOrEqual({ attribute: attr, value }), rest })
        }
        ['<', '=', .. as after] => {
            { value, rest } = read_assertion_value(after) ? |e| e
            Ok({ filter: LessOrEqual({ attribute: attr, value }), rest })
        }
        ['=', .. as after] => {
            { value, rest } = read_assertion_value(after) ? |e| e
            if Str.contains(value, "*") {
                Ok({ filter: substring_filter(attr, value), rest })
            } else {
                Ok({ filter: EqualityMatch({ attribute: attr, value }), rest })
            }
        }
        [] => Err(Unclosed)
        [b, ..] => Err(Unexpected(b))
    }
}

## Index of `:=` before a closing `)`, if any.
find_colon_eq : List(U8) -> [None, Some(U64)]
find_colon_eq = |bytes| {
    var $i = 0.U64
    var $found = None
    var $done = False
    while !$done and $i + 1 < List.len(bytes) {
        match List.get(bytes, $i) {
            Ok(')') => {
                $done = True
            }
            Ok(':') => {
                match List.get(bytes, $i + 1) {
                    Ok('=') => {
                        $found = Some($i)
                        $done = True
                    }
                    _ => {
                        $i = $i + 1
                    }
                }
            }
            _ => {
                $i = $i + 1
            }
        }
    }
    $found
}

parse_extensible_item : List(U8), U64 -> Try({ filter : Filter, rest : List(U8) }, Filter.ParseErr)
parse_extensible_item = |bytes, idx| {
    left = List.sublist(bytes, { start: 0, len: idx })
    after = List.drop_first(bytes, idx + 2) # skip :=
    { value, rest } = read_assertion_value(after) ? |e| e
    left_str = Str.from_utf8(left) ? |e| e
    { matching_rule, attribute, dn_attributes } = split_extensible_left(left_str)
    Ok(
        {
            filter: ExtensibleMatch({ matching_rule, attribute, value, dn_attributes }),
            rest,
        },
    )
}

## Parse `attr[:dn][:rule]` / `[:dn]:rule` left-hand side of extensible match.
split_extensible_left : Str -> { matching_rule : [None, Some(Str)], attribute : [None, Some(Str)], dn_attributes : Bool }
split_extensible_left = |left| {
    parts = split_colon(left)
    match parts {
        [] => { matching_rule: None, attribute: None, dn_attributes: False }
        [attr] => { matching_rule: None, attribute: some_nonempty(attr), dn_attributes: False }
        [attr, rule] => {
            if attr == "" {
                { matching_rule: Some(rule), attribute: None, dn_attributes: False }
            } else if rule == "dn" {
                { matching_rule: None, attribute: Some(attr), dn_attributes: True }
            } else {
                { matching_rule: Some(rule), attribute: Some(attr), dn_attributes: False }
            }
        }
        [attr, "dn", rule] => {
            { matching_rule: Some(rule), attribute: some_nonempty(attr), dn_attributes: True }
        }
        [attr, mid, rule] => {
            # fallback: treat mid as dn if "dn"
            if mid == "dn" {
                { matching_rule: Some(rule), attribute: some_nonempty(attr), dn_attributes: True }
            } else {
                { matching_rule: Some(rule), attribute: some_nonempty(attr), dn_attributes: False }
            }
        }
        [attr, .. as rest] => {
            # take last as rule, detect dn in middle
            rule = match List.last(rest) {
                Ok(r) => r
                Err(_) => ""
            }
            has_dn = List.any(rest, |p| p == "dn")
            { matching_rule: some_nonempty(rule), attribute: some_nonempty(attr), dn_attributes: has_dn }
        }
    }
}

some_nonempty : Str -> [None, Some(Str)]
some_nonempty = |s| if Str.is_empty(s) { None } else { Some(s) }

split_colon : Str -> List(Str)
split_colon = |s| {
    bytes = Str.to_utf8(s)
    var $acc = []
    var $cur = []
    for b in bytes {
        if b == ':' {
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

read_attribute : List(U8) -> Try({ attr : Str, rest : List(U8) }, Filter.ParseErr)
read_attribute = |bytes| {
    var $i = 0.U64
    var $done = False
    while !$done and $i < List.len(bytes) {
        match List.get(bytes, $i) {
            Ok(b) if is_attr_byte(b) => {
                $i = $i + 1
            }
            _ => {
                $done = True
            }
        }
    }
    if $i == 0 {
        Err(EmptyAttribute)
    } else {
        raw = List.sublist(bytes, { start: 0, len: $i })
        attr = Str.from_utf8(raw) ? |e| e
        Ok({ attr, rest: List.drop_first(bytes, $i) })
    }
}

is_attr_byte : U8 -> Bool
is_attr_byte = |b| {
    (b >= 'a' and b <= 'z')
    or (b >= 'A' and b <= 'Z')
    or (b >= '0' and b <= '9')
    or b == '-'
    or b == '.'
    or b == ';'
}

read_assertion_value : List(U8) -> Try({ value : Str, rest : List(U8) }, Filter.ParseErr)
read_assertion_value = |bytes| {
    var $out = []
    var $remaining = bytes
    var $done = False
    while !$done {
        match $remaining {
            [] => {
                $done = True
            }
            [')', ..] => {
                $done = True
            }
            ['\\', hi, lo, .. as rest] => {
                decoded = decode_hex_escape(hi, lo) ? |e| e
                $out = List.append($out, decoded)
                $remaining = rest
            }
            ['\\', ..] => {
                $done = True
                # Will surface as BadEscape below if incomplete - mark via empty remaining trick
            }
            [b, .. as rest] => {
                $out = List.append($out, b)
                $remaining = rest
            }
        }
    }
    # Incomplete escape: remaining starts with lone backslash
    match $remaining {
        ['\\', ..] => Err(BadEscape)
        _ => {
            value = Str.from_utf8($out) ? |e| e
            Ok({ value, rest: $remaining })
        }
    }
}

decode_hex_escape : U8, U8 -> Try(U8, Filter.ParseErr)
decode_hex_escape = |hi, lo| {
    h = hex_val(hi) ? |_| BadEscape
    l = hex_val(lo) ? |_| BadEscape
    Ok(U8.bitwise_or(U8.shl_wrap(h, 4), l))
}

hex_val : U8 -> Try(U8, [Bad])
hex_val = |b| {
    if b >= '0' and b <= '9' {
        Ok(b - '0')
    } else if b >= 'a' and b <= 'f' {
        Ok(b - 'a' + 10)
    } else if b >= 'A' and b <= 'F' {
        Ok(b - 'A' + 10)
    } else {
        Err(Bad)
    }
}

substring_filter : Str, Str -> Filter
substring_filter = |attribute, pattern| rebuild_substrings(attribute, split_star(pattern))

## parts from splitting on '*': ["al", "ice", ""] for "al*ice*"
rebuild_substrings : Str, List(Str) -> Filter
rebuild_substrings = |attribute, parts| {
    match parts {
        [] => Present(attribute)
        [only] => {
            if Str.is_empty(only) {
                Present(attribute)
            } else {
                EqualityMatch({ attribute, value: only })
            }
        }
        _ => {
            first = match List.first(parts) {
                Ok(v) => v
                Err(_) => ""
            }
            last = match List.last(parts) {
                Ok(v) => v
                Err(_) => ""
            }
            middle =
                if List.len(parts) <= 2 {
                    []
                } else {
                    List.sublist(parts, { start: 1, len: List.len(parts) - 2 })
                }
            any = List.drop_if(middle, Str.is_empty)
            initial = if Str.is_empty(first) { None } else { Some(first) }
            final = if Str.is_empty(last) { None } else { Some(last) }
            Substrings({ attribute, initial, any, final })
        }
    }
}

split_star : Str -> List(Str)
split_star = |s| {
    bytes = Str.to_utf8(s)
    var $acc = []
    var $current = []
    for b in bytes {
        if b == '*' {
            chunk = match Str.from_utf8($current) {
                Ok(str) => str
                Err(_) => ""
            }
            $acc = List.append($acc, chunk)
            $current = []
        } else {
            $current = List.append($current, b)
        }
    }
    last = match Str.from_utf8($current) {
        Ok(str) => str
        Err(_) => ""
    }
    List.append($acc, last)
}

expect Filter.parse("(cn=alice)") == Ok(Filter.eq("cn", "alice"))
expect Filter.parse("(objectClass=*)") == Ok(Filter.present("objectClass"))
expect Filter.parse("(&(ou=IT)(cn=alice))") == Ok(Filter.all_of([Filter.eq("ou", "IT"), Filter.eq("cn", "alice")]))
expect {
    match Filter.parse("(cn=al*ice)") {
        Ok(Substrings({ attribute: "cn", initial: Some("al"), any: [], final: Some("ice") })) => True
        _ => False
    }
}
expect Filter.to_str(Filter.eq("cn", "a*b")) == "(cn=a\\2ab)"
expect Filter.to_str(Filter.contains("cn", "ho")) == "(cn=*ho*)"
expect Filter.to_str(Filter.starts_with("cn", "ho")) == "(cn=ho*)"
expect Filter.parse(Filter.to_str(Filter.all_of([Filter.eq("a", "1"), Filter.present("b")])))
    == Ok(Filter.all_of([Filter.eq("a", "1"), Filter.present("b")]))
expect {
    match Filter.parse("(userAccountControl:1.2.840.113556.1.4.803:=2)") {
        Ok(
            ExtensibleMatch(
                {
                    matching_rule: Some("1.2.840.113556.1.4.803"),
                    attribute: Some("userAccountControl"),
                    value: "2",
                    dn_attributes: False,
                },
            ),
        ) => True
        _ => False
    }
}
