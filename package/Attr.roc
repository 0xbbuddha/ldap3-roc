## Attribute description helpers (`type;option;range=0-1499`).
Attr := {
    type : Str,
    options : List(Str),
}.{
    ## Split `member;range=0-1499` -> type + options (case-preserving).
    parse : Str -> Attr
    parse = |desc| {
        parts = split_semi(desc)
        match parts {
            [type, .. as options] => { type, options }
            [] => { type: desc, options: [] }
        }
    }

    ## Base type only (`member;range=0-1499` -> `member`).
    base_type : Str -> Str
    base_type = |desc| (Attr.parse(desc)).type

    ## Reconstruct `type;opt;opt`.
    to_str : Attr -> Str
    to_str = |attr| {
        if List.is_empty(attr.options) {
            attr.type
        } else {
            Str.join_with(List.prepend(attr.options, attr.type), ";")
        }
    }

    ## `Some({ low, high })` when an option is `range=N-M` or `range=N-*`.
    range_of : Attr -> [None, Some({ low : U64, high : [Finite(U64), Open] })]
    range_of = |attr| {
        List.fold(
            attr.options,
            None,
            |acc, opt| {
                match acc {
                    Some(_) => acc
                    None => parse_range_opt(opt)
                }
            },
        )
    }

    ## Build `attr;range=low-high` request name.
    with_range : Str, U64, U64 -> Str
    with_range = |attr_type, low, high| "${attr_type};range=${U64.to_str(low)}-${U64.to_str(high)}"

    ## Build `attr;range=low-*` (ask for remaining).
    with_range_open : Str, U64 -> Str
    with_range_open = |attr_type, low| "${attr_type};range=${U64.to_str(low)}-*"
}

parse_range_opt : Str -> [None, Some({ low : U64, high : [Finite(U64), Open] })]
parse_range_opt = |opt| {
    if !Str.starts_with(opt, "range=") {
        None
    } else {
        rest = drop_prefix(opt, "range=")
        { left, right } = split_once(rest, '-')
        match U64.from_str(left) {
            Err(_) => None
            Ok(low) => {
                if right == "*" {
                    Some({ low, high: Open })
                } else {
                    match U64.from_str(right) {
                        Ok(high) => Some({ low, high: Finite(high) })
                        Err(_) => None
                    }
                }
            }
        }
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
    var $i = 0.U64
    var $found = None
    for b in bytes {
        if $found == None and b == sep {
            $found = Some($i)
        }
        $i = $i + 1
    }
    match $found {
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

split_semi : Str -> List(Str)
split_semi = |s| {
    bytes = Str.to_utf8(s)
    var $acc = []
    var $cur = []
    for b in bytes {
        if b == ';' {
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

expect Attr.base_type("member;range=0-1499") == "member"
expect Attr.with_range("member", 0, 1499) == "member;range=0-1499"
expect {
    a = Attr.parse("member;range=0-1499")
    Attr.range_of(a) == Some({ low: 0, high: Finite(1499) })
}
expect {
    a = Attr.parse("member;range=1500-*")
    Attr.range_of(a) == Some({ low: 1500, high: Open })
}
