## Active Directory range retrieval helpers (`attr;range=low-high`).
import Attr
import Entry

Ranged := [Helpers].{
    ## Find the first ranged attribute whose base type matches `attr_type`.
    find : Entry, Str -> [None, Some({ desc : Str, values : List(Str), low : U64, high : [Finite(U64), Open] })]
    find = |entry, attr_type| {
        needle = ascii_lower(attr_type)
        List.fold(
            entry.attributes,
            None,
            |acc, attr| {
                match acc {
                    Some(_) => acc
                    None => {
                        parsed = Attr.parse(attr.type)
                        if ascii_lower(parsed.type) == needle {
                            match Attr.range_of(parsed) {
                                Some({ low, high }) =>
                                    Some(
                                        {
                                            desc: attr.type,
                                            values: keep_utf8(attr.values),
                                            low,
                                            high,
                                        },
                                    )
                                None => None
                            }
                        } else {
                            None
                        }
                    }
                }
            },
        )
    }

    ## True when the server indicated more values remain (`high` is Finite).
    has_more : [Finite(U64), Open] -> Bool
    has_more = |high| {
        match high {
            Finite(_) => True
            Open => False
        }
    }

    ## Next attribute name to request after a ranged response.
    next_request : Str, { low : U64, high : [Finite(U64), Open] } -> [None, Some(Str)]
    next_request = |attr_type, { high, low: _ }| {
        match high {
            Finite(h) => Some(Attr.with_range_open(attr_type, h + 1))
            Open => None
        }
    }

    ## Collect all UTF-8 values for `attr_type`, including a non-ranged plain attr.
    values : Entry, Str -> List(Str)
    values = |entry, attr_type| {
        plain = Entry.get_values(entry, attr_type)
        if !List.is_empty(plain) {
            plain
        } else {
            match Ranged.find(entry, attr_type) {
                Some({ values: vs, desc: _, low: _, high: _ }) => vs
                None => []
            }
        }
    }
}

keep_utf8 : List(List(U8)) -> List(Str)
keep_utf8 = |values| List.keep_oks(List.map(values, Str.from_utf8), |x| x)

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
        Entry.empty("cn=g")
            .with_attribute("member;range=0-1", ["cn=a", "cn=b"])
    match Ranged.find(e, "member") {
        Some({ low, high, values, desc: _ }) =>
            low == 0 and high == Finite(1) and values == ["cn=a", "cn=b"] and Ranged.has_more(high)
        None => False
    }
}

expect Ranged.next_request("member", { low: 0, high: Finite(1499) }) == Some("member;range=1500-*")
expect Ranged.next_request("member", { low: 0, high: Open }) == None
