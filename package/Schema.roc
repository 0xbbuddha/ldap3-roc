## Lightweight schema string parsers (objectClass / attributeType definitions).
import Entry

Schema := [ObjectClass, AttributeType].{
    ObjectClass : {
        oid : Str,
        names : List(Str),
        kind : [Abstract, Structural, Auxiliary, Unknown],
        superiors : List(Str),
        must : List(Str),
        may : List(Str),
        raw : Str,
    }

    AttributeType : {
        oid : Str,
        names : List(Str),
        syntax : [None, Some(Str)],
        single_value : Bool,
        raw : Str,
    }

    ## Parse one `objectClasses` value from subschema.
    parse_object_class : Str -> ObjectClass
    parse_object_class = |raw| {
        oid = first_token_after_paren(raw)
        names = extract_name_list(raw)
        kind =
            if contains_word(raw, "ABSTRACT") {
                Abstract
            } else if contains_word(raw, "STRUCTURAL") {
                Structural
            } else if contains_word(raw, "AUXILIARY") {
                Auxiliary
            } else {
                Unknown
            }
        {
            oid,
            names,
            kind,
            superiors: extract_kw_list(raw, "SUP"),
            must: extract_kw_list(raw, "MUST"),
            may: extract_kw_list(raw, "MAY"),
            raw,
        }
    }

    ## Parse one `attributeTypes` value from subschema.
    parse_attribute_type : Str -> AttributeType
    parse_attribute_type = |raw| {
        {
            oid: first_token_after_paren(raw),
            names: extract_name_list(raw),
            syntax: extract_quoted_after(raw, "SYNTAX"),
            single_value: contains_word(raw, "SINGLE-VALUE"),
            raw,
        }
    }

    ## Collect objectClasses from a subschema entry.
    object_classes_of : Entry -> List(ObjectClass)
    object_classes_of = |entry|
        List.map(Entry.get_values(entry, "objectClasses"), Schema.parse_object_class)

    ## Collect attributeTypes from a subschema entry.
    attribute_types_of : Entry -> List(AttributeType)
    attribute_types_of = |entry|
        List.map(Entry.get_values(entry, "attributeTypes"), Schema.parse_attribute_type)

    ## Find an objectClass by NAME (case-insensitive).
    find_object_class : List(ObjectClass), Str -> [None, Some(ObjectClass)]
    find_object_class = |classes, name| {
        needle = ascii_lower(name)
        List.fold(
            classes,
            None,
            |acc, oc| {
                match acc {
                    Some(_) => acc
                    None => {
                        if List.any(oc.names, |n| ascii_lower(n) == needle) {
                            Some(oc)
                        } else {
                            None
                        }
                    }
                }
            },
        )
    }

    ## Attributes commonly requested for a subschemaSubentry read.
    attributes : List(Str)
    attributes = [
        "objectClasses",
        "attributeTypes",
        "ldapSyntaxes",
        "matchingRules",
        "matchingRuleUse",
        "dITContentRules",
        "dITStructureRules",
        "nameForms",
        "createTimestamp",
        "modifyTimestamp",
    ]
}

first_token_after_paren : Str -> Str
first_token_after_paren = |raw| {
    bytes = Str.to_utf8(raw)
    var $started = False
    var $cur = []
    var $done = False
    for b in bytes {
        if !$done {
            if !$started {
                if b == '(' {
                    $started = True
                }
            } else if b == ' ' or b == '\t' or b == '\n' {
                if !List.is_empty($cur) {
                    $done = True
                }
            } else {
                $cur = List.append($cur, b)
            }
        }
    }
    match Str.from_utf8($cur) {
        Ok(s) => s
        Err(_) => ""
    }
}

extract_name_list : Str -> List(Str)
extract_name_list = |raw| {
    match find_kw(raw, "NAME") {
        None => []
        Some(rest) => parse_name_payload(rest)
    }
}

extract_kw_list : Str, Str -> List(Str)
extract_kw_list = |raw, kw| {
    match find_kw(raw, kw) {
        None => []
        Some(rest) => parse_name_payload(rest)
    }
}

extract_quoted_after : Str, Str -> [None, Some(Str)]
extract_quoted_after = |raw, kw| {
    match find_kw(raw, kw) {
        None => None
        Some(rest) => {
            match parse_name_payload(rest) {
                [first, ..] => Some(first)
                [] => None
            }
        }
    }
}

## After KEYWORD, parse `'x'` or `( 'a' $ 'b' )` or bare token.
parse_name_payload : Str -> List(Str)
parse_name_payload = |rest| {
    trimmed = trim_left(rest)
    bytes = Str.to_utf8(trimmed)
    match bytes {
        [] => []
        [40, ..] => parse_paren_names(trimmed) # '('
        [39, ..] => {
            match take_quoted(trimmed) {
                Some({ value, rest: _ }) => [value]
                None => []
            }
        }
        _ => {
            tok = take_token(trimmed)
            if Str.is_empty(tok) {
                []
            } else {
                [tok]
            }
        }
    }
}

parse_paren_names : Str -> List(Str)
parse_paren_names = |s| {
    bytes = Str.to_utf8(s)
    var $acc = []
    var $in_quote = False
    var $cur = []
    var $started = False
    var $done = False
    for b in bytes {
        if !$done {
            if !$started {
                if b == '(' {
                    $started = True
                }
            } else if $in_quote {
                if b == '\'' {
                    if !List.is_empty($cur) {
                        name = match Str.from_utf8($cur) {
                            Ok(x) => x
                            Err(_) => ""
                        }
                        if !Str.is_empty(name) {
                            $acc = List.append($acc, name)
                        }
                        $cur = []
                    }
                    $in_quote = False
                } else {
                    $cur = List.append($cur, b)
                }
            } else if b == '\'' {
                if !List.is_empty($cur) {
                    name = match Str.from_utf8($cur) {
                        Ok(x) => x
                        Err(_) => ""
                    }
                    if !Str.is_empty(name) {
                        $acc = List.append($acc, name)
                    }
                    $cur = []
                }
                $in_quote = True
            } else if b == ')' {
                if !List.is_empty($cur) {
                    name = match Str.from_utf8($cur) {
                        Ok(x) => x
                        Err(_) => ""
                    }
                    if !Str.is_empty(name) {
                        $acc = List.append($acc, name)
                    }
                    $cur = []
                }
                $done = True
            } else if b == '$' or b == ' ' or b == '\t' or b == '\n' {
                if !List.is_empty($cur) {
                    name = match Str.from_utf8($cur) {
                        Ok(x) => x
                        Err(_) => ""
                    }
                    if !Str.is_empty(name) {
                        $acc = List.append($acc, name)
                    }
                    $cur = []
                }
            } else {
                $cur = List.append($cur, b)
            }
        }
    }
    if !List.is_empty($cur) {
        name = match Str.from_utf8($cur) {
            Ok(x) => x
            Err(_) => ""
        }
        if !Str.is_empty(name) {
            $acc = List.append($acc, name)
        }
    }
    $acc
}

take_quoted : Str -> [None, Some({ value : Str, rest : Str })]
take_quoted = |s| {
    bytes = Str.to_utf8(s)
    match bytes {
        [39, .. as after] => {
            var $cur = []
            var $done = False
            var $rest_bytes = []
            var $seen_end = False
            for b in after {
                if !$done {
                    if b == '\'' {
                        $done = True
                        $seen_end = True
                    } else {
                        $cur = List.append($cur, b)
                    }
                } else {
                    $rest_bytes = List.append($rest_bytes, b)
                }
            }
            if $seen_end {
                value = match Str.from_utf8($cur) {
                    Ok(x) => x
                    Err(_) => ""
                }
                rest = match Str.from_utf8($rest_bytes) {
                    Ok(x) => x
                    Err(_) => ""
                }
                Some({ value, rest })
            } else {
                None
            }
        }
        _ => None
    }
}

take_token : Str -> Str
take_token = |s| {
    bytes = Str.to_utf8(s)
    var $cur = []
    var $done = False
    for b in bytes {
        if !$done {
            if b == ' ' or b == ')' or b == '\t' or b == '\n' {
                $done = True
            } else {
                $cur = List.append($cur, b)
            }
        }
    }
    match Str.from_utf8($cur) {
        Ok(x) => x
        Err(_) => ""
    }
}

find_kw : Str, Str -> [None, Some(Str)]
find_kw = |raw, kw| {
    hay = Str.to_utf8(raw)
    needle = Str.to_utf8(" ${kw} ")
    # also try start after '('
    match find_sub(hay, needle) {
        Some(i) => {
            rest = List.drop_first(hay, i + List.len(needle))
            match Str.from_utf8(rest) {
                Ok(s) => Some(s)
                Err(_) => None
            }
        }
        None => {
            match find_sub(hay, Str.to_utf8(" ${kw}")) {
                Some(i) => {
                    rest = List.drop_first(hay, i + 1 + List.len(Str.to_utf8(kw)))
                    match Str.from_utf8(rest) {
                        Ok(s) => Some(trim_left(s))
                        Err(_) => None
                    }
                }
                None => None
            }
        }
    }
}

find_sub : List(U8), List(U8) -> [None, Some(U64)]
find_sub = |hay, needle| {
    nlen = List.len(needle)
    hlen = List.len(hay)
    if nlen == 0 or nlen > hlen {
        None
    } else {
        var $i = 0.U64
        var $found = None
        while $i + nlen <= hlen {
            if $found == None {
                slice = List.sublist(hay, { start: $i, len: nlen })
                if slice == needle {
                    $found = Some($i)
                }
            }
            $i = $i + 1
        }
        $found
    }
}

contains_word : Str, Str -> Bool
contains_word = |raw, word| {
    padded = " ${raw} "
    needle = " ${word} "
    match find_sub(Str.to_utf8(padded), Str.to_utf8(needle)) {
        Some(_) => True
        None => False
    }
}

trim_left : Str -> Str
trim_left = |s| {
    bytes = Str.to_utf8(s)
    var $started = False
    var $out = []
    for b in bytes {
        if $started {
            $out = List.append($out, b)
        } else if b == ' ' or b == '\t' or b == '\n' {
            {}
        } else {
            $started = True
            $out = List.append($out, b)
        }
    }
    match Str.from_utf8($out) {
        Ok(x) => x
        Err(_) => s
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
    oc =
        Schema.parse_object_class(
            "( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) MAY ( userPassword $ telephoneNumber ) )",
        )
    oc.oid == "2.5.6.6"
        and oc.names == ["person"]
        and oc.kind == Structural
        and oc.superiors == ["top"]
        and oc.must == ["sn", "cn"]
}

expect {
    at =
        Schema.parse_attribute_type(
            "( 2.5.4.3 NAME 'cn' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
        )
    at.oid == "2.5.4.3" and at.names == ["cn"] and at.single_value == False
}
