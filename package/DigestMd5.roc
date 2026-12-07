## SASL DIGEST-MD5 challenge/response (RFC 2831) for LDAP binds.
import Md5

DigestMd5 := [Challenge, Response].{
    Challenge : {
        realm : Str,
        nonce : Str,
        qop : Str,
        charset : Str,
        algorithm : Str,
    }

    ## Parse `key="value"` pairs from a server challenge string.
    parse_challenge : Str -> Try(Challenge, [MissingRealm, MissingNonce, BadUtf8])
    parse_challenge = |text| {
        pairs = parse_pairs(text)
        realm = get_pair(pairs, "realm") ? |_| MissingRealm
        nonce = get_pair(pairs, "nonce") ? |_| MissingNonce
        qop = match get_pair(pairs, "qop") {
            Ok(v) => first_qop(v)
            Err(_) => "auth"
        }
        charset = match get_pair(pairs, "charset") {
            Ok(v) => v
            Err(_) => "utf-8"
        }
        algorithm = match get_pair(pairs, "algorithm") {
            Ok(v) => v
            Err(_) => "md5-sess"
        }
        Ok({ realm, nonce, qop, charset, algorithm })
    }

    ## Build the client response bytes (UTF-8).
    build_response : {
        username : Str,
        password : Str,
        digest_uri : Str,
        cnonce : Str,
        nc : Str,
        challenge : Challenge,
    } -> Str
    build_response = |opts| {
        ch = opts.challenge
        ha1_bin = Md5.hash(Str.to_utf8("${opts.username}:${ch.realm}:${opts.password}"))
        ha1 =
            if ch.algorithm == "md5-sess" {
                Md5.hash(List.concat(List.concat(ha1_bin, Str.to_utf8(":${ch.nonce}:")), Str.to_utf8(opts.cnonce)))
            } else {
                ha1_bin
            }
        ha1_hex = Md5.to_hex(ha1)
        a2 = "AUTHENTICATE:${opts.digest_uri}"
        ha2_hex = Md5.hash_str_hex(a2)
        response_hex =
            Md5.hash_str_hex("${ha1_hex}:${ch.nonce}:${opts.nc}:${opts.cnonce}:${ch.qop}:${ha2_hex}")
        charset_part =
            if ch.charset != "" {
                ",charset=${ch.charset}"
            } else {
                ""
            }
        "username=\"${opts.username}\",realm=\"${ch.realm}\",nonce=\"${ch.nonce}\",cnonce=\"${opts.cnonce}\",nc=${opts.nc},qop=${ch.qop},digest-uri=\"${opts.digest_uri}\",response=${response_hex}${charset_part}"
    }
}

parse_pairs : Str -> List({ key : Str, value : Str })
parse_pairs = |text| {
    # Split on commas not inside quotes - simplified scanner on bytes.
    bytes = Str.to_utf8(text)
    var $pairs = []
    var $key = []
    var $val = []
    var $phase = Key # Key | Val | ValQuote
    var $i = 0.U64
    while $i < List.len(bytes) {
        b = match List.get(bytes, $i) {
            Ok(v) => v
            Err(_) => 0
        }
        match $phase {
            Key => {
                if b == '=' {
                    $phase = Val
                } else if b != ' ' and b != '\t' {
                    $key = List.append($key, b)
                } else {
                    {}
                }
            }
            Val => {
                if b == '"' {
                    $phase = ValQuote
                } else if b == ',' {
                    $pairs = push_pair($pairs, $key, $val)
                    $key = []
                    $val = []
                    $phase = Key
                } else if b != ' ' {
                    $val = List.append($val, b)
                } else {
                    {}
                }
            }
            ValQuote => {
                if b == '"' {
                    # peek next non-space should be comma or end - absorb until comma in Key phase next
                    $pairs = push_pair($pairs, $key, $val)
                    $key = []
                    $val = []
                    $phase = AfterQuote
                } else {
                    $val = List.append($val, b)
                }
            }
            AfterQuote => {
                if b == ',' {
                    $phase = Key
                } else {
                    {}
                }
            }
        }
        $i = $i + 1
    }
    # trailing unquoted value
    if !List.is_empty($key) {
        push_pair($pairs, $key, $val)
    } else {
        $pairs
    }
}

Phase : [Key, Val, ValQuote, AfterQuote]

push_pair : List({ key : Str, value : Str }), List(U8), List(U8) -> List({ key : Str, value : Str })
push_pair = |pairs, key_bytes, val_bytes| {
    key = match Str.from_utf8(key_bytes) {
        Ok(s) => s
        Err(_) => ""
    }
    value = match Str.from_utf8(val_bytes) {
        Ok(s) => s
        Err(_) => ""
    }
    List.append(pairs, { key, value })
}

get_pair : List({ key : Str, value : Str }), Str -> Try(Str, [Missing])
get_pair = |pairs, want| {
    match List.keep_if(pairs, |p| p.key == want) {
        [p, ..] => Ok(p.value)
        [] => Err(Missing)
    }
}

first_qop : Str -> Str
first_qop = |qop| {
    # qop may be `auth,auth-int` or `"auth,auth-int"` already unquoted
    bytes = Str.to_utf8(qop)
    var $out = []
    var $done = False
    for b in bytes {
        if !$done {
            if b == ',' {
                $done = True
            } else {
                $out = List.append($out, b)
            }
        } else {
            {}
        }
    }
    match Str.from_utf8($out) {
        Ok(s) => s
        Err(_) => "auth"
    }
}

expect {
    ch = DigestMd5.parse_challenge("realm=\"NORTH.SEVENKINGDOMS.LOCAL\",nonce=\"abc123\",qop=\"auth\",charset=utf-8,algorithm=md5-sess")
    match ch {
        Ok({ realm, nonce, qop, algorithm, charset: _ }) =>
            realm == "NORTH.SEVENKINGDOMS.LOCAL" and nonce == "abc123" and qop == "auth" and algorithm == "md5-sess"
        Err(_) => False
    }
}
