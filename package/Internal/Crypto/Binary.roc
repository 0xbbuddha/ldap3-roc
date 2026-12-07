## Hex / Base64 helpers for binary LDAP / AD / LDIF attributes.
Binary := [Hex, Base64].{
    to_hex : List(U8) -> Str
    to_hex = |bytes| Str.join_with(List.map(bytes, byte_hex), "")

    ## RFC 4648 Base64 (no newlines).
    to_base64 : List(U8) -> Str
    to_base64 = |bytes| {
        alphabet = Str.to_utf8("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
        var $out = []
        var $i = 0.U64
        n = List.len(bytes)
        while $i < n {
            b0 = U8.to_u32(at_bin(bytes, $i))
            has1 = $i + 1 < n
            has2 = $i + 2 < n
            b1 = if has1 { U8.to_u32(at_bin(bytes, $i + 1)) } else { 0 }
            b2 = if has2 { U8.to_u32(at_bin(bytes, $i + 2)) } else { 0 }
            triple = U32.bitwise_or(U32.bitwise_or(U32.shl_wrap(b0, 16), U32.shl_wrap(b1, 8)), b2)
            c0 = U32.to_u64(U32.bitwise_and(U32.shr_wrap(triple, 18), 0x3F))
            c1 = U32.to_u64(U32.bitwise_and(U32.shr_wrap(triple, 12), 0x3F))
            c2 = U32.to_u64(U32.bitwise_and(U32.shr_wrap(triple, 6), 0x3F))
            c3 = U32.to_u64(U32.bitwise_and(triple, 0x3F))
            $out = List.append($out, at_bin(alphabet, c0))
            $out = List.append($out, at_bin(alphabet, c1))
            $out =
                if has1 {
                    List.append($out, at_bin(alphabet, c2))
                } else {
                    List.append($out, '=')
                }
            $out =
                if has2 {
                    List.append($out, at_bin(alphabet, c3))
                } else {
                    List.append($out, '=')
                }
            $i = $i + 3
        }
        match Str.from_utf8($out) {
            Ok(s) => s
            Err(_) => ""
        }
    }

    ## Decode Base64 (ignores whitespace; rejects other garbage).
    from_base64 : Str -> Try(List(U8), [BadBase64])
    from_base64 = |s| {
        raw = List.keep_if(Str.to_utf8(s), |b| b != ' ' and b != '\n' and b != '\r' and b != '\t')
        if List.len(raw) % 4 != 0 {
            Err(BadBase64)
        } else {
            var $out = []
            var $i = 0.U64
            var $err = False
            while !$err and $i < List.len(raw) {
                v0 = b64_val(at_bin(raw, $i))
                v1 = b64_val(at_bin(raw, $i + 1))
                v2 = b64_val(at_bin(raw, $i + 2))
                v3 = b64_val(at_bin(raw, $i + 3))
                match (v0, v1, v2, v3) {
                    (Ok(a), Ok(b), Ok(c), Ok(d)) => {
                        triple =
                            U32.bitwise_or(
                                U32.bitwise_or(U32.shl_wrap(U8.to_u32(a), 18), U32.shl_wrap(U8.to_u32(b), 12)),
                                U32.bitwise_or(U32.shl_wrap(U8.to_u32(c), 6), U8.to_u32(d)),
                            )
                        $out = List.append($out, U32.to_u8_wrap(U32.shr_wrap(triple, 16)))
                        if at_bin(raw, $i + 2) != '=' {
                            $out = List.append($out, U32.to_u8_wrap(U32.bitwise_and(U32.shr_wrap(triple, 8), 0xFF)))
                        }
                        if at_bin(raw, $i + 3) != '=' {
                            $out = List.append($out, U32.to_u8_wrap(U32.bitwise_and(triple, 0xFF)))
                        }
                        $i = $i + 4
                    }
                    (Ok(a), Ok(b), Err(_), Err(_)) if at_bin(raw, $i + 2) == '=' and at_bin(raw, $i + 3) == '=' => {
                        triple = U32.bitwise_or(U32.shl_wrap(U8.to_u32(a), 18), U32.shl_wrap(U8.to_u32(b), 12))
                        $out = List.append($out, U32.to_u8_wrap(U32.shr_wrap(triple, 16)))
                        $i = $i + 4
                    }
                    (Ok(a), Ok(b), Ok(c), Err(_)) if at_bin(raw, $i + 3) == '=' => {
                        triple =
                            U32.bitwise_or(
                                U32.bitwise_or(U32.shl_wrap(U8.to_u32(a), 18), U32.shl_wrap(U8.to_u32(b), 12)),
                                U32.shl_wrap(U8.to_u32(c), 6),
                            )
                        $out = List.append($out, U32.to_u8_wrap(U32.shr_wrap(triple, 16)))
                        $out = List.append($out, U32.to_u8_wrap(U32.bitwise_and(U32.shr_wrap(triple, 8), 0xFF)))
                        $i = $i + 4
                    }
                    _ => {
                        $err = True
                    }
                }
            }
            if $err {
                Err(BadBase64)
            } else {
                Ok($out)
            }
        }
    }

    ## Decode even-length lowercase/uppercase hex into bytes.
    from_hex : Str -> Try(List(U8), [BadHex, OddLength])
    from_hex = |s| {
        bytes = Str.to_utf8(s)
        if List.len(bytes) % 2 != 0 {
            Err(OddLength)
        } else {
            var $out = []
            var $i = 0.U64
            var $err = False
            while !$err and $i < List.len(bytes) {
                hi = match List.get(bytes, $i) {
                    Ok(b) => b
                    Err(_) => 0
                }
                lo = match List.get(bytes, $i + 1) {
                    Ok(b) => b
                    Err(_) => 0
                }
                match decode_byte(hi, lo) {
                    Ok(v) => {
                        $out = List.append($out, v)
                        $i = $i + 2
                    }
                    Err(_) => {
                        $err = True
                    }
                }
            }
            if $err {
                Err(BadHex)
            } else {
                Ok($out)
            }
        }
    }
}

byte_hex : U8 -> Str
byte_hex = |b| {
    hi = U8.shr_wrap(b, 4)
    lo = U8.bitwise_and(b, 0x0F)
    "${nibble(hi)}${nibble(lo)}"
}

nibble : U8 -> Str
nibble = |n| {
    ch = if n < 10 { n + '0' } else { n - 10 + 'a' }
    match Str.from_utf8([ch]) {
        Ok(s) => s
        Err(_) => "?"
    }
}

decode_byte : U8, U8 -> Try(U8, [Bad])
decode_byte = |hi, lo| {
    h = hex_val(hi) ? |_| Bad
    l = hex_val(lo) ? |_| Bad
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

at_bin : List(U8), U64 -> U8
at_bin = |xs, i| {
    match List.get(xs, i) {
        Ok(v) => v
        Err(_) => 0
    }
}

b64_val : U8 -> Try(U8, [Bad])
b64_val = |b| {
    if b >= 'A' and b <= 'Z' {
        Ok(b - 'A')
    } else if b >= 'a' and b <= 'z' {
        Ok(b - 'a' + 26)
    } else if b >= '0' and b <= '9' {
        Ok(b - '0' + 52)
    } else if b == '+' {
        Ok(62)
    } else if b == '/' {
        Ok(63)
    } else {
        Err(Bad)
    }
}

expect Binary.to_hex([0xDE, 0xAD]) == "dead"
expect Binary.from_hex("0A0f") == Ok([0x0A, 0x0F])
expect Binary.to_base64([]) == ""
expect Binary.to_base64([0x4d, 0x61, 0x6e]) == "TWFu"
expect Binary.from_base64("TWFu") == Ok([0x4d, 0x61, 0x6e])
expect Binary.from_base64("TWE=") == Ok([0x4d, 0x61])
expect Binary.from_base64("TQ==") == Ok([0x4d])
