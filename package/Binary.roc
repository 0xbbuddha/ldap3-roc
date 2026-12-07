## Hex helpers for binary LDAP / AD attributes.
Binary := [Hex].{
    to_hex : List(U8) -> Str
    to_hex = |bytes| Str.join_with(List.map(bytes, byte_hex), "")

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

expect Binary.to_hex([0xDE, 0xAD]) == "dead"
expect Binary.from_hex("0A0f") == Ok([0x0A, 0x0F])
