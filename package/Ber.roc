## Minimal BER (Basic Encoding Rules) codec used by LDAP (RFC 4511).
Ber := [Null].{
    encode_length : U64 -> List(U8)
    encode_length = |len| {
        if len < 128 {
            [U64.to_u8_wrap(len)]
        } else if len < 256 {
            [0x81, U64.to_u8_wrap(len)]
        } else if len < 65536 {
            hi = U64.to_u8_wrap(U64.shr_wrap(len, 8))
            lo = U64.to_u8_wrap(U64.bitwise_and(len, 0xFF))
            [0x82, hi, lo]
        } else if len < 16777216 {
            b0 = U64.to_u8_wrap(U64.shr_wrap(len, 16))
            b1 = U64.to_u8_wrap(U64.bitwise_and(U64.shr_wrap(len, 8), 0xFF))
            b2 = U64.to_u8_wrap(U64.bitwise_and(len, 0xFF))
            [0x83, b0, b1, b2]
        } else {
            crash "BER length too large for this LDAP client"
        }
    }

    encode_tlv : U8, List(U8) -> List(U8)
    encode_tlv = |tag, content| {
        List.concat([tag], List.concat(Ber.encode_length(List.len(content)), content))
    }

    encode_null : List(U8)
    encode_null = Ber.encode_tlv(0x05, [])

    encode_boolean : Bool -> List(U8)
    encode_boolean = |value| {
        byte = if value { 0xFF } else { 0x00 }
        Ber.encode_tlv(0x01, [byte])
    }

    encode_octet_string : List(U8) -> List(U8)
    encode_octet_string = |bytes| Ber.encode_tlv(0x04, bytes)

    encode_octet_str : Str -> List(U8)
    encode_octet_str = |s| Ber.encode_octet_string(Str.to_utf8(s))

    encode_integer : I64 -> List(U8)
    encode_integer = |value| Ber.encode_tlv(0x02, encode_integer_content(value))

    encode_enumerated : I64 -> List(U8)
    encode_enumerated = |value| Ber.encode_tlv(0x0A, encode_integer_content(value))

    encode_sequence : List(List(U8)) -> List(U8)
    encode_sequence = |parts| Ber.encode_tlv(0x30, List.join(parts))

    encode_set : List(List(U8)) -> List(U8)
    encode_set = |parts| Ber.encode_tlv(0x31, List.join(parts))

    encode_context_primitive : U8, List(U8) -> List(U8)
    encode_context_primitive = |n, content| {
        tag = U8.bitwise_or(0x80, n)
        Ber.encode_tlv(tag, content)
    }

    encode_context_constructed : U8, List(List(U8)) -> List(U8)
    encode_context_constructed = |n, parts| {
        tag = U8.bitwise_or(0xA0, n)
        Ber.encode_tlv(tag, List.join(parts))
    }

    encode_application_constructed : U8, List(List(U8)) -> List(U8)
    encode_application_constructed = |n, parts| {
        tag = U8.bitwise_or(0x60, n)
        Ber.encode_tlv(tag, List.join(parts))
    }

    encode_application_primitive : U8, List(U8) -> List(U8)
    encode_application_primitive = |n, content| {
        tag = U8.bitwise_or(0x40, n)
        Ber.encode_tlv(tag, content)
    }

    ## Decode one BER TLV. Returns tag, content, and remaining bytes.
    decode_tlv : List(U8) -> Try({ tag : U8, content : List(U8), rest : List(U8) }, [Truncated, InvalidLength])
    decode_tlv = |bytes| {
        match bytes {
            [] => Err(Truncated)
            [tag, .. as after_tag] => {
                match decode_length(after_tag) {
                    Err(e) => Err(e)
                    Ok({ len, rest: after_len }) => {
                        if List.len(after_len) < len {
                            Err(Truncated)
                        } else {
                            content = List.sublist(after_len, { start: 0, len })
                            rest = List.drop_first(after_len, len)
                            Ok({ tag, content, rest })
                        }
                    }
                }
            }
        }
    }

    decode_integer : List(U8) -> Try(I64, [EmptyInteger])
    decode_integer = |content| {
        match content {
            [] => Err(EmptyInteger)
            [first, .. as rest] => {
                initial =
                    if U8.bitwise_and(first, 0x80) != 0 {
                        I64.bitwise_or(I64.bitwise_not(0), U8.to_i64(first))
                    } else {
                        U8.to_i64(first)
                    }
                Ok(
                    List.fold(
                        rest,
                        initial,
                        |acc, b| I64.bitwise_or(I64.shl_wrap(acc, 8), U8.to_i64(b)),
                    ),
                )
            }
        }
    }

    decode_octet_str : List(U8) -> Try(Str, [BadUtf8({ problem : Utf8Problem, index : U64 })])
    decode_octet_str = |content| Str.from_utf8(content)
}

encode_integer_content : I64 -> List(U8)
encode_integer_content = |value| {
    if value == 0 {
        [0]
    } else if value == -1 {
        [0xFF]
    } else {
        collect_int_bytes(value, [])
    }
}

collect_int_bytes : I64, List(U8) -> List(U8)
collect_int_bytes = |n, acc| {
    byte = I64.to_u8_wrap(n)
    next = I64.shr_wrap(n, 8)
    # Prepending LSB-first yields big-endian order.
    new_acc = List.prepend(acc, byte)
    done_positive = (next == 0) and (U8.bitwise_and(byte, 0x80) == 0)
    done_negative = (next == -1) and (U8.bitwise_and(byte, 0x80) != 0)
    if done_positive or done_negative {
        new_acc
    } else {
        collect_int_bytes(next, new_acc)
    }
}

decode_length : List(U8) -> Try({ len : U64, rest : List(U8) }, [Truncated, InvalidLength])
decode_length = |bytes| {
    match bytes {
        [] => Err(Truncated)
        [first, .. as rest] => {
            if U8.bitwise_and(first, 0x80) == 0 {
                Ok({ len: U8.to_u64(first), rest })
            } else {
                count = U8.to_u64(U8.bitwise_and(first, 0x7F))
                if count == 0 {
                    Err(InvalidLength) # indefinite form is unused by LDAP
                } else if List.len(rest) < count {
                    Err(Truncated)
                } else if count > 4 {
                    Err(InvalidLength)
                } else {
                    raw = List.sublist(rest, { start: 0, len: count })
                    after = List.drop_first(rest, count)
                    len =
                        List.fold(
                            raw,
                            0,
                            |acc, b| U64.bitwise_or(U64.shl_wrap(acc, 8), U8.to_u64(b)),
                        )
                    Ok({ len, rest: after })
                }
            }
        }
    }
}

expect Ber.encode_tlv(0x05, []) == [0x05, 0x00]
expect Ber.encode_tlv(0x04, [0x61, 0x62]) == [0x04, 0x02, 0x61, 0x62]
expect Ber.encode_length(300) == [0x82, 0x01, 0x2C]
expect Ber.encode_integer(0) == [0x02, 0x01, 0x00]
expect Ber.encode_integer(127) == [0x02, 0x01, 0x7F]
expect Ber.encode_integer(128) == [0x02, 0x02, 0x00, 0x80]
expect Ber.encode_integer(-1) == [0x02, 0x01, 0xFF]
expect Ber.encode_integer(-129) == [0x02, 0x02, 0xFF, 0x7F]
expect Ber.decode_tlv([0x04, 0x02, 0x61, 0x62, 0xFF]) == Ok({ tag: 0x04, content: [0x61, 0x62], rest: [0xFF] })
expect Ber.decode_integer([0x00, 0x80]) == Ok(128)
expect Ber.decode_integer([0xFF]) == Ok(-1)
expect Ber.encode_boolean(True) == [0x01, 0x01, 0xFF]
expect Ber.encode_octet_str("ab") == [0x04, 0x02, 0x61, 0x62]
