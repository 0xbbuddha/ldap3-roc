## MD5 (RFC 1321), used by SASL DIGEST-MD5.
Md5 := [Digest].{
    ## 16-byte MD5 digest of arbitrary bytes.
    hash : List(U8) -> List(U8)
    hash = |message| {
        padded = pad(message)
        state = process_blocks({ a: 0x67452301, b: 0xEFCDAB89, c: 0x98BADCFE, d: 0x10325476 }, padded, 0)
        List.concat(
            List.concat(u32_to_le(state.a), u32_to_le(state.b)),
            List.concat(u32_to_le(state.c), u32_to_le(state.d)),
        )
    }

    to_hex : List(U8) -> Str
    to_hex = |bytes| Str.join_with(List.map(bytes, byte_hex), "")

    hash_hex : List(U8) -> Str
    hash_hex = |message| Md5.to_hex(Md5.hash(message))

    hash_str_hex : Str -> Str
    hash_str_hex = |s| Md5.hash_hex(Str.to_utf8(s))

    ## HMAC-MD5 (RFC 2104). Used by NTLMv2 and DIGEST helpers.
    hmac : List(U8), List(U8) -> List(U8)
    hmac = |key, data| {
        block_key =
            if List.len(key) > 64 {
                Md5.hash(key)
            } else {
                key
            }
        padded = pad_key(block_key)
        ipad = List.map(padded, |b| U8.bitwise_xor(b, 0x36))
        opad = List.map(padded, |b| U8.bitwise_xor(b, 0x5C))
        inner = Md5.hash(List.concat(ipad, data))
        Md5.hash(List.concat(opad, inner))
    }
}

pad_key : List(U8) -> List(U8)
pad_key = |key| {
    var $out = key
    while List.len($out) < 64 {
        $out = List.append($out, 0)
    }
    $out
}

State : { a : U32, b : U32, c : U32, d : U32 }

pad : List(U8) -> List(U8)
pad = |message| {
    bit_len = List.len(message) * 8
    with_one = List.append(message, 0x80)
    var $out = with_one
    while (List.len($out) % 64) != 56 {
        $out = List.append($out, 0)
    }
    lo = U64.to_u32_wrap(bit_len)
    List.concat($out, List.concat(u32_to_le(lo), u32_to_le(0)))
}

process_blocks : State, List(U8), U64 -> State
process_blocks = |state, bytes, offset| {
    if offset + 64 > List.len(bytes) {
        state
    } else {
        block = List.sublist(bytes, { start: offset, len: 64 })
        next = process_block(state, block)
        process_blocks(next, bytes, offset + 64)
    }
}

process_block : State, List(U8) -> State
process_block = |state, block| {
    w = words_from_block(block)
    a0 = state.a
    b0 = state.b
    c0 = state.c
    d0 = state.d
    rounds = all_rounds({})
    final =
        List.fold(
            rounds,
            { a: a0, b: b0, c: c0, d: d0 },
            |st, round| {
                f =
                    match round.fn {
                        F => U32.bitwise_or(U32.bitwise_and(st.b, st.c), U32.bitwise_and(U32.bitwise_not(st.b), st.d))
                        G => U32.bitwise_or(U32.bitwise_and(st.b, st.d), U32.bitwise_and(st.c, U32.bitwise_not(st.d)))
                        H => U32.bitwise_xor(U32.bitwise_xor(st.b, st.c), st.d)
                        I => U32.bitwise_xor(st.c, U32.bitwise_or(st.b, U32.bitwise_not(st.d)))
                    }
                word = match List.get(w, round.k) {
                    Ok(v) => v
                    Err(_) => 0
                }
                sum = U32.plus_wrap(U32.plus_wrap(U32.plus_wrap(st.a, f), round.t), word)
                new_b = U32.plus_wrap(st.b, rotl(sum, round.s))
                { a: st.d, b: new_b, c: st.b, d: st.c }
            },
        )
    {
        a: U32.plus_wrap(a0, final.a),
        b: U32.plus_wrap(b0, final.b),
        c: U32.plus_wrap(c0, final.c),
        d: U32.plus_wrap(d0, final.d),
    }
}

RoundFn : [F, G, H, I]
Round : { fn : RoundFn, k : U64, s : U8, t : U32 }

all_rounds : {} -> List(Round)
all_rounds = |{}| {
    t = t_table({})
    s1 = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22]
    s2 = [5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20]
    s3 = [4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23]
    s4 = [6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21]
    r1 = List.map_with_index(s1, |s, i| { fn: F, k: i, s, t: t_at(t, i) })
    r2 =
        List.map_with_index(
            s2,
            |s, i| { fn: G, k: U64.bitwise_and(5 * i + 1, 15), s, t: t_at(t, i + 16) },
        )
    r3 =
        List.map_with_index(
            s3,
            |s, i| { fn: H, k: U64.bitwise_and(3 * i + 5, 15), s, t: t_at(t, i + 32) },
        )
    r4 =
        List.map_with_index(
            s4,
            |s, i| { fn: I, k: U64.bitwise_and(7 * i, 15), s, t: t_at(t, i + 48) },
        )
    List.join([r1, r2, r3, r4])
}

t_table : {} -> List(U32)
t_table = |{}| [
    0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE, 0xF57C0FAF, 0x4787C62A, 0xA8304613, 0xFD469501,
    0x698098D8, 0x8B44F7AF, 0xFFFF5BB1, 0x895CD7BE, 0x6B901122, 0xFD987193, 0xA679438E, 0x49B40821,
    0xF61E2562, 0xC040B340, 0x265E5A51, 0xE9B6C7AA, 0xD62F105D, 0x02441453, 0xD8A1E681, 0xE7D3FBC8,
    0x21E1CDE6, 0xC33707D6, 0xF4D50D87, 0x455A14ED, 0xA9E3E905, 0xFCEFA3F8, 0x676F02D9, 0x8D2A4C8A,
    0xFFFA3942, 0x8771F681, 0x6D9D6122, 0xFDE5380C, 0xA4BEEA44, 0x4BDECFA9, 0xF6BB4B60, 0xBEBFBC70,
    0x289B7EC6, 0xEAA127FA, 0xD4EF3085, 0x04881D05, 0xD9D4D039, 0xE6DB99E5, 0x1FA27CF8, 0xC4AC5665,
    0xF4292244, 0x432AFF97, 0xAB9423A7, 0xFC93A039, 0x655B59C3, 0x8F0CCC92, 0xFFEFF47D, 0x85845DD1,
    0x6FA87E4F, 0xFE2CE6E0, 0xA3014314, 0x4E0811A1, 0xF7537E82, 0xBD3AF235, 0x2AD7D2BB, 0xEB86D391,
]

t_at : List(U32), U64 -> U32
t_at = |table, i| {
    match List.get(table, i) {
        Ok(v) => v
        Err(_) => 0
    }
}

words_from_block : List(U8) -> List(U32)
words_from_block = |block| {
    var $words = []
    var $i = 0.U64
    while $i < 16 {
        o = $i * 4
        b0 = U8.to_u32(at(block, o))
        b1 = U8.to_u32(at(block, o + 1))
        b2 = U8.to_u32(at(block, o + 2))
        b3 = U8.to_u32(at(block, o + 3))
        word =
            U32.bitwise_or(
                U32.bitwise_or(b0, U32.shl_wrap(b1, 8)),
                U32.bitwise_or(U32.shl_wrap(b2, 16), U32.shl_wrap(b3, 24)),
            )
        $words = List.append($words, word)
        $i = $i + 1
    }
    $words
}

at : List(U8), U64 -> U8
at = |xs, i| {
    match List.get(xs, i) {
        Ok(v) => v
        Err(_) => 0
    }
}

rotl : U32, U8 -> U32
rotl = |x, n| U32.bitwise_or(U32.shl_wrap(x, n), U32.shr_wrap(x, 32 - n))

u32_to_le : U32 -> List(U8)
u32_to_le = |x| {
    [
        U32.to_u8_wrap(x),
        U32.to_u8_wrap(U32.shr_wrap(x, 8)),
        U32.to_u8_wrap(U32.shr_wrap(x, 16)),
        U32.to_u8_wrap(U32.shr_wrap(x, 24)),
    ]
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

expect Md5.hash_str_hex("") == "d41d8cd98f00b204e9800998ecf8427e"
expect Md5.hash_str_hex("abc") == "900150983cd24fb0d6963f7d28e17f72"
expect Md5.hash_str_hex("message digest") == "f96b697d7cb7938d525a2f31aaf161d0"
# RFC 2202 HMAC-MD5 test case 1
expect
    Md5.to_hex(Md5.hmac([0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B], Str.to_utf8("Hi There")))
    == "9294727a3638bb1c13f48ef8158bfc9d"
