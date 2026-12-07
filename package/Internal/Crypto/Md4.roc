## MD4 (RFC 1320). Required by NTLM (NT hash); no modern replacement in the protocol.
Md4 := [Digest].{
    ## 16-byte MD4 digest of arbitrary bytes.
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
    hash_hex = |message| Md4.to_hex(Md4.hash(message))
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
    r1 = round1(w, { a: a0, b: b0, c: c0, d: d0 }, 0)
    r2 = round2(w, r1, 0)
    r3 = round3(w, r2, 0)
    {
        a: U32.plus_wrap(a0, r3.a),
        b: U32.plus_wrap(b0, r3.b),
        c: U32.plus_wrap(c0, r3.c),
        d: U32.plus_wrap(d0, r3.d),
    }
}

round1 : List(U32), State, U64 -> State
round1 = |w, st, i| {
    if i >= 16 {
        st
    } else {
        s = shift1(i % 4)
        f = U32.bitwise_xor(U32.bitwise_and(U32.bitwise_xor(st.c, st.d), st.b), st.d)
        word = word_at(w, i)
        sum = U32.plus_wrap(U32.plus_wrap(st.a, f), word)
        new_a = rotl(sum, s)
        round1(w, { a: st.d, b: new_a, c: st.b, d: st.c }, i + 1)
    }
}

round2 : List(U32), State, U64 -> State
round2 = |w, st, i| {
    if i >= 16 {
        st
    } else {
        s = shift2(i % 4)
        g =
            U32.bitwise_or(
                U32.bitwise_or(U32.bitwise_and(st.b, st.c), U32.bitwise_and(st.b, st.d)),
                U32.bitwise_and(st.c, st.d),
            )
        word = word_at(w, x_index2(i))
        sum = U32.plus_wrap(U32.plus_wrap(U32.plus_wrap(st.a, g), word), 0x5A827999)
        new_a = rotl(sum, s)
        round2(w, { a: st.d, b: new_a, c: st.b, d: st.c }, i + 1)
    }
}

round3 : List(U32), State, U64 -> State
round3 = |w, st, i| {
    if i >= 16 {
        st
    } else {
        s = shift3(i % 4)
        h = U32.bitwise_xor(U32.bitwise_xor(st.b, st.c), st.d)
        word = word_at(w, x_index3(i))
        sum = U32.plus_wrap(U32.plus_wrap(U32.plus_wrap(st.a, h), word), 0x6ED9EBA1)
        new_a = rotl(sum, s)
        round3(w, { a: st.d, b: new_a, c: st.b, d: st.c }, i + 1)
    }
}

shift1 : U64 -> U8
shift1 = |i| {
    match i {
        0 => 3
        1 => 7
        2 => 11
        _ => 19
    }
}

shift2 : U64 -> U8
shift2 = |i| {
    match i {
        0 => 3
        1 => 5
        2 => 9
        _ => 13
    }
}

shift3 : U64 -> U8
shift3 = |i| {
    match i {
        0 => 3
        1 => 9
        2 => 11
        _ => 15
    }
}

x_index2 : U64 -> U64
x_index2 = |i| {
    match i {
        0 => 0
        1 => 4
        2 => 8
        3 => 12
        4 => 1
        5 => 5
        6 => 9
        7 => 13
        8 => 2
        9 => 6
        10 => 10
        11 => 14
        12 => 3
        13 => 7
        14 => 11
        _ => 15
    }
}

x_index3 : U64 -> U64
x_index3 = |i| {
    match i {
        0 => 0
        1 => 8
        2 => 4
        3 => 12
        4 => 2
        5 => 10
        6 => 6
        7 => 14
        8 => 1
        9 => 9
        10 => 5
        11 => 13
        12 => 3
        13 => 11
        14 => 7
        _ => 15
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

word_at : List(U32), U64 -> U32
word_at = |w, i| {
    match List.get(w, i) {
        Ok(v) => v
        Err(_) => 0
    }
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

# RFC 1320 / empty and "abc"
expect Md4.hash_hex([]) == "31d6cfe0d16ae931b73c59d7e0c089c0"
expect Md4.hash_hex(Str.to_utf8("abc")) == "a448017aaf21d8525fc10ae87aa6729d"
