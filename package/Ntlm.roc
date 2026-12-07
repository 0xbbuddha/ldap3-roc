## NTLMSSP (MS-NLMP) NTLMv2: Type1 negotiate, Type2 parse, Type3 authenticate.
## Sicily LDAP bind uses these tokens as AuthenticationChoice [10]/[11] (go-ldap style).
import Internal/Crypto/Binary
import Internal/Crypto/Md4
import Internal/Crypto/Md5

Ntlm := [V2].{
    Err : [
        BadMessage,
        NotChallenge,
        LmKeyNotSupported,
        KeyExchNotSupported,
        BadHash,
    ]

    Challenge : {
        flags : U32,
        server_challenge : List(U8),
        target_info_raw : List(U8),
        timestamp : [None, Some(List(U8))],
    }

    ## NT hash = MD4(UTF16LE(password)).
    nt_hash : Str -> List(U8)
    nt_hash = |password| Md4.hash(to_utf16le(password))

    nt_hash_hex : Str -> Str
    nt_hash_hex = |password| Binary.to_hex(Ntlm.nt_hash(password))

    ## NTLMv2 hash = HMAC-MD5(NT hash, UTF16LE(UPPER(user) + domain)).
    ntlmv2_hash : List(U8), Str, Str -> List(U8)
    ntlmv2_hash = |nt_hash_bytes, username, domain| {
        identity = List.concat(to_utf16le(ascii_upper(username)), to_utf16le(domain))
        Md5.hmac(nt_hash_bytes, identity)
    }

    ## Type1 NEGOTIATE (OEM domain/workstation when non-empty).
    negotiate_message : Str, Str -> List(U8)
    negotiate_message = |domain, workstation| {
        flags = default_flags(domain, workstation)
        domain_bytes = Str.to_utf8(ascii_upper(domain))
        workstation_bytes = Str.to_utf8(ascii_upper(workstation))
        payload_off = 40.U32
        domain_field = var_field(payload_off, List.len(domain_bytes))
        ws_off = payload_off + U64.to_u32_wrap(List.len(domain_bytes))
        ws_field = var_field(ws_off, List.len(workstation_bytes))
        header =
            List.join(
                [
                    signature,
                    u32_le(1),
                    u32_le(flags),
                    domain_field,
                    ws_field,
                    version_bytes,
                ],
            )
        List.concat(header, List.concat(domain_bytes, workstation_bytes))
    }

    ## Parse Type2 CHALLENGE.
    parse_challenge : List(U8) -> Try(Challenge, Err)
    parse_challenge = |bytes| {
        if List.len(bytes) < 48 {
            Err(BadMessage)
        } else if !starts_with_ntlmssp(bytes) {
            Err(BadMessage)
        } else {
            msg_type = read_u32(bytes, 8)
            if msg_type != 2 {
                Err(NotChallenge)
            } else {
                flags = read_u32(bytes, 20)
                if U32.bitwise_and(flags, flag_lm_key) != 0 {
                    Err(LmKeyNotSupported)
                } else if U32.bitwise_and(flags, flag_key_exch) != 0 {
                    Err(KeyExchNotSupported)
                } else {
                    server_challenge = List.sublist(bytes, { start: 24, len: 8 })
                    ti_len = read_u16(bytes, 40)
                    ti_off = read_u32(bytes, 44)
                    target_info_raw =
                        if ti_len == 0 {
                            []
                        } else {
                            start = U32.to_u64(ti_off)
                            if start + U16.to_u64(ti_len) > List.len(bytes) {
                                []
                            } else {
                                List.sublist(bytes, { start, len: U16.to_u64(ti_len) })
                            }
                        }
                    timestamp = find_av_timestamp(target_info_raw)
                    Ok({ flags, server_challenge, target_info_raw, timestamp })
                }
            }
        }
    }

    ## Type3 AUTHENTICATE from challenge + NT hash (16 bytes).
    authenticate_message : Challenge, Str, Str, Str, List(U8), List(U8), List(U8) -> List(U8)
    authenticate_message = |challenge, domain, username, workstation, nt_hash_bytes, client_challenge, timestamp_bytes| {
        v2 = Ntlm.ntlmv2_hash(nt_hash_bytes, username, domain)
        nt_response =
            compute_ntlmv2_response(
                v2,
                challenge.server_challenge,
                client_challenge,
                timestamp_bytes,
                challenge.target_info_raw,
            )
        lm_response =
            if List.is_empty(challenge.target_info_raw) {
                compute_lmv2_response(v2, challenge.server_challenge, client_challenge)
            } else {
                []
            }
        flags = U32.bitwise_and(challenge.flags, U32.bitwise_not(flag_version))
        domain_u = to_utf16le(domain)
        user_u = to_utf16le(username)
        ws_u = to_utf16le(workstation)
        ptr0 = 64.U32
        lm_field = var_field(ptr0, List.len(lm_response))
        ptr1 = ptr0 + U64.to_u32_wrap(List.len(lm_response))
        nt_field = var_field(ptr1, List.len(nt_response))
        ptr2 = ptr1 + U64.to_u32_wrap(List.len(nt_response))
        domain_field = var_field(ptr2, List.len(domain_u))
        ptr3 = ptr2 + U64.to_u32_wrap(List.len(domain_u))
        user_field = var_field(ptr3, List.len(user_u))
        ptr4 = ptr3 + U64.to_u32_wrap(List.len(user_u))
        ws_field = var_field(ptr4, List.len(ws_u))
        header =
            List.join(
                [
                    signature,
                    u32_le(3),
                    lm_field,
                    nt_field,
                    domain_field,
                    user_field,
                    ws_field,
                    [0, 0, 0, 0, 0, 0, 0, 0],
                    u32_le(flags),
                ],
            )
        List.join([header, lm_response, nt_response, domain_u, user_u, ws_u])
    }

    ## Split `DOMAIN\\user` or keep username; fill domain from arg when missing.
    split_user : Str, Str -> { username : Str, domain : Str }
    split_user = |domain, username| {
        bytes = Str.to_utf8(username)
        match find_byte(bytes, '\\') {
            Some(i) => {
                left = slice_str(bytes, 0, i)
                right = slice_str(bytes, i + 1, List.len(bytes))
                { username: right, domain: left }
            }
            None => { username, domain }
        }
    }

    ## True if bytes look like an NTLMSSP token.
    is_ntlmssp : List(U8) -> Bool
    is_ntlmssp = |bytes| starts_with_ntlmssp(bytes)

    ## 8-byte client challenge from a random seed.
    client_challenge_from_seed : U64 -> List(U8)
    client_challenge_from_seed = |seed| {
        List.sublist(Md5.hash(u64_le(seed)), { start: 0, len: 8 })
    }

    ## FILETIME bytes from Unix nanoseconds (Utc).
    filetime_from_unix_nanos : I128 -> List(U8)
    filetime_from_unix_nanos = |nanos| {
        # 100-ns ticks since 1601 = unix_nanos/100 + offset
        unix_100ns = I128.to_u64_wrap(nanos // 100)
        u64_le(unix_100ns + filetime_epoch_offset)
    }
}

filetime_epoch_offset : U64
filetime_epoch_offset = 116444736000000000

flag_unicode : U32
flag_unicode = 0x00000001

flag_lm_key : U32
flag_lm_key = 0x00000080

flag_ntlm : U32
flag_ntlm = 0x00000200

flag_oem_domain : U32
flag_oem_domain = 0x00001000

flag_oem_ws : U32
flag_oem_ws = 0x00002000

flag_always_sign : U32
flag_always_sign = 0x00008000

flag_extended : U32
flag_extended = 0x00080000

flag_target_info : U32
flag_target_info = 0x00800000

flag_version : U32
flag_version = 0x02000000

flag_128 : U32
flag_128 = 0x20000000

flag_key_exch : U32
flag_key_exch = 0x40000000

flag_56 : U32
flag_56 = 0x80000000

default_flags : Str, Str -> U32
default_flags = |domain, workstation| {
    base =
        U32.bitwise_or(
            U32.bitwise_or(
                U32.bitwise_or(flag_target_info, flag_56),
                U32.bitwise_or(flag_128, flag_unicode),
            ),
            U32.bitwise_or(
                U32.bitwise_or(flag_extended, flag_ntlm),
                flag_always_sign,
            ),
        )
    with_domain =
        if Str.is_empty(domain) {
            base
        } else {
            U32.bitwise_or(base, flag_oem_domain)
        }
    if Str.is_empty(workstation) {
        with_domain
    } else {
        U32.bitwise_or(with_domain, flag_oem_ws)
    }
}

signature : List(U8)
signature = ['N', 'T', 'L', 'M', 'S', 'S', 'P', 0]

version_bytes : List(U8)
version_bytes = [6, 1, 0xB1, 0x1D, 0, 0, 0, 0x0F]

var_field : U32, U64 -> List(U8)
var_field = |offset, len| {
    l = U64.to_u16_wrap(len)
    List.concat(u16_le(l), List.concat(u16_le(l), u32_le(offset)))
}

compute_ntlmv2_response : List(U8), List(U8), List(U8), List(U8), List(U8) -> List(U8)
compute_ntlmv2_response = |v2_hash, server_challenge, client_challenge, timestamp, target_info| {
    temp =
        List.join(
            [
                [1, 1, 0, 0, 0, 0, 0, 0],
                timestamp,
                client_challenge,
                [0, 0, 0, 0],
                target_info,
                [0, 0, 0, 0],
            ],
        )
    proof = Md5.hmac(v2_hash, List.concat(server_challenge, temp))
    List.concat(proof, temp)
}

compute_lmv2_response : List(U8), List(U8), List(U8) -> List(U8)
compute_lmv2_response = |v2_hash, server_challenge, client_challenge| {
    proof = Md5.hmac(v2_hash, List.concat(server_challenge, client_challenge))
    List.concat(proof, client_challenge)
}

find_av_timestamp : List(U8) -> [None, Some(List(U8))]
find_av_timestamp = |target_info| {
    var $i = 0.U64
    var $found = None
    var $done = False
    while !$done and $i + 4 <= List.len(target_info) {
        id = read_u16(target_info, $i)
        len = read_u16(target_info, $i + 2)
        if id == 0 {
            $done = True
        } else if id == 7 and U16.to_u64(len) == 8 and $i + 4 + 8 <= List.len(target_info) {
            $found = Some(List.sublist(target_info, { start: $i + 4, len: 8 }))
            $done = True
        } else {
            $i = $i + 4 + U16.to_u64(len)
        }
    }
    $found
}

starts_with_ntlmssp : List(U8) -> Bool
starts_with_ntlmssp = |bytes| {
    List.len(bytes) >= 8
    and at(bytes, 0) == 'N'
    and at(bytes, 1) == 'T'
    and at(bytes, 2) == 'L'
    and at(bytes, 3) == 'M'
    and at(bytes, 4) == 'S'
    and at(bytes, 5) == 'S'
    and at(bytes, 6) == 'P'
    and at(bytes, 7) == 0
}

to_utf16le : Str -> List(U8)
to_utf16le = |s| {
    bytes = Str.to_utf8(s)
    var $out = []
    var $i = 0.U64
    while $i < List.len(bytes) {
        b0 = at(bytes, $i)
        if b0 < 0x80 {
            $out = List.concat($out, [b0, 0])
            $i = $i + 1
        } else if b0 < 0xE0 and $i + 1 < List.len(bytes) {
            b1 = at(bytes, $i + 1)
            cp = U32.bitwise_or(U32.shl_wrap(U8.to_u32(U8.bitwise_and(b0, 0x1F)), 6), U8.to_u32(U8.bitwise_and(b1, 0x3F)))
            $out = List.concat($out, u16_le(U32.to_u16_wrap(cp)))
            $i = $i + 2
        } else if b0 < 0xF0 and $i + 2 < List.len(bytes) {
            b1 = at(bytes, $i + 1)
            b2 = at(bytes, $i + 2)
            cp =
                U32.bitwise_or(
                    U32.bitwise_or(
                        U32.shl_wrap(U8.to_u32(U8.bitwise_and(b0, 0x0F)), 12),
                        U32.shl_wrap(U8.to_u32(U8.bitwise_and(b1, 0x3F)), 6),
                    ),
                    U8.to_u32(U8.bitwise_and(b2, 0x3F)),
                )
            $out = List.concat($out, u16_le(U32.to_u16_wrap(cp)))
            $i = $i + 3
        } else if $i + 3 < List.len(bytes) {
            b1 = at(bytes, $i + 1)
            b2 = at(bytes, $i + 2)
            b3 = at(bytes, $i + 3)
            cp =
                U32.bitwise_or(
                    U32.bitwise_or(
                        U32.shl_wrap(U8.to_u32(U8.bitwise_and(b0, 0x07)), 18),
                        U32.shl_wrap(U8.to_u32(U8.bitwise_and(b1, 0x3F)), 12),
                    ),
                    U32.bitwise_or(
                        U32.shl_wrap(U8.to_u32(U8.bitwise_and(b2, 0x3F)), 6),
                        U8.to_u32(U8.bitwise_and(b3, 0x3F)),
                    ),
                )
            adj = cp - 0x10000
            hi = U32.plus_wrap(0xD800, U32.shr_wrap(adj, 10))
            lo = U32.plus_wrap(0xDC00, U32.bitwise_and(adj, 0x3FF))
            $out = List.concat($out, List.concat(u16_le(U32.to_u16_wrap(hi)), u16_le(U32.to_u16_wrap(lo))))
            $i = $i + 4
        } else {
            $i = List.len(bytes)
        }
    }
    $out
}

ascii_upper : Str -> Str
ascii_upper = |s| {
    out =
        List.map(
            Str.to_utf8(s),
            |b| {
                if b >= 'a' and b <= 'z' {
                    b - 32
                } else {
                    b
                }
            },
        )
    match Str.from_utf8(out) {
        Ok(x) => x
        Err(_) => s
    }
}

find_byte : List(U8), U8 -> [None, Some(U64)]
find_byte = |bytes, needle| {
    var $i = 0.U64
    var $found = None
    while $found == None and $i < List.len(bytes) {
        if at(bytes, $i) == needle {
            $found = Some($i)
        } else {
            $i = $i + 1
        }
    }
    $found
}

slice_str : List(U8), U64, U64 -> Str
slice_str = |bytes, start, end| {
    if end <= start {
        ""
    } else {
        match Str.from_utf8(List.sublist(bytes, { start, len: end - start })) {
            Ok(s) => s
            Err(_) => ""
        }
    }
}

at : List(U8), U64 -> U8
at = |xs, i| {
    match List.get(xs, i) {
        Ok(v) => v
        Err(_) => 0
    }
}

read_u16 : List(U8), U64 -> U16
read_u16 = |bytes, off| {
    b0 = U8.to_u16(at(bytes, off))
    b1 = U8.to_u16(at(bytes, off + 1))
    U16.bitwise_or(b0, U16.shl_wrap(b1, 8))
}

read_u32 : List(U8), U64 -> U32
read_u32 = |bytes, off| {
    b0 = U8.to_u32(at(bytes, off))
    b1 = U8.to_u32(at(bytes, off + 1))
    b2 = U8.to_u32(at(bytes, off + 2))
    b3 = U8.to_u32(at(bytes, off + 3))
    U32.bitwise_or(
        U32.bitwise_or(b0, U32.shl_wrap(b1, 8)),
        U32.bitwise_or(U32.shl_wrap(b2, 16), U32.shl_wrap(b3, 24)),
    )
}

u16_le : U16 -> List(U8)
u16_le = |x| [U16.to_u8_wrap(x), U16.to_u8_wrap(U16.shr_wrap(x, 8))]

u32_le : U32 -> List(U8)
u32_le = |x| {
    [
        U32.to_u8_wrap(x),
        U32.to_u8_wrap(U32.shr_wrap(x, 8)),
        U32.to_u8_wrap(U32.shr_wrap(x, 16)),
        U32.to_u8_wrap(U32.shr_wrap(x, 24)),
    ]
}

u64_le : U64 -> List(U8)
u64_le = |x| {
    List.concat(
        u32_le(U64.to_u32_wrap(x)),
        u32_le(U64.to_u32_wrap(U64.shr_wrap(x, 32))),
    )
}

# go-ntlmssp / davenport vectors
expect Ntlm.nt_hash_hex("SecREt01") == "cd06ca7c7e10c99b1d33b7485a2ed808"
expect Binary.to_hex(Ntlm.ntlmv2_hash(Ntlm.nt_hash("SecREt01"), "user", "DOMAIN")) == "04b8e0ba74289cc540826bab1dee63ae"
expect
    Ntlm.negotiate_message("", "")
    == [
        0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x82,
        0x88, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x28, 0x00, 0x00, 0x00, 0x06, 0x01, 0xb1, 0x1d, 0x00, 0x00, 0x00, 0x0f,
    ]
expect {
    v2 = Ntlm.ntlmv2_hash(Ntlm.nt_hash("SecREt01"), "user", "DOMAIN")
    client = [0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44]
    challenge = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
    Binary.to_hex(compute_lmv2_response(v2, challenge, client)) == "d6e6152ea25d03b7c6ba6629c2d6aaf0ffffff0011223344"
}

expect {
    v2 = Ntlm.ntlmv2_hash(Ntlm.nt_hash("SecREt01"), "user", "DOMAIN")
    client = [0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44]
    server = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
    time = [0x00, 0x90, 0xd3, 0x36, 0xb7, 0x34, 0xc3, 0x01]
    target_info = [
        0x02, 0x00, 0x0c, 0x00, 0x44, 0x00, 0x4f, 0x00, 0x4d, 0x00, 0x41, 0x00, 0x49, 0x00, 0x4e, 0x00,
        0x01, 0x00, 0x0c, 0x00, 0x53, 0x00, 0x45, 0x00, 0x52, 0x00, 0x56, 0x00, 0x45, 0x00, 0x52, 0x00,
        0x04, 0x00, 0x14, 0x00, 0x64, 0x00, 0x6f, 0x00, 0x6d, 0x00, 0x61, 0x00, 0x69, 0x00, 0x6e, 0x00,
        0x2e, 0x00, 0x63, 0x00, 0x6f, 0x00, 0x6d, 0x00, 0x03, 0x00, 0x22, 0x00, 0x73, 0x00, 0x65, 0x00,
        0x72, 0x00, 0x76, 0x00, 0x65, 0x00, 0x72, 0x00, 0x2e, 0x00, 0x64, 0x00, 0x6f, 0x00, 0x6d, 0x00,
        0x61, 0x00, 0x69, 0x00, 0x6e, 0x00, 0x2e, 0x00, 0x63, 0x00, 0x6f, 0x00, 0x6d, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ]
    Binary.to_hex(compute_ntlmv2_response(v2, server, client, time, target_info))
    == "cbabbca713eb795d04c97abc01ee498301010000000000000090d336b734c301ffffff00112233440000000002000c0044004f004d00410049004e0001000c005300450052005600450052000400140064006f006d00610069006e002e0063006f006d00030022007300650072007600650072002e0064006f006d00610069006e002e0063006f006d000000000000000000"
}
