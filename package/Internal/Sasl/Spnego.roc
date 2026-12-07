## Minimal SPNEGO (RFC 4178) for wrapping NTLMSSP in SASL GSS-SPNEGO.
## Only NegTokenInit / NegTokenResp with NTLM mech — enough for LDAP NTLM.
import ../Wire/Ber
import ../../Ntlm

Spnego := [Ntlm].{
    Err : [BadToken, Truncated, NoMechToken]

    ## OID 1.3.6.1.4.1.311.2.2.10 (NTLMSSP).
    ntlm_oid_der : List(U8)
    ntlm_oid_der = [0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A]

    ## NegTokenInit [0] with mechTypes={NTLM} + mechToken=Type1.
    wrap_init : List(U8) -> List(U8)
    wrap_init = |ntlm_type1| {
        mech_types = Ber.encode_context_constructed(0, [Ber.encode_sequence([Spnego.ntlm_oid_der])])
        mech_token = Ber.encode_context_constructed(2, [Ber.encode_octet_string(ntlm_type1)])
        inner = Ber.encode_sequence([mech_types, mech_token])
        Ber.encode_context_constructed(0, [inner])
    }

    ## NegTokenResp [1] with responseToken=Type3 (accept-incomplete omitted).
    wrap_response : List(U8) -> List(U8)
    wrap_response = |ntlm_type3| {
        resp = Ber.encode_context_constructed(2, [Ber.encode_octet_string(ntlm_type3)])
        inner = Ber.encode_sequence([resp])
        Ber.encode_context_constructed(1, [inner])
    }

    ## Extract NTLMSSP from raw Type2 or SPNEGO NegTokenResp / Init.
    unwrap_ntlm : List(U8) -> Try(List(U8), Err)
    unwrap_ntlm = |bytes| {
        if Ntlm.is_ntlmssp(bytes) {
            Ok(bytes)
        } else {
            tlv = Ber.decode_tlv(bytes) ? |_| Truncated
            match tlv.tag {
                0xA0 => extract_mech_token(tlv.content, 2) # NegTokenInit mechToken [2]
                0xA1 => extract_response_token(tlv.content) # NegTokenResp
                _ => Err(BadToken)
            }
        }
    }
}

extract_mech_token : List(U8), U8 -> Try(List(U8), Spnego.Err)
extract_mech_token = |seq_or_fields, want_tag| {
    # content of [0]/[1] is a SEQUENCE
    seq = Ber.decode_tlv(seq_or_fields) ? |_| Truncated
    if seq.tag != 0x30 {
        Err(BadToken)
    } else {
        find_context_octet(seq.content, want_tag)
    }
}

extract_response_token : List(U8) -> Try(List(U8), Spnego.Err)
extract_response_token = |content| {
    # Prefer responseToken [2]; fall back to [0] nested SEQUENCE walk.
    match extract_mech_token(content, 2) {
        Ok(t) => Ok(t)
        Err(_) => {
            seq = Ber.decode_tlv(content) ? |_| Truncated
            if seq.tag != 0x30 {
                Err(BadToken)
            } else {
                find_context_octet(seq.content, 2)
            }
        }
    }
}

find_context_octet : List(U8), U8 -> Try(List(U8), Spnego.Err)
find_context_octet = |bytes, want| {
    var $remaining = bytes
    var $found = None
    var $done = False
    want_tag = U8.bitwise_or(0xA0, want)
    while !$done and !List.is_empty($remaining) {
        match Ber.decode_tlv($remaining) {
            Err(_) => {
                $done = True
            }
            Ok(tlv) => {
                if tlv.tag == want_tag {
                    match Ber.decode_tlv(tlv.content) {
                        Ok({ tag: 0x04, content: octet, rest: _ }) => {
                            $found = Some(octet)
                            $done = True
                        }
                        _ => {
                            $remaining = tlv.rest
                        }
                    }
                } else {
                    $remaining = tlv.rest
                }
            }
        }
    }
    match $found {
        Some(t) => Ok(t)
        None => Err(NoMechToken)
    }
}

expect {
    type1 = Ntlm.negotiate_message("NORTH", "")
    wrapped = Spnego.wrap_init(type1)
    match Spnego.unwrap_ntlm(wrapped) {
        Ok(inner) => inner == type1
        Err(_) => False
    }
}

expect {
    type1 = Ntlm.negotiate_message("", "")
    # raw NTLMSSP passes through
    match Spnego.unwrap_ntlm(type1) {
        Ok(inner) => inner == type1
        Err(_) => False
    }
}

expect {
    fake_type3 = Ntlm.negotiate_message("X", "") # any NTLMSSP blob for wrap roundtrip
    wrapped = Spnego.wrap_response(fake_type3)
    match Spnego.unwrap_ntlm(wrapped) {
        Ok(inner) => inner == fake_type3
        Err(_) => False
    }
}
