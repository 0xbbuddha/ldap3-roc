## Minimal SPNEGO (RFC 4178) for wrapping NTLMSSP in SASL GSS-SPNEGO.
## NegTokenInit / NegTokenResp with NTLM mech, negState, optional MIC detection.
import ../Wire/Ber
import ../../Ntlm

Spnego := [Ntlm].{
    Err : [BadToken, Truncated, NoMechToken, Rejected, RequestMicUnsupported]

    ## RFC 4178 NegState.
    NegState : [AcceptCompleted, AcceptIncomplete, Reject, RequestMic]

    ## Unwrapped server/client token.
    Token : {
        ntlm : List(U8),
        neg_state : [None, Some(NegState)],
        has_mic : Bool,
    }

    ## OID 1.3.6.1.4.1.311.2.2.10 (NTLMSSP).
    ntlm_oid_der : List(U8)
    ntlm_oid_der = [0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A]

    ## OID 1.3.6.1.5.5.2 (SPNEGO), used in GSS-API Application 0 header.
    spnego_oid_der : List(U8)
    spnego_oid_der = [0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02]

    ## The initial context token (RFC 2743 3.1): GSS-API [APPLICATION 0] header
    ## with the SPNEGO OID, around NegTokenInit [0] with mechTypes={NTLM} +
    ## mechToken=Type1. Samba rejects a bare NegTokenInit.
    wrap_init : List(U8) -> List(U8)
    wrap_init = |ntlm_type1| {
        mech_types = Ber.encode_context_constructed(0, [Ber.encode_sequence([Spnego.ntlm_oid_der])])
        mech_token = Ber.encode_context_constructed(2, [Ber.encode_octet_string(ntlm_type1)])
        inner = Ber.encode_sequence([mech_types, mech_token])
        neg_token_init = Ber.encode_context_constructed(0, [inner])
        Ber.encode_application_constructed(0, [Spnego.spnego_oid_der, neg_token_init])
    }

    ## NegTokenResp [1] with accept-incomplete + responseToken=Type3.
    wrap_response : List(U8) -> List(U8)
    wrap_response = |ntlm_type3| Spnego.wrap_response_with_state(ntlm_type3, AcceptIncomplete)

    ## NegTokenResp with an explicit negState.
    wrap_response_with_state : List(U8), NegState -> List(U8)
    wrap_response_with_state = |ntlm_type3, state| {
        state_field =
            Ber.encode_context_constructed(
                0,
                [Ber.encode_enumerated(neg_state_to_int(state))],
            )
        resp = Ber.encode_context_constructed(2, [Ber.encode_octet_string(ntlm_type3)])
        inner = Ber.encode_sequence([state_field, resp])
        Ber.encode_context_constructed(1, [inner])
    }

    ## Extract NTLMSSP (+ optional negState / MIC flag) from raw or SPNEGO / GSS wrapper.
    unwrap : List(U8) -> Try(Token, Err)
    unwrap = |bytes| {
        if Ntlm.is_ntlmssp(bytes) {
            Ok({ ntlm: bytes, neg_state: None, has_mic: False })
        } else {
            bare = strip_gssapi_header(bytes) ? |e| e
            tlv = Ber.decode_tlv(bare) ? |_| Truncated
            match tlv.tag {
                0xA0 => {
                    ntlm = find_context_octet(seq_content(tlv.content) ? |e| e, 2) ? |e| e
                    Ok({ ntlm, neg_state: None, has_mic: False })
                }
                0xA1 => parse_neg_token_resp(tlv.content)
                _ => Err(BadToken)
            }
        }
    }

    ## Back-compat: NTLMSSP bytes only (rejects reject / request-mic).
    unwrap_ntlm : List(U8) -> Try(List(U8), Err)
    unwrap_ntlm = |bytes| {
        tok = Spnego.unwrap(bytes) ? |e| e
        match tok.neg_state {
            Some(Reject) => Err(Rejected)
            Some(RequestMic) => Err(RequestMicUnsupported)
            _ => Ok(tok.ntlm)
        }
    }

    neg_state_to_str : NegState -> Str
    neg_state_to_str = |s| {
        match s {
            AcceptCompleted => "accept-completed"
            AcceptIncomplete => "accept-incomplete"
            Reject => "reject"
            RequestMic => "request-mic"
        }
    }
}

neg_state_to_int : Spnego.NegState -> I64
neg_state_to_int = |s| {
    match s {
        AcceptCompleted => 0
        AcceptIncomplete => 1
        Reject => 2
        RequestMic => 3
    }
}

neg_state_from_int : I64 -> [None, Some(Spnego.NegState)]
neg_state_from_int = |n| {
    match n {
        0 => Some(AcceptCompleted)
        1 => Some(AcceptIncomplete)
        2 => Some(Reject)
        3 => Some(RequestMic)
        _ => None
    }
}

## Optional GSS-API header: Application 0 + SPNEGO OID + inner NegotiationToken.
strip_gssapi_header : List(U8) -> Try(List(U8), Spnego.Err)
strip_gssapi_header = |bytes| {
    match Ber.decode_tlv(bytes) {
        Ok({ tag: 0x60, content, rest: _ }) => {
            # SEQUENCE-like app constructed: OID then NegotiationToken
            oid_tlv = Ber.decode_tlv(content) ? |_| Truncated
            if oid_tlv.tag != 0x06 {
                Err(BadToken)
            } else {
                # Remaining should be NegTokenInit/Resp
                Ok(oid_tlv.rest)
            }
        }
        _ => Ok(bytes)
    }
}

seq_content : List(U8) -> Try(List(U8), Spnego.Err)
seq_content = |bytes| {
    seq = Ber.decode_tlv(bytes) ? |_| Truncated
    if seq.tag != 0x30 {
        Err(BadToken)
    } else {
        Ok(seq.content)
    }
}

parse_neg_token_resp : List(U8) -> Try(Spnego.Token, Spnego.Err)
parse_neg_token_resp = |content| {
    fields = seq_content(content) ? |e| e
    var $remaining = fields
    var $state = None
    var $ntlm = None
    var $has_mic = False
    var $done = False
    while !$done and !List.is_empty($remaining) {
        match Ber.decode_tlv($remaining) {
            Err(_) => {
                $done = True
            }
            Ok(tlv) => {
                if tlv.tag == 0xA0 {
                    # negState [0] ENUMERATED
                    match Ber.decode_tlv(tlv.content) {
                        Ok({ tag: 0x0A, content: enum_bytes, rest: _ }) => {
                            match Ber.decode_integer(enum_bytes) {
                                Ok(n) => {
                                    $state = neg_state_from_int(n)
                                }
                                Err(_) => {}
                            }
                        }
                        _ => {}
                    }
                } else if tlv.tag == 0xA2 {
                    match Ber.decode_tlv(tlv.content) {
                        Ok({ tag: 0x04, content: octet, rest: _ }) => {
                            $ntlm = Some(octet)
                        }
                        _ => {}
                    }
                } else if tlv.tag == 0xA3 {
                    # mechListMIC present (we do not verify without a session key)
                    $has_mic = True
                }
                $remaining = tlv.rest
            }
        }
    }
    match $ntlm {
        None => Err(NoMechToken)
        Some(ntlm) => Ok({ ntlm, neg_state: $state, has_mic: $has_mic })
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

# The initial token carries the GSS-API header: [APPLICATION 0], then the SPNEGO OID.
expect {
    wrapped = Spnego.wrap_init(Ntlm.negotiate_message("NORTH", ""))
    header_len = 2
    List.first(wrapped) == Ok(0x60)
    and List.sublist(wrapped, { start: header_len, len: List.len(Spnego.spnego_oid_der) }) == Spnego.spnego_oid_der
}

expect {
    type1 = Ntlm.negotiate_message("", "")
    match Spnego.unwrap_ntlm(type1) {
        Ok(inner) => inner == type1
        Err(_) => False
    }
}

expect {
    fake_type3 = Ntlm.negotiate_message("X", "")
    wrapped = Spnego.wrap_response(fake_type3)
    match Spnego.unwrap(wrapped) {
        Ok({ ntlm, neg_state: Some(AcceptIncomplete), has_mic: False }) => ntlm == fake_type3
        _ => False
    }
}

expect Spnego.neg_state_to_str(Reject) == "reject"

expect {
    tok = Spnego.wrap_response_with_state([0x4e, 0x54, 0x4c, 0x4d], Reject)
    match Spnego.unwrap(tok) {
        Ok({ neg_state: Some(Reject), has_mic: False, ntlm: _ }) => True
        _ => False
    }
}

expect {
    tok = Spnego.wrap_response_with_state(Ntlm.negotiate_message("D", ""), RequestMic)
    match Spnego.unwrap_ntlm(tok) {
        Err(RequestMicUnsupported) => True
        _ => False
    }
}
