## LDAP controls (RFC 4511 section 4.1.11).
import Internal/Wire/Ber

Control := {
    oid : Str,
    critical : Bool,
    value : [None, Some(List(U8))],
}.{
    ## Encode a single Control SEQUENCE.
    encode : Control -> List(U8)
    encode = |ctrl| {
        parts = [Ber.encode_octet_str(ctrl.oid)]
        with_crit =
            if ctrl.critical {
                List.append(parts, Ber.encode_boolean(True))
            } else {
                parts
            }
        with_value =
            match ctrl.value {
                Some(bytes) => List.append(with_crit, Ber.encode_octet_string(bytes))
                None => with_crit
            }
        Ber.encode_sequence(with_value)
    }

    ## Encode the optional LDAPMessage controls field: CONTEXT [0] SEQUENCE OF Control.
    encode_list : List(Control) -> List(U8)
    encode_list = |controls| {
        if List.is_empty(controls) {
            []
        } else {
            Ber.encode_context_constructed(0, List.map(controls, Control.encode))
        }
    }

    ## Decode SEQUENCE OF Control (content of the [0] field).
    decode_list : List(U8) -> Try(List(Control), [BerErr([Truncated, InvalidLength]), BadUtf8({ problem : Utf8Problem, index : U64 }), EmptyInteger])
    decode_list = |bytes| {
        var $remaining = bytes
        var $out = []
        var $done = False
        while !$done {
            if List.is_empty($remaining) {
                $done = True
            } else {
                tlv = Ber.decode_tlv($remaining) ? |e| BerErr(e)
                ctrl = decode_one(tlv.content) ? |e| e
                $out = List.append($out, ctrl)
                $remaining = tlv.rest
            }
        }
        Ok($out)
    }

    ## Paged Results control (RFC 2696) - OID 1.2.840.113556.1.4.319
    paged_results_oid : Str
    paged_results_oid = "1.2.840.113556.1.4.319"

    paged_results : U32, List(U8) -> Control
    paged_results = |size, cookie| {
        # realSearchControlValue ::= SEQUENCE { size INTEGER, cookie OCTET STRING }
        value =
            Ber.encode_sequence(
                [
                    Ber.encode_integer(U32.to_i64(size)),
                    Ber.encode_octet_string(cookie),
                ],
            )
        { oid: Control.paged_results_oid, critical: False, value: Some(value) }
    }

    ## Decode a Paged Results control value into size + cookie.
    decode_paged_results : List(U8) -> Try({ size : I64, cookie : List(U8) }, [BerErr([Truncated, InvalidLength]), EmptyInteger, UnexpectedTag(U8)])
    decode_paged_results = |value| {
        seq = Ber.decode_tlv(value) ? |e| BerErr(e)
        if seq.tag != 0x30 {
            Err(UnexpectedTag(seq.tag))
        } else {
            size_tlv = Ber.decode_tlv(seq.content) ? |e| BerErr(e)
            size = Ber.decode_integer(size_tlv.content) ? |_| EmptyInteger
            cookie_tlv = Ber.decode_tlv(size_tlv.rest) ? |e| BerErr(e)
            Ok({ size, cookie: cookie_tlv.content })
        }
    }

    ## SEQUENCE { INTEGER } - used by several Microsoft controls (SD flags, ExtDN mode, ...).
    encode_integer_seq : U32 -> List(U8)
    encode_integer_seq = |n| Ber.encode_sequence([Ber.encode_integer(U32.to_i64(n))])

    ## Server-side sort control (RFC 2891) - single attribute ascending.
    sort_oid : Str
    sort_oid = "1.2.840.113556.1.4.473"

    sort_by : Str -> Control
    sort_by = |attribute| {
        # SortKeyList ::= SEQUENCE OF SEQUENCE { attrType, orderingRule OPTIONAL, reverseOrder }
        key = Ber.encode_sequence([Ber.encode_octet_str(attribute)])
        value = Ber.encode_sequence([key])
        { oid: Control.sort_oid, critical: False, value: Some(value) }
    }

    ## ManageDsaIT (RFC 3296) - treat referrals/entries as plain objects.
    manage_dsa_it : Control
    manage_dsa_it = { oid: "2.16.840.1.113730.3.4.2", critical: False, value: None }

    ## Password policy request control (behera draft) - OID commonly supported.
    password_policy : Control
    password_policy = { oid: "1.3.6.1.4.1.42.2.27.8.5.1", critical: False, value: None }

    ## Assertion control (RFC 4528) - value is a BER-encoded filter.
    assertion_oid : Str
    assertion_oid = "1.3.6.1.1.12"

    assertion : List(U8) -> Control
    assertion = |filter_ber| {
        { oid: Control.assertion_oid, critical: True, value: Some(filter_ber) }
    }

    ## Pre-read control (RFC 4527).
    pre_read_oid : Str
    pre_read_oid = "1.3.6.1.1.13.1"

    pre_read : List(Str) -> Control
    pre_read = |attrs| {
        { oid: Control.pre_read_oid, critical: False, value: Some(encode_attr_selection(attrs)) }
    }

    ## Post-read control (RFC 4527).
    post_read_oid : Str
    post_read_oid = "1.3.6.1.1.13.2"

    post_read : List(Str) -> Control
    post_read = |attrs| {
        { oid: Control.post_read_oid, critical: False, value: Some(encode_attr_selection(attrs)) }
    }

    ## Don't Use Copy (RFC 6171).
    dont_use_copy : Control
    dont_use_copy = { oid: "1.3.6.1.1.22", critical: False, value: None }

    ## Subentries control (RFC 3672) - visibility of subentries.
    subentries : Bool -> Control
    subentries = |visibility| {
        value = Ber.encode_boolean(visibility)
        { oid: "1.3.6.1.4.1.4203.1.10.1", critical: False, value: Some(value) }
    }

    ## Virtual List View request (draft-ietf-ldapext-ldapv3-vlv) - before/after counts + offset/contentCount.
    vlv_oid : Str
    vlv_oid = "2.16.840.1.113730.3.4.9"

    vlv : { before : U32, after : U32, offset : U32, content_count : U32, context : List(U8) } -> Control
    vlv = |req| {
        # SEQUENCE { beforeCount, afterCount, CHOICE { byOffset [0] SEQUENCE { offset, contentCount } }, context OPTIONAL }
        by_offset =
            Ber.encode_context_constructed(
                0,
                [
                    Ber.encode_integer(U32.to_i64(req.offset)),
                    Ber.encode_integer(U32.to_i64(req.content_count)),
                ],
            )
        parts =
            [
                Ber.encode_integer(U32.to_i64(req.before)),
                Ber.encode_integer(U32.to_i64(req.after)),
                by_offset,
            ]
        with_ctx =
            if List.is_empty(req.context) {
                parts
            } else {
                List.append(parts, Ber.encode_octet_string(req.context))
            }
        { oid: Control.vlv_oid, critical: False, value: Some(Ber.encode_sequence(with_ctx)) }
    }

    ## Tree Delete (Microsoft) - recursive delete.
    tree_delete : Control
    tree_delete = { oid: "1.2.840.113556.1.4.805", critical: False, value: None }

    ## Content Synchronization request (RFC 4533).
    sync_oid : Str
    sync_oid = "1.3.6.1.4.1.4203.1.9.1.1"

    ## mode: 1=refreshOnly, 3=refreshAndPersist; cookie optional.
    sync_request : { mode : U8, cookie : List(U8), reload_hint : Bool } -> Control
    sync_request = |req| {
        parts = [Ber.encode_enumerated(U8.to_i64(req.mode))]
        with_cookie =
            if List.is_empty(req.cookie) {
                parts
            } else {
                List.append(parts, Ber.encode_octet_string(req.cookie))
            }
        with_hint =
            if req.reload_hint {
                List.append(with_cookie, Ber.encode_boolean(True))
            } else {
                with_cookie
            }
        { oid: Control.sync_oid, critical: False, value: Some(Ber.encode_sequence(with_hint)) }
    }

    ## Persistent Search (Netscape) - changesOnly / returnECs.
    persistent_search_oid : Str
    persistent_search_oid = "2.16.840.1.113730.3.4.3"

    persistent_search : { change_types : U32, changes_only : Bool, return_ecs : Bool } -> Control
    persistent_search = |req| {
        value =
            Ber.encode_sequence(
                [
                    Ber.encode_integer(U32.to_i64(req.change_types)),
                    Ber.encode_boolean(req.changes_only),
                    Ber.encode_boolean(req.return_ecs),
                ],
            )
        { oid: Control.persistent_search_oid, critical: False, value: Some(value) }
    }

    ## Proxied Authorization (RFC 4370) - authzId as UTF-8 (e.g. `dn:...`).
    proxy_authz : Str -> Control
    proxy_authz = |authzid| {
        { oid: "2.16.840.1.113730.3.4.18", critical: True, value: Some(Str.to_utf8(authzid)) }
    }
}

encode_attr_selection : List(Str) -> List(U8)
encode_attr_selection = |attrs|
    Ber.encode_sequence(List.map(attrs, Ber.encode_octet_str))

decode_one : List(U8) -> Try(Control, [BerErr([Truncated, InvalidLength]), BadUtf8({ problem : Utf8Problem, index : U64 }), EmptyInteger])
decode_one = |content| {
    oid_tlv = Ber.decode_tlv(content) ? |e| BerErr(e)
    oid = Ber.decode_octet_str(oid_tlv.content) ? |e| e
    rest = oid_tlv.rest
    match Ber.decode_tlv(rest) {
        Err(_) => Ok({ oid, critical: False, value: None })
        Ok(second) => {
            if second.tag == 0x01 {
                critical = match second.content {
                    [0x00] => False
                    _ => True
                }
                match Ber.decode_tlv(second.rest) {
                    Ok(third) if third.tag == 0x04 =>
                        Ok({ oid, critical, value: Some(third.content) })
                    _ => Ok({ oid, critical, value: None })
                }
            } else if second.tag == 0x04 {
                Ok({ oid, critical: False, value: Some(second.content) })
            } else {
                Ok({ oid, critical: False, value: None })
            }
        }
    }
}

expect {
    ctrl = Control.paged_results(100, [])
    ctrl.oid == Control.paged_results_oid
}
expect {
    encoded = Control.encode(Control.paged_results(10, [1, 2, 3]))
    List.len(encoded) > 10
}
expect Control.tree_delete.oid == "1.2.840.113556.1.4.805"
expect {
    v = Control.vlv({ before: 0, after: 10, offset: 1, content_count: 0, context: [] })
    v.oid == Control.vlv_oid
}
expect List.len(Control.encode(Control.pre_read(["cn"]))) > 5
