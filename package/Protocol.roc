## LDAP protocol messages (RFC 4511) encoded/decoded as BER.
import Internal/Wire/Ber
import Control
import Filter

Protocol := [
    BindRequest({ version : I64, dn : Str, authentication : Authentication }),
    BindResponse({ result_code : ResultCode, matched_dn : Str, diagnostic : Str, server_sasl_creds : [None, Some(List(U8))] }),
    UnbindRequest,
    SearchRequest({
        base_dn : Str,
        scope : Scope,
        deref : DerefAliases,
        size_limit : I64,
        time_limit : I64,
        types_only : Bool,
        filter : Filter,
        attributes : List(Str),
    }),
    SearchResultEntry({ dn : Str, attributes : List(Attribute) }),
    SearchResultDone({ result_code : ResultCode, matched_dn : Str, diagnostic : Str }),
    SearchResultReference(List(Str)),
    ModifyRequest({ dn : Str, changes : List(Change) }),
    ModifyResponse({ result_code : ResultCode, matched_dn : Str, diagnostic : Str }),
    AddRequest({ dn : Str, attributes : List(Attribute) }),
    AddResponse({ result_code : ResultCode, matched_dn : Str, diagnostic : Str }),
    DelRequest(Str),
    DelResponse({ result_code : ResultCode, matched_dn : Str, diagnostic : Str }),
    AbandonRequest(I64),
    ModifyDNRequest({ dn : Str, new_rdn : Str, delete_old_rdn : Bool, new_superior : [None, Some(Str)] }),
    ModifyDNResponse({ result_code : ResultCode, matched_dn : Str, diagnostic : Str }),
    CompareRequest({ dn : Str, attribute : Str, value : Str }),
    CompareResponse({ result_code : ResultCode, matched_dn : Str, diagnostic : Str }),
    ExtendedRequest({ name : Str, value : [None, Some(List(U8))] }),
    ExtendedResponse({ result_code : ResultCode, matched_dn : Str, diagnostic : Str, name : [None, Some(Str)], value : [None, Some(List(U8))] }),
    Unknown({ tag : U8, content : List(U8) }),
].{
    ResultCode : [
        Success,
        OperationsError,
        ProtocolError,
        TimeLimitExceeded,
        SizeLimitExceeded,
        CompareFalse,
        CompareTrue,
        AuthMethodNotSupported,
        StrongerAuthRequired,
        Referral,
        AdminLimitExceeded,
        UnavailableCriticalExtension,
        ConfidentialityRequired,
        SaslBindInProgress,
        NoSuchAttribute,
        UndefinedAttributeType,
        InappropriateMatching,
        ConstraintViolation,
        AttributeOrValueExists,
        InvalidAttributeSyntax,
        NoSuchObject,
        AliasProblem,
        InvalidDNSyntax,
        AliasDereferencingProblem,
        InappropriateAuthentication,
        InvalidCredentials,
        InsufficientAccessRights,
        Busy,
        Unavailable,
        UnwillingToPerform,
        LoopDetect,
        NamingViolation,
        ObjectClassViolation,
        NotAllowedOnNonLeaf,
        NotAllowedOnRDN,
        EntryAlreadyExists,
        ObjectClassModsProhibited,
        AffectsMultipleDSAs,
        Other,
        UnknownCode(I64),
    ]

    Scope : [BaseObject, SingleLevel, WholeSubtree]
    DerefAliases : [NeverDerefAliases, DerefInSearching, DerefFindingBaseObj, DerefAlways]
    ## Attribute values are raw BER octet strings (binary-safe: objectSid, GUID, ...).
    Attribute : { type : Str, values : List(List(U8)) }
    Change : { operation : ModifyOp, attribute : Attribute }
    ModifyOp : [Add, Delete, Replace]
    Authentication : [
        Simple(Str),
        Sasl({ mechanism : Str, credentials : [None, Some(List(U8))] }),
        ## Microsoft Sicily NTLM: [10] negotiate, [11] authenticate (go-ldap NTLMBind).
        SicilyNegotiate(List(U8)),
        SicilyResponse(List(U8)),
    ]

    DecodeErr : [
        BerErr([Truncated, InvalidLength]),
        ExpectedSequence(U8),
        ExpectedInteger(U8),
        EmptyInteger,
        BadUtf8({ problem : Utf8Problem, index : U64 }),
    ]

    ## Wrap a protocolOp in an LDAPMessage SEQUENCE.
    encode_message : I64, Protocol -> List(U8)
    encode_message = |message_id, op| Protocol.encode_message_with_controls(message_id, op, [])

    ## LDAPMessage with optional controls ([0] SEQUENCE OF Control).
    encode_message_with_controls : I64, Protocol, List(Control) -> List(U8)
    encode_message_with_controls = |message_id, op, controls| {
        parts = [Ber.encode_integer(message_id), encode_op(op)]
        with_controls =
            if List.is_empty(controls) {
                parts
            } else {
                List.append(parts, Control.encode_list(controls))
            }
        Ber.encode_sequence(with_controls)
    }

    ## Decode one complete LDAPMessage. Remaining bytes (if any) are returned.
    decode_message : List(U8) -> Try({ message_id : I64, op : Protocol, controls : List(Control), rest : List(U8) }, DecodeErr)
    decode_message = |bytes| {
        tlv = Ber.decode_tlv(bytes) ? |e| BerErr(e)
        if tlv.tag != 0x30 {
            Err(ExpectedSequence(tlv.tag))
        } else {
            id_tlv = Ber.decode_tlv(tlv.content) ? |e| BerErr(e)
            if id_tlv.tag != 0x02 {
                Err(ExpectedInteger(id_tlv.tag))
            } else {
                message_id = Ber.decode_integer(id_tlv.content) ? |_| EmptyInteger
                op_tlv = Ber.decode_tlv(id_tlv.rest) ? |e| BerErr(e)
                op = decode_op(op_tlv.tag, op_tlv.content) ? |e| e
                controls =
                    match Ber.decode_tlv(op_tlv.rest) {
                        Ok({ tag: 0xA0, content, rest: _ }) =>
                            Control.decode_list(content) ? |e| map_control_err(e)
                        _ => []
                    }
                Ok({ message_id, op, controls, rest: tlv.rest })
            }
        }
    }

    result_code_to_str : ResultCode -> Str
    result_code_to_str = |code| {
        match code {
            Success => "success"
            OperationsError => "operationsError"
            ProtocolError => "protocolError"
            TimeLimitExceeded => "timeLimitExceeded"
            SizeLimitExceeded => "sizeLimitExceeded"
            CompareFalse => "compareFalse"
            CompareTrue => "compareTrue"
            AuthMethodNotSupported => "authMethodNotSupported"
            StrongerAuthRequired => "strongerAuthRequired"
            Referral => "referral"
            AdminLimitExceeded => "adminLimitExceeded"
            UnavailableCriticalExtension => "unavailableCriticalExtension"
            ConfidentialityRequired => "confidentialityRequired"
            SaslBindInProgress => "saslBindInProgress"
            NoSuchAttribute => "noSuchAttribute"
            UndefinedAttributeType => "undefinedAttributeType"
            InappropriateMatching => "inappropriateMatching"
            ConstraintViolation => "constraintViolation"
            AttributeOrValueExists => "attributeOrValueExists"
            InvalidAttributeSyntax => "invalidAttributeSyntax"
            NoSuchObject => "noSuchObject"
            AliasProblem => "aliasProblem"
            InvalidDNSyntax => "invalidDNSyntax"
            AliasDereferencingProblem => "aliasDereferencingProblem"
            InappropriateAuthentication => "inappropriateAuthentication"
            InvalidCredentials => "invalidCredentials"
            InsufficientAccessRights => "insufficientAccessRights"
            Busy => "busy"
            Unavailable => "unavailable"
            UnwillingToPerform => "unwillingToPerform"
            LoopDetect => "loopDetect"
            NamingViolation => "namingViolation"
            ObjectClassViolation => "objectClassViolation"
            NotAllowedOnNonLeaf => "notAllowedOnNonLeaf"
            NotAllowedOnRDN => "notAllowedOnRDN"
            EntryAlreadyExists => "entryAlreadyExists"
            ObjectClassModsProhibited => "objectClassModsProhibited"
            AffectsMultipleDSAs => "affectsMultipleDSAs"
            Other => "other"
            UnknownCode(n) => "unknown(${I64.to_str(n)})"
        }
    }

    ## SASL PLAIN credentials: UTF-8 `\0authzid\0authcid\0passwd` (authzid often empty).
    sasl_plain_credentials : Str, Str, Str -> List(U8)
    sasl_plain_credentials = |authzid, authcid, passwd| {
        List.join(
            [
                Str.to_utf8(authzid),
                [0],
                Str.to_utf8(authcid),
                [0],
                Str.to_utf8(passwd),
            ],
        )
    }
}

encode_op : Protocol -> List(U8)
encode_op = |op| {
    match op {
        BindRequest({ version, dn, authentication }) =>
            Ber.encode_application_constructed(
                0,
                [
                    Ber.encode_integer(version),
                    Ber.encode_octet_str(dn),
                    encode_authentication(authentication),
                ],
            )
        UnbindRequest => Ber.encode_application_primitive(2, [])
        SearchRequest(req) => encode_search_request(req)
        ModifyRequest({ dn, changes }) =>
            Ber.encode_application_constructed(
                6,
                [Ber.encode_octet_str(dn), Ber.encode_sequence(List.map(changes, encode_change))],
            )
        AddRequest({ dn, attributes }) =>
            Ber.encode_application_constructed(
                8,
                [
                    Ber.encode_octet_str(dn),
                    Ber.encode_sequence(List.map(attributes, encode_attribute)),
                ],
            )
        DelRequest(dn) => Ber.encode_application_primitive(10, Str.to_utf8(dn))
        AbandonRequest(id) => {
            # APPLICATION 16 primitive - integer content only
            encoded = Ber.encode_integer(id)
            match Ber.decode_tlv(encoded) {
                Ok({ content, rest: _, tag: _ }) => Ber.encode_application_primitive(16, content)
                Err(_) => crash "abandon encode"
            }
        }
        ModifyDNRequest({ dn, new_rdn, delete_old_rdn, new_superior }) => {
            parts =
                [
                    Ber.encode_octet_str(dn),
                    Ber.encode_octet_str(new_rdn),
                    Ber.encode_boolean(delete_old_rdn),
                ]
            with_sup =
                match new_superior {
                    Some(sup) => List.append(parts, Ber.encode_context_primitive(0, Str.to_utf8(sup)))
                    None => parts
                }
            Ber.encode_application_constructed(12, with_sup)
        }
        CompareRequest({ dn, attribute, value }) =>
            Ber.encode_application_constructed(
                14,
                [
                    Ber.encode_octet_str(dn),
                    Ber.encode_sequence(
                        [Ber.encode_octet_str(attribute), Ber.encode_octet_str(value)],
                    ),
                ],
            )
        ExtendedRequest({ name, value }) => {
            parts = [Ber.encode_context_primitive(0, Str.to_utf8(name))]
            with_value =
                match value {
                    Some(bytes) => List.append(parts, Ber.encode_context_primitive(1, bytes))
                    None => parts
                }
            Ber.encode_application_constructed(23, with_value)
        }
        BindResponse(_)
        | SearchResultEntry(_)
        | SearchResultDone(_)
        | SearchResultReference(_)
        | ModifyResponse(_)
        | AddResponse(_)
        | DelResponse(_)
        | ModifyDNResponse(_)
        | CompareResponse(_)
        | ExtendedResponse(_)
        | Unknown(_) => crash "encode_op: response/abandon-handled types are decode-only"
    }
}

map_control_err : [BerErr([Truncated, InvalidLength]), BadUtf8({ problem : Utf8Problem, index : U64 }), EmptyInteger] -> Protocol.DecodeErr
map_control_err = |e| {
    match e {
        BerErr(inner) => BerErr(inner)
        BadUtf8(inner) => BadUtf8(inner)
        EmptyInteger => EmptyInteger
    }
}

encode_search_request : {
    base_dn : Str,
    scope : Protocol.Scope,
    deref : Protocol.DerefAliases,
    size_limit : I64,
    time_limit : I64,
    types_only : Bool,
    filter : Filter,
    attributes : List(Str),
} -> List(U8)
encode_search_request = |req| {
    scope_int =
        match req.scope {
            BaseObject => 0
            SingleLevel => 1
            WholeSubtree => 2
        }
    deref_int =
        match req.deref {
            NeverDerefAliases => 0
            DerefInSearching => 1
            DerefFindingBaseObj => 2
            DerefAlways => 3
        }
    attrs = Ber.encode_sequence(List.map(req.attributes, Ber.encode_octet_str))
    Ber.encode_application_constructed(
        3,
        [
            Ber.encode_octet_str(req.base_dn),
            Ber.encode_enumerated(scope_int),
            Ber.encode_enumerated(deref_int),
            Ber.encode_integer(req.size_limit),
            Ber.encode_integer(req.time_limit),
            Ber.encode_boolean(req.types_only),
            Filter.encode(req.filter),
            attrs,
        ],
    )
}

encode_attribute : Protocol.Attribute -> List(U8)
encode_attribute = |attr| {
    Ber.encode_sequence(
        [
            Ber.encode_octet_str(attr.type),
            Ber.encode_set(List.map(attr.values, Ber.encode_octet_string)),
        ],
    )
}

encode_change : Protocol.Change -> List(U8)
encode_change = |change| {
    op_int =
        match change.operation {
            Add => 0
            Delete => 1
            Replace => 2
        }
    Ber.encode_sequence([Ber.encode_enumerated(op_int), encode_attribute(change.attribute)])
}

encode_authentication : Protocol.Authentication -> List(U8)
encode_authentication = |authentication| {
    match authentication {
        Simple(password) => Ber.encode_context_primitive(0, Str.to_utf8(password))
        Sasl({ mechanism, credentials }) => {
            parts = [Ber.encode_octet_str(mechanism)]
            with_creds =
                match credentials {
                    Some(bytes) => List.append(parts, Ber.encode_octet_string(bytes))
                    None => parts
                }
            Ber.encode_context_constructed(3, with_creds)
        }
        SicilyNegotiate(token) => Ber.encode_context_primitive(10, token)
        SicilyResponse(token) => Ber.encode_context_primitive(11, token)
    }
}

decode_op : U8, List(U8) -> Try(Protocol, Protocol.DecodeErr)
decode_op = |tag, content| {
    match tag {
        0x61 => decode_bind_response(content)
        0x64 => decode_search_entry(content)
        0x65 => {
            result = decode_ldap_result(content) ? |e| e
            Ok(SearchResultDone(result))
        }
        0x67 => {
            result = decode_ldap_result(content) ? |e| e
            Ok(ModifyResponse(result))
        }
        0x69 => {
            result = decode_ldap_result(content) ? |e| e
            Ok(AddResponse(result))
        }
        0x6B => {
            result = decode_ldap_result(content) ? |e| e
            Ok(DelResponse(result))
        }
        0x6D => {
            result = decode_ldap_result(content) ? |e| e
            Ok(ModifyDNResponse(result))
        }
        0x6F => {
            result = decode_ldap_result(content) ? |e| e
            Ok(CompareResponse(result))
        }
        0x73 => decode_search_reference(content)
        0x78 => decode_extended_response(content)
        _ => Ok(Unknown({ tag, content }))
    }
}

decode_bind_response : List(U8) -> Try(Protocol, Protocol.DecodeErr)
decode_bind_response = |content| {
    code_tlv = Ber.decode_tlv(content) ? |e| BerErr(e)
    code_int = Ber.decode_integer(code_tlv.content) ? |_| EmptyInteger
    dn_tlv = Ber.decode_tlv(code_tlv.rest) ? |e| BerErr(e)
    diag_tlv = Ber.decode_tlv(dn_tlv.rest) ? |e| BerErr(e)
    # [7] serverSaslCreds, or Sicily Type2 stuffed into matchedDN octets (go-ldap).
    server_sasl_creds =
        match Ber.decode_tlv(diag_tlv.rest) {
            Ok({ tag: 0x87, content: creds, rest: _ }) => Some(creds)
            _ => {
                if ntlmssp_prefix(dn_tlv.content) {
                    Some(dn_tlv.content)
                } else {
                    None
                }
            }
        }
    matched_dn =
        if ntlmssp_prefix(dn_tlv.content) {
            ""
        } else {
            Ber.decode_octet_str(dn_tlv.content) ? |e| e
        }
    diagnostic = Ber.decode_octet_str(diag_tlv.content) ? |e| e
    Ok(
        BindResponse(
            {
                result_code: result_code_from_int(code_int),
                matched_dn,
                diagnostic,
                server_sasl_creds,
            },
        ),
    )
}

ntlmssp_prefix : List(U8) -> Bool
ntlmssp_prefix = |bytes| {
    List.len(bytes) >= 8
    and (
        match List.get(bytes, 0) {
            Ok('N') => True
            _ => False
        }
    )
    and (
        match List.get(bytes, 1) {
            Ok('T') => True
            _ => False
        }
    )
    and (
        match List.get(bytes, 2) {
            Ok('L') => True
            _ => False
        }
    )
    and (
        match List.get(bytes, 3) {
            Ok('M') => True
            _ => False
        }
    )
    and (
        match List.get(bytes, 4) {
            Ok('S') => True
            _ => False
        }
    )
    and (
        match List.get(bytes, 5) {
            Ok('S') => True
            _ => False
        }
    )
    and (
        match List.get(bytes, 6) {
            Ok('P') => True
            _ => False
        }
    )
    and (
        match List.get(bytes, 7) {
            Ok(0) => True
            _ => False
        }
    )
}

decode_ldap_result : List(U8) -> Try({ result_code : Protocol.ResultCode, matched_dn : Str, diagnostic : Str }, Protocol.DecodeErr)
decode_ldap_result = |content| {
    code_tlv = Ber.decode_tlv(content) ? |e| BerErr(e)
    code_int = Ber.decode_integer(code_tlv.content) ? |_| EmptyInteger
    dn_tlv = Ber.decode_tlv(code_tlv.rest) ? |e| BerErr(e)
    matched_dn = Ber.decode_octet_str(dn_tlv.content) ? |e| e
    diag_tlv = Ber.decode_tlv(dn_tlv.rest) ? |e| BerErr(e)
    diagnostic = Ber.decode_octet_str(diag_tlv.content) ? |e| e
    Ok({ result_code: result_code_from_int(code_int), matched_dn, diagnostic })
}

decode_search_entry : List(U8) -> Try(Protocol, Protocol.DecodeErr)
decode_search_entry = |content| {
    dn_tlv = Ber.decode_tlv(content) ? |e| BerErr(e)
    dn = Ber.decode_octet_str(dn_tlv.content) ? |e| e
    attrs_tlv = Ber.decode_tlv(dn_tlv.rest) ? |e| BerErr(e)
    attributes = decode_attribute_list(attrs_tlv.content) ? |e| e
    Ok(SearchResultEntry({ dn, attributes }))
}

decode_attribute_list : List(U8) -> Try(List(Protocol.Attribute), Protocol.DecodeErr)
decode_attribute_list = |bytes| {
    var $remaining = bytes
    var $attrs = []
    var $done = False
    while !$done {
        if List.is_empty($remaining) {
            $done = True
        } else {
            tlv = Ber.decode_tlv($remaining) ? |e| BerErr(e)
            attr = decode_one_attribute(tlv.content) ? |e| e
            $attrs = List.append($attrs, attr)
            $remaining = tlv.rest
        }
    }
    Ok($attrs)
}

decode_one_attribute : List(U8) -> Try(Protocol.Attribute, Protocol.DecodeErr)
decode_one_attribute = |content| {
    type_tlv = Ber.decode_tlv(content) ? |e| BerErr(e)
    attr_type = Ber.decode_octet_str(type_tlv.content) ? |e| e
    vals_tlv = Ber.decode_tlv(type_tlv.rest) ? |e| BerErr(e)
    values = decode_value_set(vals_tlv.content) ? |e| e
    Ok({ type: attr_type, values })
}

decode_value_set : List(U8) -> Try(List(List(U8)), Protocol.DecodeErr)
decode_value_set = |bytes| {
    var $remaining = bytes
    var $values = []
    var $done = False
    while !$done {
        if List.is_empty($remaining) {
            $done = True
        } else {
            tlv = Ber.decode_tlv($remaining) ? |e| BerErr(e)
            $values = List.append($values, tlv.content)
            $remaining = tlv.rest
        }
    }
    Ok($values)
}

decode_extended_response : List(U8) -> Try(Protocol, Protocol.DecodeErr)
decode_extended_response = |content| {
    result = decode_ldap_result(content) ? |e| e
    # Walk past the three LDAPResult TLVs to reach optional [10]/[11].
    code_tlv = Ber.decode_tlv(content) ? |e| BerErr(e)
    dn_tlv = Ber.decode_tlv(code_tlv.rest) ? |e| BerErr(e)
    diag_tlv = Ber.decode_tlv(dn_tlv.rest) ? |e| BerErr(e)
    { name, value } = decode_optional_ext_fields(diag_tlv.rest) ? |e| e
    Ok(
        ExtendedResponse(
            {
                result_code: result.result_code,
                matched_dn: result.matched_dn,
                diagnostic: result.diagnostic,
                name,
                value,
            },
        ),
    )
}

decode_optional_ext_fields : List(U8) -> Try({ name : [None, Some(Str)], value : [None, Some(List(U8))] }, Protocol.DecodeErr)
decode_optional_ext_fields = |bytes| {
    var $remaining = bytes
    var $name = None
    var $value = None
    var $done = False
    while !$done {
        if List.is_empty($remaining) {
            $done = True
        } else {
            tlv = Ber.decode_tlv($remaining) ? |e| BerErr(e)
            if tlv.tag == 0x8A {
                name_str = Ber.decode_octet_str(tlv.content) ? |e| e
                $name = Some(name_str)
                $remaining = tlv.rest
            } else if tlv.tag == 0x8B {
                $value = Some(tlv.content)
                $remaining = tlv.rest
            } else {
                $remaining = tlv.rest
            }
        }
    }
    Ok({ name: $name, value: $value })
}

decode_search_reference : List(U8) -> Try(Protocol, Protocol.DecodeErr)
decode_search_reference = |content| {
    var $remaining = content
    var $uris = []
    var $done = False
    while !$done {
        if List.is_empty($remaining) {
            $done = True
        } else {
            tlv = Ber.decode_tlv($remaining) ? |e| BerErr(e)
            uri = Ber.decode_octet_str(tlv.content) ? |e| e
            $uris = List.append($uris, uri)
            $remaining = tlv.rest
        }
    }
    Ok(SearchResultReference($uris))
}

result_code_from_int : I64 -> Protocol.ResultCode
result_code_from_int = |code| {
    match code {
        0 => Success
        1 => OperationsError
        2 => ProtocolError
        3 => TimeLimitExceeded
        4 => SizeLimitExceeded
        5 => CompareFalse
        6 => CompareTrue
        7 => AuthMethodNotSupported
        8 => StrongerAuthRequired
        10 => Referral
        11 => AdminLimitExceeded
        12 => UnavailableCriticalExtension
        13 => ConfidentialityRequired
        14 => SaslBindInProgress
        16 => NoSuchAttribute
        17 => UndefinedAttributeType
        18 => InappropriateMatching
        19 => ConstraintViolation
        20 => AttributeOrValueExists
        21 => InvalidAttributeSyntax
        32 => NoSuchObject
        33 => AliasProblem
        34 => InvalidDNSyntax
        36 => AliasDereferencingProblem
        48 => InappropriateAuthentication
        49 => InvalidCredentials
        50 => InsufficientAccessRights
        51 => Busy
        52 => Unavailable
        53 => UnwillingToPerform
        54 => LoopDetect
        64 => NamingViolation
        65 => ObjectClassViolation
        66 => NotAllowedOnNonLeaf
        67 => NotAllowedOnRDN
        68 => EntryAlreadyExists
        69 => ObjectClassModsProhibited
        71 => AffectsMultipleDSAs
        80 => Other
        other => UnknownCode(other)
    }
}

expect List.len(Protocol.encode_message(1, BindRequest({ version: 3, dn: "", authentication: Simple("") }))) > 5
expect List.len(Protocol.encode_message(1, BindRequest({ version: 3, dn: "cn=admin", authentication: Simple("secret") }))) > 10
expect List.len(Protocol.encode_message(2, UnbindRequest)) == 7
expect {
    creds = Protocol.sasl_plain_credentials("", "alice", "secret")
    bytes =
        Protocol.encode_message(
            1,
            BindRequest({ version: 3, dn: "", authentication: Sasl({ mechanism: "PLAIN", credentials: Some(creds) }) }),
        )
    List.len(bytes) > 20
}

# BindResponse success roundtrip
expect {
    # LDAPMessage { messageID 1, BindResponse { resultCode 0, matchedDN "", diagnosticMessage "" } }
    raw = [0x30, 0x0C, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]
    match Protocol.decode_message(raw) {
        Ok({ message_id: 1, op: BindResponse({ result_code: Success, matched_dn: "", diagnostic: "", server_sasl_creds: None }), controls: _, rest: [] }) => True
        _ => False
    }
}
expect List.len(Protocol.encode_message(3, CompareRequest({ dn: "cn=a", attribute: "cn", value: "a" }))) > 10
expect List.len(Protocol.encode_message(4, ModifyDNRequest({ dn: "cn=a", new_rdn: "cn=b", delete_old_rdn: True, new_superior: None }))) > 10
