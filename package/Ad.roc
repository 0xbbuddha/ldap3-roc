## Active Directory helpers: SID, GUID, userAccountControl, common controls.
import Internal/Wire/Ber
import Internal/Crypto/Binary
import Control
import Dn
import Entry
import Time

Ad := [Sid, Guid, Uac].{
    ## Common attributes for user tooling.
    user_attrs : List(Str)
    user_attrs = [
        "cn",
        "dn",
        "sAMAccountName",
        "userPrincipalName",
        "mail",
        "displayName",
        "memberOf",
        "objectSid",
        "objectGUID",
        "userAccountControl",
        "pwdLastSet",
        "accountExpires",
        "lastLogonTimestamp",
        "whenCreated",
        "whenChanged",
        "servicePrincipalName",
        "adminCount",
        "distinguishedName",
    ]

    ## Common attributes for group tooling.
    group_attrs : List(Str)
    group_attrs = [
        "cn",
        "sAMAccountName",
        "description",
        "member",
        "memberOf",
        "objectSid",
        "objectGUID",
        "groupType",
        "whenCreated",
        "distinguishedName",
    ]

    ## Common attributes for computer tooling.
    computer_attrs : List(Str)
    computer_attrs = [
        "cn",
        "sAMAccountName",
        "dNSHostName",
        "operatingSystem",
        "operatingSystemVersion",
        "servicePrincipalName",
        "objectSid",
        "objectGUID",
        "userAccountControl",
        "lastLogonTimestamp",
        "whenCreated",
        "distinguishedName",
    ]

    ## Filter by sAMAccountName (escaped).
    filter_sam : Str -> Str
    filter_sam = |sam| Dn.eq_filter("sAMAccountName", sam)

    ## User object by sAMAccountName.
    filter_user_sam : Str -> Str
    filter_user_sam = |sam|
        "(&(objectCategory=person)(objectClass=user)${Ad.filter_sam(sam)})"

    ## Group object by sAMAccountName (or cn fallback via filter_group_cn).
    filter_group_sam : Str -> Str
    filter_group_sam = |sam|
        "(&(objectCategory=group)${Ad.filter_sam(sam)})"

    filter_group_cn : Str -> Str
    filter_group_cn = |cn|
        "(&(objectCategory=group)${Dn.eq_filter("cn", cn)})"

    filter_computer_sam : Str -> Str
    filter_computer_sam = |sam|
        "(&(objectCategory=computer)${Ad.filter_sam(sam)})"

    ## Decode a Windows SID binary blob to `S-1-5-21-...` form.
    sid_to_str : List(U8) -> Try(Str, [TooShort, BadRevision])
    sid_to_str = |bytes| {
        if List.len(bytes) < 8 {
            Err(TooShort)
        } else {
            revision = at(bytes, 0)
            if revision != 1 {
                Err(BadRevision)
            } else {
                sub_count = U8.to_u64(at(bytes, 1))
                auth =
                    List.fold(
                        List.sublist(bytes, { start: 2, len: 6 }),
                        0,
                        |acc, b| U64.bitwise_or(U64.shl_wrap(acc, 8), U8.to_u64(b)),
                    )
                needed = 8 + sub_count * 4
                if List.len(bytes) < needed {
                    Err(TooShort)
                } else {
                    var $parts = ["S-1", U64.to_str(auth)]
                    var $i = 0.U64
                    while $i < sub_count {
                        o = 8 + $i * 4
                        sub = u32_le(bytes, o)
                        $parts = List.append($parts, U32.to_str(sub))
                        $i = $i + 1
                    }
                    Ok(Str.join_with($parts, "-"))
                }
            }
        }
    }

    ## Decode objectGUID (16 bytes) to dashed hex GUID.
    guid_to_str : List(U8) -> Try(Str, [BadLength])
    guid_to_str = |bytes| {
        if List.len(bytes) != 16 {
            Err(BadLength)
        } else {
            d1 = u32_le(bytes, 0)
            d2 = u16_le(bytes, 4)
            d3 = u16_le(bytes, 6)
            rest = List.sublist(bytes, { start: 8, len: 8 })
            Ok(
                "${u32_hex(d1)}-${u16_hex(d2)}-${u16_hex(d3)}-${Binary.to_hex(List.sublist(rest, { start: 0, len: 2 }))}-${Binary.to_hex(List.sublist(rest, { start: 2, len: 6 }))}",
            )
        }
    }

    sid_of : Entry -> [None, Some(Str)]
    sid_of = |entry| {
        match Entry.get_bytes(entry, "objectSid") {
            Some(b) => {
                match Ad.sid_to_str(b) {
                    Ok(s) => Some(s)
                    Err(_) => None
                }
            }
            None => None
        }
    }

    guid_of : Entry -> [None, Some(Str)]
    guid_of = |entry| {
        match Entry.get_bytes(entry, "objectGUID") {
            Some(b) => {
                match Ad.guid_to_str(b) {
                    Ok(s) => Some(s)
                    Err(_) => None
                }
            }
            None => None
        }
    }

    uac_account_disable : U32
    uac_account_disable = 0x0002
    uac_normal_account : U32
    uac_normal_account = 0x0200
    uac_dont_expire_password : U32
    uac_dont_expire_password = 0x10000

    uac_of : Entry -> [None, Some(U32)]
    uac_of = |entry| {
        match Entry.get(entry, "userAccountControl") {
            Some(s) => {
                match U32.from_str(s) {
                    Ok(v) => Some(v)
                    Err(_) => None
                }
            }
            None => None
        }
    }

    uac_has : U32, U32 -> Bool
    uac_has = |uac, flag| U32.bitwise_and(uac, flag) != 0

    ## LDAP_SERVER_SHOW_DELETED_OID
    show_deleted : Control
    show_deleted = { oid: "1.2.840.113556.1.4.417", critical: False, value: None }

    ## LDAP_SERVER_DOMAIN_SCOPE_OID - no referrals
    domain_scope : Control
    domain_scope = { oid: "1.2.840.113556.1.4.1339", critical: False, value: None }

    ## LDAP_SERVER_EXTENDED_DN_OID (empty value = default format)
    extended_dn : Control
    extended_dn = { oid: "1.2.840.113556.1.4.529", critical: False, value: None }

    ## LDAP_SERVER_SD_FLAGS_OID
    sd_flags : U32 -> Control
    sd_flags = |flags| {
        { oid: "1.2.840.113556.1.4.801", critical: False, value: Some(Control.encode_integer_seq(flags)) }
    }

    ## LDAP_SERVER_DIRSYNC_OID - incremental sync cookie.
    dirsync_oid : Str
    dirsync_oid = "1.2.840.113556.1.4.841"

    ## go-ldap DirSync flags.
    dirsync_object_security : U32
    dirsync_object_security = 0x00000001
    dirsync_ancestors_first_order : U32
    dirsync_ancestors_first_order = 0x00000800
    dirsync_public_data_only : U32
    dirsync_public_data_only = 0x00002000
    dirsync_incremental_values : U32
    dirsync_incremental_values = 0x80000000

    dirsync : { flags : U32, max_bytes : U32, cookie : List(U8) } -> Control
    dirsync = |req| {
        value =
            Ber.encode_sequence(
                [
                    Ber.encode_integer(U32.to_i64(req.flags)),
                    Ber.encode_integer(U32.to_i64(req.max_bytes)),
                    Ber.encode_octet_string(req.cookie),
                ],
            )
        { oid: Ad.dirsync_oid, critical: True, value: Some(value) }
    }

    decode_dirsync_cookie : List(U8) -> Try(List(U8), [BerErr([Truncated, InvalidLength]), EmptyInteger, UnexpectedTag(U8)])
    decode_dirsync_cookie = |value| {
        seq = Ber.decode_tlv(value) ? |e| BerErr(e)
        if seq.tag != 0x30 {
            Err(UnexpectedTag(seq.tag))
        } else {
            flags_tlv = Ber.decode_tlv(seq.content) ? |e| BerErr(e)
            max_tlv = Ber.decode_tlv(flags_tlv.rest) ? |e| BerErr(e)
            cookie_tlv = Ber.decode_tlv(max_tlv.rest) ? |e| BerErr(e)
            Ok(cookie_tlv.content)
        }
    }

    ## LDAP_SERVER_ASQ_OID - attribute scoped query on DN-valued attr.
    asq : Str -> Control
    asq = |attribute| {
        { oid: "1.2.840.113556.1.4.1504", critical: False, value: Some(Ber.encode_octet_str(attribute)) }
    }

    ## LDAP_SERVER_NOTIFICATION_OID - persistent search style notifications.
    notification : Control
    notification = { oid: "1.2.840.113556.1.4.528", critical: True, value: None }

    ## LDAP_SERVER_LAZY_COMMIT_OID
    lazy_commit : Control
    lazy_commit = { oid: "1.2.840.113556.1.4.619", critical: False, value: None }

    ## LDAP_SERVER_PERMISSIVE_MODIFY_OID
    permissive_modify : Control
    permissive_modify = { oid: "1.2.840.113556.1.4.1413", critical: False, value: None }

    uac_lockout : U32
    uac_lockout = 0x0010
    uac_passwd_notreqd : U32
    uac_passwd_notreqd = 0x0020
    uac_passwd_cant_change : U32
    uac_passwd_cant_change = 0x0040
    uac_encrypted_text : U32
    uac_encrypted_text = 0x0080
    uac_temp_duplicate : U32
    uac_temp_duplicate = 0x0100
    uac_interdomain_trust : U32
    uac_interdomain_trust = 0x0800
    uac_workstation_trust : U32
    uac_workstation_trust = 0x1000
    uac_server_trust : U32
    uac_server_trust = 0x2000
    uac_smartcard_required : U32
    uac_smartcard_required = 0x40000
    uac_trusted_for_delegation : U32
    uac_trusted_for_delegation = 0x80000
    uac_not_delegated : U32
    uac_not_delegated = 0x100000
    uac_use_des_key_only : U32
    uac_use_des_key_only = 0x200000
    uac_dont_require_preauth : U32
    uac_dont_require_preauth = 0x400000
    uac_password_expired : U32
    uac_password_expired = 0x800000
    uac_trusted_to_auth_for_delegation : U32
    uac_trusted_to_auth_for_delegation = 0x1000000

    ## Filter snippet for enabled normal user accounts.
    filter_enabled_user : Str
    filter_enabled_user = "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"

    ## Filter for group objects.
    filter_group : Str
    filter_group = "(objectCategory=group)"

    ## Filter for computer objects.
    filter_computer : Str
    filter_computer = "(objectCategory=computer)"

    ## Matching rule OIDs used in AD extensible filters.
    ldap_matching_rule_bit_and : Str
    ldap_matching_rule_bit_and = "1.2.840.113556.1.4.803"
    ldap_matching_rule_bit_or : Str
    ldap_matching_rule_bit_or = "1.2.840.113556.1.4.804"
    ldap_matching_rule_in_chain : Str
    ldap_matching_rule_in_chain = "1.2.840.113556.1.4.1941"

    ## `(attr:1.2.840.113556.1.4.803:=flags)` - all bits set.
    filter_bit_and : Str, U32 -> Str
    filter_bit_and = |attr, flags|
        "(${attr}:${Ad.ldap_matching_rule_bit_and}:=${U32.to_str(flags)})"

    ## `(attr:1.2.840.113556.1.4.804:=flags)` - any bit set.
    filter_bit_or : Str, U32 -> Str
    filter_bit_or = |attr, flags|
        "(${attr}:${Ad.ldap_matching_rule_bit_or}:=${U32.to_str(flags)})"

    ## Nested group membership: `(member:1.2.840.113556.1.4.1941:=dn)`.
    ## Finds groups that contain `dn` directly or via nesting.
    filter_member_of_chain : Str -> Str
    filter_member_of_chain = |dn|
        "(member:${Ad.ldap_matching_rule_in_chain}:=${Dn.escape_filter(dn)})"

    ## Inverse chain on memberOf (objects that are member of group `dn` including nested).
    filter_memberof_chain : Str -> Str
    filter_memberof_chain = |dn|
        "(memberOf:${Ad.ldap_matching_rule_in_chain}:=${Dn.escape_filter(dn)})"

    ## Privileged / adminCount=1 accounts.
    filter_admin_count : Str
    filter_admin_count = "(adminCount=1)"

    filter_admin_users : Str
    filter_admin_users =
        "(&(objectCategory=person)(objectClass=user)${Ad.filter_admin_count})"

    ## `pwdLastSet` -> Unix seconds if set.
    pwd_last_set_unix : Entry -> [None, Some(U64)]
    pwd_last_set_unix = |entry| {
        match Entry.get(entry, "pwdLastSet") {
            Some(s) => Time.filetime_attr_unix(s)
            None => None
        }
    }

    ## `accountExpires` -> Unix seconds; `None` if never / missing.
    account_expires_unix : Entry -> [None, Some(U64)]
    account_expires_unix = |entry| {
        match Entry.get(entry, "accountExpires") {
            Some(s) => Time.filetime_attr_unix(s)
            None => None
        }
    }

    ## True when accountExpires is 0 or max int64.
    account_never_expires : Entry -> Bool
    account_never_expires = |entry| {
        match Entry.get(entry, "accountExpires") {
            Some(s) => Time.account_never_expires(s)
            None => True
        }
    }

    ## `lastLogon` / `lastLogonTimestamp` FILETIME -> Unix seconds.
    last_logon_unix : Entry -> [None, Some(U64)]
    last_logon_unix = |entry| {
        match Entry.get(entry, "lastLogonTimestamp") {
            Some(s) => Time.filetime_attr_unix(s)
            None => {
                match Entry.get(entry, "lastLogon") {
                    Some(s) => Time.filetime_attr_unix(s)
                    None => None
                }
            }
        }
    }

    ## `whenCreated` GeneralizedTime -> Unix seconds.
    when_created_unix : Entry -> [None, Some(U64)]
    when_created_unix = |entry| {
        match Entry.get(entry, "whenCreated") {
            Some(s) => {
                match Time.parse_generalized(s) {
                    Ok(v) => Some(v)
                    Err(_) => None
                }
            }
            None => None
        }
    }

    ## `whenChanged` GeneralizedTime -> Unix seconds.
    when_changed_unix : Entry -> [None, Some(U64)]
    when_changed_unix = |entry| {
        match Entry.get(entry, "whenChanged") {
            Some(s) => {
                match Time.parse_generalized(s) {
                    Ok(v) => Some(v)
                    Err(_) => None
                }
            }
            None => None
        }
    }

    ## All `servicePrincipalName` values.
    spns : Entry -> List(Str)
    spns = |entry| Entry.get_values(entry, "servicePrincipalName")

    ## Parse `service/host` (or `service/host:port`) into parts.
    parse_spn : Str -> { service : Str, host : Str }
    parse_spn = |spn| {
        { left, right } = split_once_char(spn, '/')
        if Str.is_empty(right) {
            { service: spn, host: "" }
        } else {
            { service: left, host: right }
        }
    }

    ## Filter string for an exact SPN (escaped).
    filter_spn : Str -> Str
    filter_spn = |spn| Dn.eq_filter("servicePrincipalName", spn)

    ## ACE (simple or object). Object GUIDs are dashed hex when present.
    Ace : {
        ace_type : U8,
        ace_flags : U8,
        access_mask : U32,
        sid : Str,
        object_type : [None, Some(Str)],
        inherited_object_type : [None, Some(Str)],
    }

    ## nTSecurityDescriptor: owner/group + DACL/SACL ACEs.
    SdInfo : {
        owner_sid : [None, Some(Str)],
        group_sid : [None, Some(Str)],
        dacl_ace_count : U16,
        dacl_aces : List(Ace),
        sacl_ace_count : U16,
        sacl_aces : List(Ace),
        control : U16,
    }

    ## Common access-mask bits (AD / Windows).
    right_generic_all : U32
    right_generic_all = 0x10000000
    right_generic_write : U32
    right_generic_write = 0x40000000
    right_generic_read : U32
    right_generic_read = 0x80000000
    right_write_dacl : U32
    right_write_dacl = 0x00040000
    right_write_owner : U32
    right_write_owner = 0x00080000
    right_delete : U32
    right_delete = 0x00010000
    right_ds_control_access : U32
    right_ds_control_access = 0x00000100
    right_ds_write_prop : U32
    right_ds_write_prop = 0x00000020

    parse_sd : List(U8) -> Try(SdInfo, [TooShort, BadRevision, BadSid([TooShort, BadRevision])])
    parse_sd = |bytes| {
        if List.len(bytes) < 20 {
            Err(TooShort)
        } else {
            revision = at(bytes, 0)
            if revision != 1 {
                Err(BadRevision)
            } else {
                control = u16_le(bytes, 2)
                off_owner = U32.to_u64(u32_le(bytes, 4))
                off_group = U32.to_u64(u32_le(bytes, 8))
                off_sacl = U32.to_u64(u32_le(bytes, 12))
                off_dacl = U32.to_u64(u32_le(bytes, 16))
                owner_sid = sid_at(bytes, off_owner)
                group_sid = sid_at(bytes, off_group)
                dacl_aces = parse_acl_aces(bytes, off_dacl)
                sacl_aces = parse_acl_aces(bytes, off_sacl)
                Ok(
                    {
                        owner_sid,
                        group_sid,
                        dacl_ace_count: U64.to_u16_wrap(List.len(dacl_aces)),
                        dacl_aces,
                        sacl_ace_count: U64.to_u16_wrap(List.len(sacl_aces)),
                        sacl_aces,
                        control,
                    },
                )
            }
        }
    }

    ## SD from an entry's `nTSecurityDescriptor` if present.
    sd_of : Entry -> [None, Some(SdInfo)]
    sd_of = |entry| {
        match Entry.get_bytes(entry, "nTSecurityDescriptor") {
            Some(b) => {
                match Ad.parse_sd(b) {
                    Ok(info) => Some(info)
                    Err(_) => None
                }
            }
            None => None
        }
    }

    ## Compact SDDL (`O:…G:…D:…S:…`). Masks use hex when not a single generic right.
    sd_to_sddl : SdInfo -> Str
    sd_to_sddl = |sd| {
        o =
            match sd.owner_sid {
                Some(s) => "O:${s}"
                None => ""
            }
        g =
            match sd.group_sid {
                Some(s) => "G:${s}"
                None => ""
            }
        d =
            if List.is_empty(sd.dacl_aces) {
                ""
            } else {
                "D:${aces_to_sddl(sd.dacl_aces)}"
            }
        s =
            if List.is_empty(sd.sacl_aces) {
                ""
            } else {
                "S:${aces_to_sddl(sd.sacl_aces)}"
            }
        Str.join_with(List.keep_if([o, g, d, s], |x| !Str.is_empty(x)), "")
    }

    ## True when adminCount is present and equals 1.
    is_admin_count : Entry -> Bool
    is_admin_count = |entry| {
        match Entry.get(entry, "adminCount") {
            Some("1") => True
            _ => False
        }
    }

    ## Human label for common ACE types.
    ace_type_str : U8 -> Str
    ace_type_str = |t| {
        match t {
            0 => "ACCESS_ALLOWED"
            1 => "ACCESS_DENIED"
            2 => "SYSTEM_AUDIT"
            5 => "ACCESS_ALLOWED_OBJECT"
            6 => "ACCESS_DENIED_OBJECT"
            7 => "SYSTEM_AUDIT_OBJECT"
            _ => "ACE_${U8.to_str(t)}"
        }
    }

    ## Mask helpers (BloodHound-style interesting rights).
    ace_has_right : Ace, U32 -> Bool
    ace_has_right = |ace, right| U32.bitwise_and(ace.access_mask, right) != 0

    ace_is_allow : Ace -> Bool
    ace_is_allow = |ace| ace.ace_type == 0 or ace.ace_type == 5

    ace_grants_generic_all : Ace -> Bool
    ace_grants_generic_all = |ace| Ad.ace_is_allow(ace) and Ad.ace_has_right(ace, Ad.right_generic_all)

    ace_grants_write_dacl : Ace -> Bool
    ace_grants_write_dacl = |ace| Ad.ace_is_allow(ace) and Ad.ace_has_right(ace, Ad.right_write_dacl)

    ace_grants_write_owner : Ace -> Bool
    ace_grants_write_owner = |ace| Ad.ace_is_allow(ace) and Ad.ace_has_right(ace, Ad.right_write_owner)

    ## ACEs that grant interesting control rights to `sid` (exact match).
    interesting_aces_for_sid : SdInfo, Str -> List(Ace)
    interesting_aces_for_sid = |sd, sid| {
        List.keep_if(
            sd.dacl_aces,
            |ace| {
                ace.sid == sid
                and Ad.ace_is_allow(ace)
                and (
                    Ad.ace_grants_generic_all(ace)
                    or Ad.ace_grants_write_dacl(ace)
                    or Ad.ace_grants_write_owner(ace)
                    or Ad.ace_has_right(ace, Ad.right_generic_write)
                    or Ad.ace_has_right(ace, Ad.right_ds_control_access)
                )
            },
        )
    }

    ## Unconstrained delegation (TRUSTED_FOR_DELEGATION).
    filter_unconstrained_delegation : Str
    filter_unconstrained_delegation = {
        bit = Ad.filter_bit_and("userAccountControl", Ad.uac_trusted_for_delegation)
        "(&(|(objectCategory=person)(objectCategory=computer))${bit})"
    }

    ## Constrained delegation (TRUSTED_TO_AUTH_FOR_DELEGATION / S4U2Proxy).
    filter_constrained_delegation : Str
    filter_constrained_delegation = {
        bit = Ad.filter_bit_and("userAccountControl", Ad.uac_trusted_to_auth_for_delegation)
        "(&(|(objectCategory=person)(objectCategory=computer))${bit})"
    }

    ## AS-REP roastable (DONT_REQUIRE_PREAUTH).
    filter_asrep : Str
    filter_asrep = {
        bit = Ad.filter_bit_and("userAccountControl", Ad.uac_dont_require_preauth)
        "(&(objectCategory=person)(objectClass=user)${bit})"
    }

    ## Accounts with msDS-AllowedToDelegateTo set (any value).
    filter_allowed_to_delegate : Str
    filter_allowed_to_delegate = "(msDS-AllowedToDelegateTo=*)"

    ## Resource-based constrained delegation targets.
    filter_allowed_to_act : Str
    filter_allowed_to_act = "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)"

    msds_allowed_to_delegate : Entry -> List(Str)
    msds_allowed_to_delegate = |entry| Entry.get_values(entry, "msDS-AllowedToDelegateTo")

    is_unconstrained_delegation : Entry -> Bool
    is_unconstrained_delegation = |entry| {
        match Ad.uac_of(entry) {
            Some(uac) => Ad.uac_has(uac, Ad.uac_trusted_for_delegation)
            None => False
        }
    }

    is_constrained_delegation : Entry -> Bool
    is_constrained_delegation = |entry| {
        match Ad.uac_of(entry) {
            Some(uac) => Ad.uac_has(uac, Ad.uac_trusted_to_auth_for_delegation)
            None => False
        }
    }

    is_asrep_roastable : Entry -> Bool
    is_asrep_roastable = |entry| {
        match Ad.uac_of(entry) {
            Some(uac) => Ad.uac_has(uac, Ad.uac_dont_require_preauth)
            None => False
        }
    }
}

parse_acl_aces : List(U8), U64 -> List(Ad.Ace)
parse_acl_aces = |bytes, offset| {
    # ACL: Revision(1) Sbz1(1) AclSize(2) AceCount(2) Sbz2(2)
    if offset == 0 or offset + 8 > List.len(bytes) {
        []
    } else {
        ace_count = U16.to_u64(u16_le(bytes, offset + 4))
        var $pos = offset + 8
        var $i = 0.U64
        var $out = []
        while $i < ace_count and $pos + 8 <= List.len(bytes) {
            ace_type = at(bytes, $pos)
            ace_flags = at(bytes, $pos + 1)
            ace_size = U16.to_u64(u16_le(bytes, $pos + 2))
            if ace_size < 8 or $pos + ace_size > List.len(bytes) {
                $i = ace_count
            } else {
                match parse_one_ace(bytes, $pos, ace_type, ace_flags, ace_size) {
                    Some(ace) => {
                        $out = List.append($out, ace)
                    }
                    None => {}
                }
                $pos = $pos + ace_size
                $i = $i + 1
            }
        }
        $out
    }
}

parse_one_ace : List(U8), U64, U8, U8, U64 -> [None, Some(Ad.Ace)]
parse_one_ace = |bytes, pos, ace_type, ace_flags, ace_size| {
    if ace_type == 0 or ace_type == 1 or ace_type == 2 {
        # ACCESS_* / SYSTEM_AUDIT: Mask(4) + SID
        mask = u32_le(bytes, pos + 4)
        sid_bytes = List.sublist(bytes, { start: pos + 8, len: ace_size - 8 })
        match Ad.sid_to_str(sid_bytes) {
            Ok(sid) => Some({ ace_type, ace_flags, access_mask: mask, sid, object_type: None, inherited_object_type: None })
            Err(_) => None
        }
    } else if ace_type == 5 or ace_type == 6 or ace_type == 7 {
        # Object ACE: Mask(4) Flags(4) [ObjectType 16] [InheritedObjectType 16] SID
        if ace_size < 12 {
            None
        } else {
            mask = u32_le(bytes, pos + 4)
            flags = u32_le(bytes, pos + 8)
            var $off = 12.U64
            object_type =
                if U32.bitwise_and(flags, 1) != 0 and $off + 16 <= ace_size {
                    guid = guid_at(bytes, pos + $off)
                    $off = $off + 16
                    guid
                } else {
                    None
                }
            inherited_object_type =
                if U32.bitwise_and(flags, 2) != 0 and $off + 16 <= ace_size {
                    guid = guid_at(bytes, pos + $off)
                    $off = $off + 16
                    guid
                } else {
                    None
                }
            if $off >= ace_size {
                None
            } else {
                sid_bytes = List.sublist(bytes, { start: pos + $off, len: ace_size - $off })
                match Ad.sid_to_str(sid_bytes) {
                    Ok(sid) => Some({ ace_type, ace_flags, access_mask: mask, sid, object_type, inherited_object_type })
                    Err(_) => None
                }
            }
        }
    } else {
        None
    }
}

guid_at : List(U8), U64 -> [None, Some(Str)]
guid_at = |bytes, offset| {
    if offset + 16 > List.len(bytes) {
        None
    } else {
        match Ad.guid_to_str(List.sublist(bytes, { start: offset, len: 16 })) {
            Ok(s) => Some(s)
            Err(_) => None
        }
    }
}

aces_to_sddl : List(Ad.Ace) -> Str
aces_to_sddl = |aces| {
    Str.join_with(List.map(aces, ace_to_sddl), "")
}

ace_to_sddl : Ad.Ace -> Str
ace_to_sddl = |ace| {
    kind =
        if ace.ace_type == 0 or ace.ace_type == 5 {
            "A"
        } else if ace.ace_type == 1 or ace.ace_type == 6 {
            "D"
        } else if ace.ace_type == 2 or ace.ace_type == 7 {
            "AU"
        } else {
            "A"
        }
    flags = ace_flags_sddl(ace.ace_flags)
    rights = mask_to_sddl(ace.access_mask)
    obj =
        match ace.object_type {
            Some(g) => g
            None => ""
        }
    iobj =
        match ace.inherited_object_type {
            Some(g) => g
            None => ""
        }
    "(${kind};${flags};${rights};${obj};${iobj};${ace.sid})"
}

ace_flags_sddl : U8 -> Str
ace_flags_sddl = |f| {
    var $out = ""
    if U8.bitwise_and(f, 0x01) != 0 {
        $out = Str.concat($out, "OI")
    }
    if U8.bitwise_and(f, 0x02) != 0 {
        $out = Str.concat($out, "CI")
    }
    if U8.bitwise_and(f, 0x08) != 0 {
        $out = Str.concat($out, "IO")
    }
    if U8.bitwise_and(f, 0x10) != 0 {
        $out = Str.concat($out, "ID")
    }
    $out
}

mask_to_sddl : U32 -> Str
mask_to_sddl = |mask| {
    if mask == Ad.right_generic_all {
        "GA"
    } else if mask == Ad.right_generic_write {
        "GW"
    } else if mask == Ad.right_generic_read {
        "GR"
    } else if mask == Ad.right_write_dacl {
        "WD"
    } else if mask == Ad.right_write_owner {
        "WO"
    } else {
        "0x${u32_hex(mask)}"
    }
}

sid_at : List(U8), U64 -> [None, Some(Str)]
sid_at = |bytes, offset| {
    if offset == 0 or offset >= List.len(bytes) {
        None
    } else {
        rest = List.drop_first(bytes, offset)
        # SID length = 8 + subauth_count * 4
        if List.len(rest) < 2 {
            None
        } else {
            sub = U8.to_u64(at(rest, 1))
            needed = 8 + sub * 4
            if List.len(rest) < needed {
                None
            } else {
                match Ad.sid_to_str(List.sublist(rest, { start: 0, len: needed })) {
                    Ok(s) => Some(s)
                    Err(_) => None
                }
            }
        }
    }
}

dacl_count : List(U8), U64 -> U16
dacl_count = |bytes, offset| {
    # ACL: Revision(1) Sbz1(1) AclSize(2) AceCount(2) Sbz2(2)
    if offset == 0 or offset + 8 > List.len(bytes) {
        0
    } else {
        u16_le(bytes, offset + 4)
    }
}

split_once_char : Str, U8 -> { left : Str, right : Str }
split_once_char = |s, sep| {
    bytes = Str.to_utf8(s)
    var $i = 0.U64
    var $found = None
    for b in bytes {
        if $found == None and b == sep {
            $found = Some($i)
        }
        $i = $i + 1
    }
    match $found {
        Some(i) => {
            left = match Str.from_utf8(List.sublist(bytes, { start: 0, len: i })) {
                Ok(x) => x
                Err(_) => ""
            }
            right = match Str.from_utf8(List.drop_first(bytes, i + 1)) {
                Ok(x) => x
                Err(_) => ""
            }
            { left, right }
        }
        None => { left: s, right: "" }
    }
}

at : List(U8), U64 -> U8
at = |xs, i| {
    match List.get(xs, i) {
        Ok(v) => v
        Err(_) => 0
    }
}

u32_le : List(U8), U64 -> U32
u32_le = |xs, o| {
    b0 = U8.to_u32(at(xs, o))
    b1 = U8.to_u32(at(xs, o + 1))
    b2 = U8.to_u32(at(xs, o + 2))
    b3 = U8.to_u32(at(xs, o + 3))
    U32.bitwise_or(
        U32.bitwise_or(b0, U32.shl_wrap(b1, 8)),
        U32.bitwise_or(U32.shl_wrap(b2, 16), U32.shl_wrap(b3, 24)),
    )
}

u16_le : List(U8), U64 -> U16
u16_le = |xs, o| {
    b0 = U8.to_u32(at(xs, o))
    b1 = U8.to_u32(at(xs, o + 1))
    U32.to_u16_wrap(U32.bitwise_or(b0, U32.shl_wrap(b1, 8)))
}

u32_hex : U32 -> Str
u32_hex = |v| {
    Binary.to_hex(
        [
            U32.to_u8_wrap(U32.shr_wrap(v, 24)),
            U32.to_u8_wrap(U32.shr_wrap(v, 16)),
            U32.to_u8_wrap(U32.shr_wrap(v, 8)),
            U32.to_u8_wrap(v),
        ],
    )
}

u16_hex : U16 -> Str
u16_hex = |v| {
    x = U16.to_u32(v)
    Binary.to_hex(
        [
            U32.to_u8_wrap(U32.shr_wrap(x, 8)),
            U32.to_u8_wrap(x),
        ],
    )
}

expect {
    sid = [0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00]
    Ad.sid_to_str(sid) == Ok("S-1-5-32-544")
}
expect Ad.uac_has(0x0202, Ad.uac_account_disable)
expect Ad.filter_bit_and("userAccountControl", 2) == "(userAccountControl:1.2.840.113556.1.4.803:=2)"
expect Str.contains(Ad.filter_user_sam("ho*dor"), "sAMAccountName=ho\\2ador")
expect List.len(Ad.user_attrs) > 5
expect List.len(Ad.group_attrs) > 3

expect {
    ctrl = Ad.dirsync({ flags: 1, max_bytes: 1048576, cookie: [] })
    ctrl.oid == Ad.dirsync_oid and ctrl.critical
}
expect Ad.parse_spn("HOST/winterfell.north.sevenkingdoms.local")
    == { service: "HOST", host: "winterfell.north.sevenkingdoms.local" }
expect Ad.filter_spn("HOST/dc") == "(servicePrincipalName=HOST/dc)"
expect {
    # minimal SD: rev=1, control=0, owner@20, group@0, sacl=0, dacl=0, then SID S-1-5-32-544
    sid = [0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00]
    header = [0x01, 0x00, 0x00, 0x00, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    bytes = List.concat(header, sid)
    match Ad.parse_sd(bytes) {
        Ok({
            owner_sid: Some("S-1-5-32-544"),
            group_sid: None,
            dacl_ace_count: 0,
            dacl_aces: [],
            sacl_ace_count: 0,
            sacl_aces: [],
            control: _,
        }) => True
        _ => False
    }
}
expect {
    info = {
        owner_sid: Some("S-1-5-32-544"),
        group_sid: None,
        dacl_ace_count: 1,
        dacl_aces: [
            {
                ace_type: 0,
                ace_flags: 0,
                access_mask: Ad.right_generic_all,
                sid: "S-1-5-21-1-2-3-4",
                object_type: None,
                inherited_object_type: None,
            },
        ],
        sacl_ace_count: 0,
        sacl_aces: [],
        control: 0,
    }
    Ad.sd_to_sddl(info) == "O:S-1-5-32-544D:(A;;GA;;;S-1-5-21-1-2-3-4)"
}
expect Str.contains(Ad.filter_asrep, "1.2.840.113556.1.4.803")
expect Str.contains(Ad.filter_constrained_delegation, "objectCategory=computer")
