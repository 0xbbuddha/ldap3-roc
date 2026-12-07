## Server info extracted from the Root DSE (ldap3 Server.info style).
import Entry

Info := {
    naming_contexts : List(Str),
    default_naming_context : [None, Some(Str)],
    schema_naming_context : [None, Some(Str)],
    supported_ldap_version : List(Str),
    supported_sasl_mechanisms : List(Str),
    supported_controls : List(Str),
    supported_extensions : List(Str),
    supported_features : List(Str),
    dns_host_name : [None, Some(Str)],
    server_name : [None, Some(Str)],
    vendor_name : [None, Some(Str)],
    vendor_version : [None, Some(Str)],
    raw : Entry,
}.{
    ## Attributes commonly requested for Root DSE discovery.
    attributes : List(Str)
    attributes = [
        "namingContexts",
        "defaultNamingContext",
        "schemaNamingContext",
        "supportedLDAPVersion",
        "supportedSASLMechanisms",
        "supportedControl",
        "supportedExtension",
        "supportedFeatures",
        "dnsHostName",
        "serverName",
        "vendorName",
        "vendorVersion",
        "highestCommittedUSN",
        "domainFunctionality",
        "forestFunctionality",
        "domainControllerFunctionality",
    ]

    from_entry : Entry -> Info
    from_entry = |entry| {
        {
            naming_contexts: Entry.get_values(entry, "namingContexts"),
            default_naming_context: Entry.get(entry, "defaultNamingContext"),
            schema_naming_context: Entry.get(entry, "schemaNamingContext"),
            supported_ldap_version: Entry.get_values(entry, "supportedLDAPVersion"),
            supported_sasl_mechanisms: Entry.get_values(entry, "supportedSASLMechanisms"),
            supported_controls: Entry.get_values(entry, "supportedControl"),
            supported_extensions: Entry.get_values(entry, "supportedExtension"),
            supported_features: Entry.get_values(entry, "supportedFeatures"),
            dns_host_name: Entry.get(entry, "dnsHostName"),
            server_name: Entry.get(entry, "serverName"),
            vendor_name: Entry.get(entry, "vendorName"),
            vendor_version: Entry.get(entry, "vendorVersion"),
            raw: entry,
        }
    }

    ## True if Root DSE advertises a control OID.
    has_control : Info, Str -> Bool
    has_control = |info, oid| List.any(info.supported_controls, |x| x == oid)

    ## True if Root DSE advertises an extension OID.
    has_extension : Info, Str -> Bool
    has_extension = |info, oid| List.any(info.supported_extensions, |x| x == oid)

    ## True if a SASL mechanism is advertised.
    has_sasl : Info, Str -> Bool
    has_sasl = |info, mech| {
        needle = ascii_lower(mech)
        List.any(info.supported_sasl_mechanisms, |m| ascii_lower(m) == needle)
    }

    ## Short multi-line summary for CLIs / debugging.
    to_str : Info -> Str
    to_str = |info| {
        default_nc =
            match info.default_naming_context {
                Some(v) => v
                None => "-"
            }
        dns =
            match info.dns_host_name {
                Some(v) => v
                None => "-"
            }
        ncs = Str.join_with(info.naming_contexts, ", ")
        sasl = Str.join_with(info.supported_sasl_mechanisms, ", ")
        versions = Str.join_with(info.supported_ldap_version, ", ")
        Str.join_with(
            [
                "dnsHostName: ${dns}",
                "defaultNamingContext: ${default_nc}",
                "namingContexts: ${ncs}",
                "supportedLDAPVersion: ${versions}",
                "supportedSASLMechanisms: ${sasl}",
                "supportedControl: ${U64.to_str(List.len(info.supported_controls))}",
                "supportedExtension: ${U64.to_str(List.len(info.supported_extensions))}",
            ],
            "\n",
        )
    }
}

ascii_lower : Str -> Str
ascii_lower = |s| {
    bytes =
        List.map(
            Str.to_utf8(s),
            |b| {
                if b >= 'A' and b <= 'Z' {
                    b + 32
                } else {
                    b
                }
            },
        )
    match Str.from_utf8(bytes) {
        Ok(out) => out
        Err(_) => s
    }
}

expect {
    e =
        Entry.empty("")
            .with_attribute("defaultNamingContext", ["DC=north,DC=sevenkingdoms,DC=local"])
            .with_attribute("namingContexts", ["DC=north,DC=sevenkingdoms,DC=local"])
            .with_attribute("supportedSASLMechanisms", ["GSSAPI", "GSS-SPNEGO", "EXTERNAL"])
            .with_attribute("supportedControl", ["1.2.840.113556.1.4.319"])
            .with_attribute("supportedExtension", ["1.3.6.1.4.1.4203.1.11.3"])
    info = Info.from_entry(e)
    info.default_naming_context == Some("DC=north,DC=sevenkingdoms,DC=local")
        and List.len(info.supported_sasl_mechanisms) == 3
        and Info.has_sasl(info, "gssapi")
        and Info.has_control(info, "1.2.840.113556.1.4.319")
        and Info.has_extension(info, "1.3.6.1.4.1.4203.1.11.3")
}
