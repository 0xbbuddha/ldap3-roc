## Authentication helpers (simple + SASL), kept separate from the TCP client.
## No Kerberos/GSSAPI here yet.
import Protocol

Auth := [Simple, Sasl].{
    simple : Str -> Protocol.Authentication
    simple = |password| Simple(password)

    anonymous : Protocol.Authentication
    anonymous = Simple("")

    ## `user@domain` (UPN), common for AD simple bind.
    upn : Str, Str -> Str
    upn = |user, domain| "${user}@${domain}"

    ## `DOMAIN\\user` (NetBIOS), also accepted by many DCs for simple bind.
    netbios : Str, Str -> Str
    netbios = |domain, user| "${domain}\\${user}"

    ## SASL PLAIN (RFC 4616): authzid often `""`.
    sasl_plain : Str, Str, Str -> Protocol.Authentication
    sasl_plain = |authzid, authcid, password| {
        creds = Protocol.sasl_plain_credentials(authzid, authcid, password)
        Sasl({ mechanism: "PLAIN", credentials: Some(creds) })
    }

    sasl : Str, [None, Some(List(U8))] -> Protocol.Authentication
    sasl = |mechanism, credentials| Sasl({ mechanism, credentials })

    ## First DIGEST-MD5 bind step: mechanism only, empty DN, no credentials yet.
    digest_md5_start : Protocol.Authentication
    digest_md5_start = Sasl({ mechanism: "DIGEST-MD5", credentials: None })

    ## Sicily NTLM Type1 (AuthenticationChoice [10]).
    sicily_negotiate : List(U8) -> Protocol.Authentication
    sicily_negotiate = |token| SicilyNegotiate(token)

    ## Sicily NTLM Type3 (AuthenticationChoice [11]).
    sicily_response : List(U8) -> Protocol.Authentication
    sicily_response = |token| SicilyResponse(token)
}

expect Auth.upn("hodor", "north.sevenkingdoms.local") == "hodor@north.sevenkingdoms.local"
expect Auth.netbios("NORTH", "hodor") == "NORTH\\hodor"
