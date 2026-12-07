## Authentication helpers (simple + SASL), kept separate from the TCP client.
import Protocol

Auth := [Simple, Sasl].{
    simple : Str -> Protocol.Authentication
    simple = |password| Simple(password)

    anonymous : Protocol.Authentication
    anonymous = Simple("")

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
}
