## ldap3-roc package root (Roc package module).
##
## Public modules stay at this directory (Roc 0.1 requirement for `package [...]`).
## Private helpers live in folders and are imported with `/`:
##
##   Internal/Wire/Ber
##   Internal/Crypto/{Md4,Md5,Binary}
##   Internal/Sasl/{Spnego,DigestMd5}
##     -> Filter, Control, Protocol, Ntlm, Attr
##       -> Entry, Info, Ldif, Dn, Auth, Search, Server, ServerPool, Ad, Url, Schema, Ranged, Change, Time
##         -> Ldap
package [
    # Client
    Ldap,
    Server,
    ServerPool,
    # Search / identity
    Search,
    Entry,
    Filter,
    Dn,
    Auth,
    # AD / tooling
    Ad,
    Attr,
    Control,
    Info,
    Ldif,
    Url,
    Schema,
    Ranged,
    Change,
    Time,
    # Protocol + NTLM helpers (hashes / tokens for tools)
    Protocol,
    Ntlm,
] {
    roc: "0.1.0",
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
}
