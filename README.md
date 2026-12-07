# ldap3-roc

LDAP client for [Roc](https://www.roc-lang.org/). API shape close to Python [ldap3](https://ldap3.readthedocs.io/) and Go [go-ldap](https://github.com/go-ldap/ldap).

Covers the usual LDAP ops over TCP, with AD extras (SID/GUID/UAC, range retrieval, DirSync, ...). Attribute values stay raw bytes. LDAPS/StartTLS and GSSAPI still blocked on Roc/`basic-cli` (no TLS client / Kerberos yet on 0.28.1).

## Features

- BER + RFC 4511 messages, filters (parse/`to_str`, AD matching rules), controls
- Bind (simple, SASL PLAIN, DIGEST-MD5 API), search (paged/sorted/controls/referrals), compare, CRUD, modDN, abandon, cancel, Who Am I?, password modify
- AD: `objectSid`/`objectGUID`, UAC, FILETIME, `member;range=`, DirSync, ASQ, tree-delete, ShowDeleted, nested group filters
- Root DSE + schema parse, LDAP URLs, DN helpers, LDIF, entry diff -> modify, server pool

## Install

Needs [Roc](https://www.roc-lang.org/) `0.1.0` and [`basic-cli`](https://github.com/roc-lang/basic-cli) `0.28.1`.

```roc
ldap3: "https://github.com/0xbbuddha/ldap3-roc/package/main.roc",
```

Local checkout:

```roc
ldap3: "../ldap3-roc/package/main.roc",
```

## Quick start

```roc
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
    ldap3: "https://github.com/0xbbuddha/ldap3-roc/package/main.roc",
}

import ldap3.Dn
import ldap3.Filter
import ldap3.Ldap
import ldap3.Search
import ldap3.Server

main! = |_| {
    conn = Ldap.connect!(Server.ldap("dc.example.com"))?
    bound = Ldap.bind!(conn, "user@example.com", "secret")?
    base = Dn.from_domain("example.com")
    { ldap, entries } =
        Ldap.search!(
            bound,
            Search.subtree(base, Filter.eq("sAMAccountName", "user"), ["cn", "memberOf"]),
        )?
    # ...
    Ldap.unbind!(ldap)?
    Ok({})
}
```

## Examples

```sh
roc test package/main.roc

roc examples/quickstart.roc
roc examples/ad/info.roc      # Root DSE
roc examples/ad/paged.roc
roc examples/ad/compare.roc
roc examples/ad/more.roc      # SID/GUID/UAC, controls, pool
roc examples/ad/full.roc      # Url, schema, get/exists, range
roc examples/ad/ops.roc       # Filter.to_str, compare_bool, filetime
```

AD examples hardcode a lab DC/creds: edit them before running.

## Layout

```
package/
  Ber Md5 Binary
  Filter Control Protocol DigestMd5 Attr
  Entry Info Ldif Dn Auth Search Server ServerPool
  Ad Url Schema Ranged Change Time
  Ldap
```

More detail in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

`Entry.get` / `get_values` decode UTF-8; `Entry.get_bytes` keeps binary (SID, GUID, ...).

## Not there yet

- LDAPS / StartTLS (needs TLS in `basic-cli`; OID is already in the client)
- GSSAPI bind (needs Kerberos/FFI)
- DIGEST-MD5 works on the wire side; many DCs still reject it depending on policy

## License

MIT. See [LICENSE](LICENSE).
