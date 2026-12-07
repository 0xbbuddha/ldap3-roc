# ldap3-roc

LDAP client for [Roc](https://www.roc-lang.org/). API shape close to Python [ldap3](https://ldap3.readthedocs.io/) and Go [go-ldap](https://github.com/go-ldap/ldap).

API shaped like [go-ldap](https://github.com/go-ldap/ldap) / [ldap3](https://ldap3.readthedocs.io/): bind/search/modify, paging, DirSync, controls, AD helpers. Attribute values stay raw bytes.

NTLM is implemented (Sicily + SASL GSS-SPNEGO, pass-the-hash). GSSAPI/Kerberos and LDAPS/StartTLS still need platform FFI/TLS. See [docs/PARITY.md](docs/PARITY.md).

## Install

Needs [Roc](https://www.roc-lang.org/) `0.1.0` and the same [`basic-cli`](https://github.com/roc-lang/basic-cli) `0.28.1` URL as this package (Roc requires one shared platform).

From a [release](https://github.com/0xbbuddha/ldap3-roc/releases) (preferred):

```roc
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
    ldap3: "https://github.com/0xbbuddha/ldap3-roc/releases/download/0.2.0/2Bc8PyVikW5LxPGxQt4MivPfMXMe2GGabLv922nPoVYX.tar.zst",
}

import ldap3.Ldap
import ldap3.Filter
```

Roc downloads the `.tar.zst`, checks the hash in the filename, and caches it. No `roc add`: the header *is* the install.

Local checkout while hacking on the lib:

```roc
ldap3: "../ldap3-roc/package/main.roc",
```

Rebuild / publish a release bundle:

```sh
./scripts/bundle.sh          # writes dist/<hash>.tar.zst
./scripts/release.sh 0.2.0   # gh release + upload (needs gh auth)
```

## Quick start

```roc
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
    ldap3: "https://github.com/0xbbuddha/ldap3-roc/releases/download/0.2.0/2Bc8PyVikW5LxPGxQt4MivPfMXMe2GGabLv922nPoVYX.tar.zst",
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

## Features

- BER + RFC 4511 messages, filters (parse/`to_str`, AD matching rules), controls
- Bind: simple, anonymous, UPN, `DOMAIN\\user`, SASL PLAIN, DIGEST-MD5, NTLM Sicily + GSS-SPNEGO (PTH)
- Search: paged/sorted/controls/referrals (`search_chase!`), `search_dns!` / `search_attr!`, capped defaults
- Tool helpers: `find_user!` / `find_group!` / `find_computer!` / `find_spn!` / `find_admin_users!`, nested groups, `Ldap.err_to_str`
- AD: SID/GUID/UAC, FILETIME, SPN, SD/DACL ACE parse, attr sets (`Ad.user_attrs`, …), range retrieval, DirSync/ASQ
- Root DSE + schema, LDAP URLs, DN helpers, LDIF parse/export (base64), entry diff -> modify, server pool

## Examples

```sh
roc test package/main.roc

roc examples/quickstart.roc
roc examples/ad/info.roc
roc examples/ad/paged.roc
roc examples/ad/compare.roc
roc examples/ad/more.roc
roc examples/ad/full.roc
roc examples/ad/ops.roc
roc examples/ad/ntlm.roc
```

AD examples hardcode a lab DC/creds (GOAD-style): edit them before running.

## Layout

Same shape as other Roc packages (`package/` + `examples/` + `scripts/`):

```
package/                         # Roc package root (bundled for releases)
  main.roc                       # public API only
  Ldap.roc Ad.roc Search.roc …   # public modules (must be next to main.roc on Roc 0.1)
  Internal/
    Wire/Ber.roc                 # private; import with /
    Crypto/{Md4,Md5,Binary}.roc
    Sasl/{Spnego,DigestMd5}.roc
examples/
docs/
scripts/
```

More detail in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).


`Entry.get` / `get_values` decode UTF-8; `Entry.get_bytes` keeps binary (SID, GUID, ...).

## CI / release

- Push to `main`: `.github/workflows/ci.yml` runs `roc test` + `./scripts/bundle.sh`
- Tag `0.2.0` (or `v0.2.0`): `.github/workflows/release.yml` publishes the `.tar.zst` asset

## Not there yet

- LDAPS / StartTLS (needs TLS in `basic-cli`; OID is already in the client)
- GSSAPI bind (needs Kerberos/FFI)
- DIGEST-MD5 client handles challenge + rspauth; AD still often rejects unless the account uses reversible password encryption

## License

MIT. See [LICENSE](LICENSE).
