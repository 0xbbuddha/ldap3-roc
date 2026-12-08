# ldap3-roc

LDAP client for [Roc](https://www.roc-lang.org/). API shape close to Python [ldap3](https://ldap3.readthedocs.io/) and Go [go-ldap](https://github.com/go-ldap/ldap).

API shaped like [go-ldap](https://github.com/go-ldap/ldap) / [ldap3](https://ldap3.readthedocs.io/): bind/search/modify, paging, DirSync, controls, AD helpers. Attribute values stay raw bytes.

NTLM is implemented (Sicily + SASL GSS-SPNEGO, pass-the-hash). LDAPS and StartTLS go through the platform's TLS (`Net.Effects.connect_tls!`, `Net.Connection.start_tls!`). GSSAPI/Kerberos is not there yet. See [docs/PARITY.md](docs/PARITY.md).

## Install

Needs [Roc](https://www.roc-lang.org/) `0.1.0`. The package imports no platform: it reaches the network, entropy and the clock only through a `Net.Effects` record that the app passes to `Ldap.connect!`. Any platform with TCP can supply one (see [Platforms](#platforms)).

From a [release](https://github.com/0xbbuddha/ldap3-roc/releases) (preferred):

```roc
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
    ldap3: "https://github.com/0xbbuddha/ldap3-roc/releases/download/0.2.1/EVfYxZq42wmfWDTHXtSAQuT5LsSeXC4aPP8UiC4d2SwK.tar.zst",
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
./scripts/release.sh 0.2.1   # gh release + upload (needs gh auth)
```

## Quick start

On [`basic-cli`](https://github.com/roc-lang/basic-cli) `0.28.1`, copy [`adapters/basic-cli/BasicCliNet.roc`](adapters/basic-cli/BasicCliNet.roc) next to your `main.roc` (an app-local module may import both `pf.*` and `ldap3.*`):

```roc
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.28.1/7brgwR8YUqfeGrkdfF1V4GPPN7DnP7ftqub9KcrTEZtr.tar.zst",
    ldap3: "https://github.com/0xbbuddha/ldap3-roc/releases/download/0.2.1/EVfYxZq42wmfWDTHXtSAQuT5LsSeXC4aPP8UiC4d2SwK.tar.zst",
}

import ldap3.Dn
import ldap3.Filter
import ldap3.Ldap
import ldap3.Search
import ldap3.Server
import BasicCliNet

main! = |_| {
    conn = Ldap.connect!(BasicCliNet.effects, Server.ldap("dc.example.com"))?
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

## Platforms

`Net.Effects` is what the client needs from a platform:

```roc
Effects : {
    connect! : Endpoint => Try(Connection, ConnectErr),
    connect_tls! : Endpoint => Try(Connection, ConnectErr),
    random_bytes! : U64 => Try(List(U8), [EntropyUnavailable]),
    now_unix_ms! : () => Try(I64, [ClockUnavailable]),
}
```

A `Net.Connection` is a record of closures (`read!`, `write!`, `start_tls!`, `close!`) over the platform's own handle, so `Ldap` has no type parameter and every function keeps its shape. An adapter is one small module; [`adapters/basic-cli`](adapters/basic-cli/BasicCliNet.roc) is one module of about 130 lines. The doc comments in [`package/Net.roc`](package/Net.roc) state the contract (units, what `0` means, end of input).

To keep the platform's own handle (to store a connection, or send it between jobs on a platform with workers), open it yourself and use `Ldap.from_connection(effects, conn)`. `Ldap.detach` takes the session's plain state (next message id, unread bytes) off a client, and `Ldap.attach` puts it back on the same connection.

The basic-cli `0.28.1` adapter has no TLS (basic-cli has none) and cannot close a socket on demand (basic-cli closes it when the last copy is released).

## Errors close the connection

An error does not return the client, so the `Ldap` value a caller still holds has a stale message id, and a late reply could answer its next request. So after any error other than a completed LDAP result (`LdapError`, `CompareFalse`, `NotFound`, ...), the client closes the connection; open a new one. `Ldap.Err`'s doc comment lists the errors that leave it open. `unbind!` sends Unbind and closes; `close!` just closes.

## Referrals

A referral names a host the server chose. `Ldap.search_chase!(ldap, req, referrals)` and `chase_referral!` follow referrals under two rules: a hop never uses a weaker transport than the caller's connection (from LDAPS or after StartTLS, an `ldap://` referral is refused), and credentials go only to hosts the caller approves:

```roc
policy = {
    ..Ldap.default_referrals,
    bind: Simple({ dn: bind_dn, password }),
    forward_to: |url| url.host == "dc2.example.com",
}
{ ldap, entries } = Ldap.search_chase!(ldap, req, policy)?
```

`Ldap.default_referrals` chases anonymously. A chase returns the caller's client, still on the original connection; each hop's connection is closed after its search.

## Features

- BER + RFC 4511 messages, filters (parse/`to_str`, AD matching rules), controls
- Bind: simple, anonymous, UPN, `DOMAIN\\user`, SASL PLAIN, DIGEST-MD5, NTLM Sicily + GSS-SPNEGO (PTH)
- Search: paged/sorted/controls/referrals (`search_chase!`), `search_dns!` / `search_attr!`, capped defaults
- Tool helpers: `find_user!` / `find_group!` / `find_computer!` / `find_spn!` / `find_admin_users!`, nested groups, `Ldap.err_to_str`
- AD: SID/GUID/UAC, FILETIME, SPN, SD/DACL ACE parse, attr sets (`Ad.user_attrs`, …), range retrieval, DirSync/ASQ
- Root DSE + schema, LDAP URLs, DN helpers, LDIF parse/export (base64), entry diff -> modify, server pool

## Examples

The examples run on basic-cli through `adapters/basic-cli`, which they import as a package (`net: "../adapters/basic-cli/main.roc"`), since an app in `examples/ad/` cannot import a module from its parent folder.

```sh
roc test package/main.roc
roc tests/loopback.roc         # client against scripted servers on 127.0.0.1
tests/servers/start.sh         # Docker: OpenLDAP and a Samba AD DC on 127.0.0.1
roc tests/live.roc             # client against those servers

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
adapters/basic-cli/               # Net.Effects for basic-cli (examples, tests)
examples/
tests/                           # loopback tests (apps on basic-cli)
docs/
scripts/
```

More detail in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).


`Entry.get` / `get_values` decode UTF-8; `Entry.get_bytes` keeps binary (SID, GUID, ...).

## CI / release

- Push to `main`: `.github/workflows/ci.yml` runs `roc test`, `roc check` on every example, the loopback tests, the live tests against the containers, and `./scripts/bundle.sh`
- Tag `0.2.1` (or `v0.2.1`): `.github/workflows/release.yml` publishes the `.tar.zst` asset

## Not there yet

- LDAPS and StartTLS on basic-cli `0.28.1`, which has no TLS. The client side is done: `Server.ldaps` connects through `connect_tls!`, and `Ldap.start_tls!` hands the socket to `start_tls!` after the server's success response.
- GSSAPI bind (needs Kerberos/FFI)
- DIGEST-MD5 client handles challenge + rspauth; AD still often rejects unless the account uses reversible password encryption

## License

MIT. See [LICENSE](LICENSE).
