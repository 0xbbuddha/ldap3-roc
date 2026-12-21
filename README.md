# ldap3-roc

LDAP client for [Roc](https://www.roc-lang.org/). API shape close to Python [ldap3](https://ldap3.readthedocs.io/) and Go [go-ldap](https://github.com/go-ldap/ldap).

API shaped like [go-ldap](https://github.com/go-ldap/ldap) / [ldap3](https://ldap3.readthedocs.io/): bind/search/modify, paging, DirSync, controls, AD helpers. Attribute values stay raw bytes.

NTLM is implemented (Sicily + SASL GSS-SPNEGO, pass-the-hash). LDAPS and StartTLS go through the platform's TLS (`Net.Effects.connect_tls!`, `Net.Connection.start_tls!`). GSSAPI/Kerberos is not there yet. See [docs/PARITY.md](docs/PARITY.md).

## Install

Needs [Roc](https://www.roc-lang.org/) `0.1.0`. The package imports no platform: it reaches the network, entropy and the clock only through a `Net.Effects` record that the app passes to `Ldap.connect!`. Any platform with TCP can supply one (see [Platforms](#platforms)).

From a [release](https://github.com/0xbbuddha/ldap3-roc/releases) (preferred):

```roc
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.29.0/9WyaGWRAjfxQYBS6Q1BkXR3F1mauDvLUzQDaQmLVAWWC.tar.zst",
    ldap3: "https://github.com/0xbbuddha/ldap3-roc/releases/download/0.3.0/FcioLfB6HazYnkSNLs7HjjRdS9TL2cg9SrdAmJvPRFC6.tar.zst",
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
./scripts/release.sh 0.3.0   # gh release + upload (needs gh auth)
```

## Quick start

On [`basic-cli`](https://github.com/roc-lang/basic-cli) `0.29.0`, copy [`adapters/basic-cli/BasicCliNet.roc`](adapters/basic-cli/BasicCliNet.roc) next to your `main.roc` (an app-local module may import both `pf.*` and `ldap3.*`):

```roc
app [main!] {
    pf: platform "https://github.com/roc-lang/basic-cli/releases/download/0.29.0/9WyaGWRAjfxQYBS6Q1BkXR3F1mauDvLUzQDaQmLVAWWC.tar.zst",
    ldap3: "https://github.com/0xbbuddha/ldap3-roc/releases/download/0.3.0/FcioLfB6HazYnkSNLs7HjjRdS9TL2cg9SrdAmJvPRFC6.tar.zst",
}

import ldap3.Dn
import ldap3.Filter
import ldap3.Ldap
import ldap3.Search
import ldap3.Server
import BasicCliNet

main! = |_| {
    conn = Ldap.connect!(BasicCliNet.effects, Server.ldaps("dc.example.com"))?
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

The basic-cli `0.29.0` adapter does LDAPS through `Tcp.connect_tls!`. Default trust is the bundled WebPKI roots; `BasicCliNet.with_trust(AddPem(pem))` adds a private CA. StartTLS is still missing (basic-cli cannot upgrade an open socket), and so is closing a socket on demand (basic-cli closes it when the last copy is released).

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

## Windows demo

[`examples/windows/`](examples/windows/) is a small native Windows directory search app on [roc-native-windows](https://github.com/lukewilliamboswell/roc-native-windows). Name a server, choose LDAPS, StartTLS or plain LDAP and how to sign in (a simple bind, NTLM, or anonymous), connect, then search and read the selected entry's attributes. It follows the Windows light or dark mode.

![Connecting to the OpenLDAP test container, searching twice on one connection, and selecting an entry](examples/windows/docs/demo.gif)

**It needs a roc-native-windows release that does not exist yet.** Until there is one, it builds against a local checkout of the platform's `integration-0.3.0` branch, cloned next to this repository, with its host built once (`blueprint run build` in the platform checkout; see its contributing guide):

```
Github/
  ldap3-roc/             # this repository
  roc-native-windows/    # git checkout integration-0.3.0
```

`src/main.roc` names the platform by that relative path. Once a release exists, its URL replaces the path.

### How it reads

The LDAP conversation is at the top of [`src/main.roc`](examples/windows/src/main.roc), in two worker tasks:

- `connect` opens the connection itself with `Win.Tcp.connect_tls!` (or `connect!` for StartTLS and plain LDAP), builds a client over it with `Ldap.from_connection`, upgrades it with `Ldap.start_tls!` if asked, signs in, and answers with the connection and `Ldap.detach` of the client.
- `search` takes both, `Ldap.attach`es, runs one search, and answers with the entries, the connection and the new session.

The connection is a host-owned handle that moves to each task and back, so one connection serves every search. Disconnect drops it. After any error but an LDAP result the client has closed it, and the app says so; an LDAP result such as noSuchObject keeps it. Cancelling a search stops the task that holds the connection, so the connection goes with it, and the app says that too.

[`src/WindowsEffects.roc`](examples/windows/src/WindowsEffects.roc) is the adapter from `Win.Tcp` and `Win.System` to `Net.Effects`, the only place the platform meets the package. [`src/Outcome.roc`](examples/windows/src/Outcome.roc) maps `Entry` and `Ldap.Err` to plain records and tags inside the tasks, and words every message the app shows. [`src/DirectoryStyle.roc`](examples/windows/src/DirectoryStyle.roc) holds every colour, spacing and shader parameter. [`src/Build.roc`](examples/windows/src/Build.roc) holds the build's values.

### Run it

From `examples/windows` on Windows, with the platform's launcher (`L=../../../roc-native-windows/cli/windows.roc`):

```sh
roc $L -- build          # the release variant: pre-fills nothing
roc $L -- test           # the specs; no network, no containers
```

For development against the test containers, the `dev` variant pre-fills the OpenLDAP container's address and a seeded account, grants the containers' loopback ports, and trusts the containers' throwaway CA as an extra root, so LDAPS and StartTLS verify with no change to a Windows certificate store:

```sh
tests/servers/start.sh                                        # from the repo root
cp tests/servers/certs/ca.crt examples/windows/config/dev/extra-roots.pem
cd examples/windows
roc $L -- dev                                                 # uses config/dev
roc $L -- test --config dev --specs tests/live               # live specs against both containers
```

For Samba, type `localhost:47853` as the server and sign in with NTLM as `EXAMPLE\alice` / `Alice-Passw0rd!`, or with a simple bind as `alice@example.test`. `package` refuses the `dev` variant, so its test account never ships.

### Point it at a real server

Build the release variant and type the server's name. LDAPS on port 636 is the default; StartTLS and plain LDAP use 389. The app's grant is `AnyHostOn(636)` and `AnyHostOn(389)`: the user names the server, but the app may reach only the LDAP ports, and another port is refused before anything is sent. To reach a server on another port, such as a global catalog on 3269, add it to `endpoints` in `src/main.roc`.

If the directory's certificate comes from your organisation's private CA, put the CA certificate (PEM, never a key) in `config/release/extra-roots.pem`. It is built into the app and trusted beside the Windows store, for this app's connections only.

- The app never follows referrals. Its grant lets it reach any LDAP server, so a chase would send the user's credentials wherever a server pointed. It says how many referrals a search returned.
- Plain LDAP with a simple bind sends the password as written; the app warns before it does.
- A password the user typed travels to the `connect` task and is cleared from the form once the bind succeeds. It is never stored or logged.
- Domain controllers that enforce LDAP channel binding refuse an NTLM bind over TLS, since `Net.Effects` has no channel-binding token. A simple bind over LDAPS still works there.
- It was tested against OpenLDAP and a Samba AD domain controller, not a Windows domain controller.

### Specs

- `tests/specs/` run with `roc $L -- test`, with no network: the form's checks, the unencrypted-password note, a denied endpoint, and the window in light and dark.
- `tests/dev/` replay recorded TCP, so they need no server either: `roc $L -- test --config dev --specs tests/dev`. They cover a wrong password, a certificate name mismatch, a search cancelled while the server holds its reply, and an NTLM bind on Samba that replays byte for byte, since the fixture also pins the random bytes and clock the bind drew. `demo.scm` is the recording above. They run with the `dev` variant for its loopback grants, and do not need the CA: a fixture holds what passed inside TLS. On a fresh clone, copy `config/dev/extra-roots.example.pem` to `extra-roots.pem` first.
- `tests/live/` run against the containers: `roc $L -- test --config dev --specs tests/live`. They cover LDAPS, StartTLS and plain LDAP on OpenLDAP; a simple, a failed and an anonymous bind; NTLM over LDAPS, a UPN simple bind over StartTLS and a cancelled search on Samba; and two searches on one connection.

To record the fixtures again, start the containers and run `roc $L -- record-fixtures --config dev tests/dev/<spec>.scm`. The recorder connects only to loopback endpoints. A fixture holds everything that crossed the wire, passwords included, so record only the containers' seeded test accounts. The recorder does not keep comments, and `samba-held-search.tcp` was edited by hand after recording: its search reply was replaced by `wait 60000`, so put that back. `name-mismatch.tcp` is written by hand. To record the GIF again, which needs no containers, run `roc $L -- record --config dev tests/dev/demo.scm` and copy `build/specs/demo-*/demo.gif` to `docs/demo.gif`.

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
  windows/                       # the Windows demo (roc-native-windows)
tests/                           # loopback tests (apps on basic-cli)
docs/
scripts/
```

More detail in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).


`Entry.get` / `get_values` decode UTF-8; `Entry.get_bytes` keeps binary (SID, GUID, ...).

## CI / release

- Push to `main`: `.github/workflows/ci.yml` runs `roc test`, `roc check` on every example, the loopback tests, the live tests against the containers, and `./scripts/bundle.sh`
- Tag `0.3.0` (or `v0.3.0`): `.github/workflows/release.yml` publishes the `.tar.zst` asset

## Not there yet

- StartTLS on basic-cli `0.29.0`. LDAPS works (`Tcp.connect_tls!`); StartTLS still needs a way to upgrade an open `Tcp.Connection`.
- GSSAPI bind (needs Kerberos/FFI)
- DIGEST-MD5 client handles challenge + rspauth; AD still often rejects unless the account uses reversible password encryption

## License

MIT. See [LICENSE](LICENSE).
