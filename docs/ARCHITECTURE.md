# Architecture

Repo layout follows the usual Roc package pattern ([roc-ansi](https://github.com/lukewilliamboswell/roc-ansi), [Import from Directory](https://www.roc-lang.org/examples/ImportFromDirectory/README)):

```
package/                      # publishable Roc package
  main.roc                    # lists public modules only
  Ldap.roc Ad.roc …           # public API (must sit next to main.roc on Roc 0.1)
  Internal/
    Wire/Ber.roc              # private; import Internal/Wire/Ber
    Crypto/{Md4,Md5,Binary}.roc
    Sasl/{Spnego,DigestMd5}.roc
adapters/basic-cli/           # package: Net.Effects over basic-cli (imports pf and ldap3)
examples/                     # apps: ldap3: "../package/main.roc", net: "../adapters/basic-cli/main.roc"
tests/                        # apps: loopback tests against scripted servers
docs/
scripts/
```

## Why public modules are flat

On Roc `0.1.0`, a name in `package [Ldap, …]` resolves to `package/Ldap.roc` only. Subdirectory modules work for **private** code via `import Internal/Wire/Ber`, but cannot be the exposed package entry yet (alias modules are planned after 0.1).

## Module layers

```
Internal/Wire + Internal/Crypto + Internal/Sasl
  -> Filter Control Protocol Ntlm Attr
    -> Net (what the client needs from a platform; imports nothing)
    -> Entry Info Ldif Dn Auth Search Server ServerPool Ad Url Schema Ranged Change Time
      -> Ldap
```

## No platform

The package imports no platform, so it builds against any of them. Everything the client does to the outside world goes through `Net.Effects`, a record the app passes to `Ldap.connect!` (and `open!`, `connect_pool!`, `ServerPool.connect_next!`):

- `connect!` / `connect_tls!` open a `Net.Connection`;
- `random_bytes!` feeds the NTLM client challenge and the DIGEST-MD5 cnonce;
- `now_unix_ms!` stamps an NTLMv2 response when the server sends no timestamp.

A `Net.Connection` is a nominal record of closures over the platform's own handle. It is nominal because `start_tls!` returns another `Connection`, and a structural alias cannot refer to itself. The client keeps `{ effects, conn, next_id, buffer }`.

An adapter turns one platform's effects into `Net.Effects`. `adapters/basic-cli` is a package of its own so that apps in any folder can depend on it; an app can equally copy the module next to its `main.roc`.

## Errors close the connection

Every function returns `Err` without the client, so after an error the caller holds a client with a stale `next_id`, and replies are matched on message id alone. The client therefore closes the connection after any error other than a completed LDAP result. The closing happens at the few places a stream can go out of step: `send!` and `read_message_full!` (I/O and decode errors), `unexpected!` (a reply with another id or of an unexpected kind), and `close_on_failure!` around the multi-step SASL binds. `keeps_connection` names the errors that leave it open.

## Tests

- `roc test package/main.roc`: the pure layers, by top-level `expect`. An `expect` cannot perform an effect, so nothing that touches `Net.Effects` is tested this way.
- `roc tests/loopback.roc`: the client against scripted servers on `127.0.0.1` port 0, in one process. Test effects wrap the basic-cli adapter to split reads and to script the server between a client's write and its read.

Values are `List(U8)`. `Entry.get` / `get_values` decode UTF-8; `get_bytes` keeps SID/GUID raw.

Apps import only what `main.roc` lists (`import ldap3.Ldap`), never `Internal/…`.

API parity notes: [PARITY.md](PARITY.md).
