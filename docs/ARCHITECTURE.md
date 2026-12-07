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
examples/                     # apps: ldap3: "../package/main.roc"
docs/
scripts/
```

## Why public modules are flat

On Roc `0.1.0`, a name in `package [Ldap, …]` resolves to `package/Ldap.roc` only. Subdirectory modules work for **private** code via `import Internal/Wire/Ber`, but cannot be the exposed package entry yet (alias modules are planned after 0.1).

## Module layers

```
Internal/Wire + Internal/Crypto + Internal/Sasl
  -> Filter Control Protocol Ntlm Attr
    -> Entry Info Ldif Dn Auth Search Server ServerPool Ad Url Schema Ranged Change Time
      -> Ldap
```

Values are `List(U8)`. `Entry.get` / `get_values` decode UTF-8; `get_bytes` keeps SID/GUID raw.

Apps import only what `main.roc` lists (`import ldap3.Ldap`), never `Internal/…`.

API parity notes: [PARITY.md](PARITY.md).
