# Architecture

```
examples/
  ad/                  # lab demos
package/
  # encoding
  Ber.roc Md5.roc Binary.roc
  # wire
  Filter.roc Control.roc Protocol.roc DigestMd5.roc Attr.roc
  # domain
  Entry.roc Info.roc Ldif.roc Dn.roc Auth.roc Search.roc
  Server.roc ServerPool.roc Ad.roc Url.roc Schema.roc Ranged.roc Change.roc Time.roc
  # client
  Ldap.roc
  main.roc
```

Values are `List(U8)`. `Entry.get` / `get_values` decode UTF-8; `get_bytes` keeps SID/GUID raw.

Import direction: encoding -> protocol -> domain -> `Ldap`.

API parity notes: [PARITY.md](PARITY.md).
