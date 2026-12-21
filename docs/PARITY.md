# Parity with go-ldap / ldap3

Goal: same *shape* as [go-ldap](https://github.com/go-ldap/ldap) and [ldap3](https://ldap3.readthedocs.io/), so tools port cleanly.

## Conn / Client

| go-ldap | ldap3-roc | Notes |
|---------|-----------|--------|
| `Dial` / `DialURL` | `Server.ldap` / `Server.from_url` + `Ldap.connect!(effects, server)` | `effects` is the platform's `Net.Effects` |
| `Bind` | `Ldap.bind!` | Rejects empty password (go-ldap style) |
| `UnauthenticatedBind` | `Ldap.unauthenticated_bind!` | |
| anonymous | `Ldap.bind_anonymous!` | |
| UPN / NetBIOS helpers | `bind_upn!` / `bind_netbios!` | |
| `GSSAPIBind` | `Ldap.bind_gssapi!` | **Stub** `GssapiNotSupportedYet` (needs FFI, like go-ldap's `GSSAPIClient`) |
| `NTLMBind` / `NTLMBindWithHash` | `bind_ntlm!` / `bind_ntlm_hash!` | Sicily NTLMv2 ([10]/[11]), pass-the-hash. Windows only: Samba has no Sicily bind |
| (Impacket-style) | `bind_ntlm_spnego!` / `bind_ntlm_spnego_hash!` | SASL `GSS-SPNEGO` wrapping NTLMv2 |
| `ExternalBind` | `bind_external!` | **Stub**: needs a TLS client certificate, which `Net.Effects` does not offer |
| `DigestMD5Bind` | `bind_digest_md5!` | Implemented |
| `StartTLS` | `start_tls!` | Through the platform's `Net.Connection.start_tls!`; continue on the client it returns |
| `Unbind` | `unbind!` | Sends Unbind, then closes |
| `Close` | `close!` | Closes without Unbind |
| `Search` | `search!` / `search_result!` | Result includes referrals + controls |
| `SearchWithPaging` | `search_page!` / `search_paged_all!` | |
| `DirSync` | `dir_sync!` | |
| `Compare` | `compare!` / `compare_bool!` | |
| `Add` / `Del` / `Modify` / `ModifyDN` | `add!` / `delete!` / `modify!` / `modify_dn!` / `rename!` | |
| `PasswordModify` | `password_modify!` | |
| `Extended` | `extended!` | Who Am I, Cancel, … |
| EscapeFilter | `Dn.escape` / `Dn.escape_filter` | |
| EscapeDN | `Dn.escape_dn` / `Dn.escape_value` | |

## Controls

Paged, sort, ManageDsaIT, assertion, pre/post-read, VLV, tree-delete, sync, persistent search, proxy authz, plus AD ShowDeleted / ExtDN / SDFlags / DirSync / ASQ / notification / …

## Blocked on platform (not “won’t do”)

1. **GSSAPI / Kerberos** – needs GSS FFI or a Roc Kerberos provider (go-ldap also takes an external `GSSAPIClient`).
2. **StartTLS on basic-cli `0.29.0`** – LDAPS works through `Tcp.connect_tls!`; StartTLS still needs a socket upgrade, so the basic-cli adapter answers `Unsupported` for `start_tls!`.

## Extra (tool helpers beyond bare go-ldap)

`find_user!`, `find_group!`, `find_computer!`, `find_spn!`, `find_admin_users!`, `find_unconstrained_delegation!` / `find_constrained_delegation!` / `find_asrep!` / `find_allowed_to_delegate!` / `find_allowed_to_act!`, `group_members!`, `user_groups!`, `user_groups_nested!`, `search_chase!`, `apply_ldif!`, `Ad.user_attrs` / DACL+SACL / object ACEs / SDDL / interesting ACE helpers / adminCount, `Ldap.err_to_str`, range retrieval, SID/GUID/UAC/SPN/SD helpers, LDIF parse (structured modify) + base64, SPNEGO negState + MIC detect.
