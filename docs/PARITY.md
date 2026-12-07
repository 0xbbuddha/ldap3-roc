# Parity with go-ldap / ldap3

Goal: same *shape* as [go-ldap](https://github.com/go-ldap/ldap) and [ldap3](https://ldap3.readthedocs.io/), so tools port cleanly.

## Conn / Client

| go-ldap | ldap3-roc | Notes |
|---------|-----------|--------|
| `Dial` / `DialURL` | `Server.ldap` / `Server.from_url` + `Ldap.connect!` | |
| `Bind` | `Ldap.bind!` | Rejects empty password (go-ldap style) |
| `UnauthenticatedBind` | `Ldap.unauthenticated_bind!` | |
| anonymous | `Ldap.bind_anonymous!` | |
| UPN / NetBIOS helpers | `bind_upn!` / `bind_netbios!` | |
| `GSSAPIBind` | `Ldap.bind_gssapi!` | **Stub** `GssapiNotSupportedYet` (needs FFI, like go-ldap's `GSSAPIClient`) |
| `NTLMBind` / `NTLMBindWithHash` | `bind_ntlm!` / `bind_ntlm_hash!` | **Stub** `NtlmNotSupportedYet` |
| `ExternalBind` | `bind_external!` | **Stub** (needs TLS) |
| `DigestMD5Bind` | `bind_digest_md5!` | Implemented |
| `StartTLS` | `start_tls!` | **Stub** `SslNotSupportedYet` |
| `Unbind` | `unbind!` | |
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
2. **LDAPS / StartTLS** – needs TLS in `basic-cli`.
3. **NTLM** – doable in pure Roc later; API reserved.

## Extra (tool helpers beyond bare go-ldap)

`find_user!`, `find_group!`, `find_computer!`, `group_members!`, `user_groups!`, `Ad.user_attrs`, `Ldap.err_to_str`, range retrieval, SID/GUID/UAC/SPN/SD helpers.
