## High-level LDAP client (ldap3 / go-ldap style) over TCP.
##
## The client imports no platform. It reaches the network, entropy and the
## clock only through the `Net.Effects` record the app passes to `connect!`;
## see `Net` for what an adapter supplies.
import Ad
import Attr
import Auth
import Internal/Wire/Ber
import Internal/Crypto/Binary
import Change
import Control
import Internal/Sasl/DigestMd5
import Entry
import Filter
import Info
import Ldif
import Internal/Crypto/Md5
import Net
import Ntlm
import Protocol
import Schema
import Search
import Server
import ServerPool
import Internal/Sasl/Spnego
import Url

Ldap :: {
    effects : Net.Effects,
    conn : Net.Connection,
    next_id : I64,
    buffer : List(U8),
}.{
    ## A session apart from its connection: the next message id, any bytes
    ## already read past the last message, and whether the connection was TLS.
    ## Plain data, so an app can store it or send it between jobs, and later
    ## `attach` it to the same connection. `tls` is kept so a re-wrap that
    ## forgets StartTLS/LDAPS cannot weaken referral transport checks.
    Detached : { next_id : I64, buffer : List(U8), tls : Bool }

    ## How to follow referrals (`search_chase!`, `chase_referral!`).
    ##
    ## A referral names a host the server chose, so two rules hold on every hop:
    ##
    ## - It never uses a weaker transport than the caller's connection: from a
    ##   TLS connection (LDAPS or after StartTLS), an `ldap://` referral is
    ##   refused (`WeakerTransport`).
    ## - Credentials go only where `forward_to` approves. With
    ##   `bind: Simple({ dn, password })`, a hop whose URL `forward_to` rejects
    ##   is refused (`CredentialsNotApproved`) before anything is sent to it.
    ##   With `bind: Anonymous`, a hop sends no bind at all.
    Referrals : {
        bind : [Anonymous, Simple({ dn : Str, password : Str })],
        forward_to : Url -> Bool,
        max_hops : U64,
        connect_timeout_ms : U64,
        io_timeout_ms : U64,
    }

    ## Anonymous hops, at most 5, with `default_options` timeouts.
    default_referrals : Referrals
    default_referrals = {
        bind: Anonymous,
        forward_to: |_| False,
        max_hops: 5,
        connect_timeout_ms: 5_000,
        io_timeout_ms: 30_000,
    }

    ## Timeouts for `open!`, in milliseconds. `0` means no limit.
    Options : {
        connect_timeout_ms : U64,
        io_timeout_ms : U64,
    }

    ## Why an operation failed.
    ##
    ## After any error other than a completed LDAP result, the client calls
    ## `Net.Connection.close!` and does not return the client: its message id
    ## would be stale and a late reply could answer the next request. Use
    ## `keeps_connection` (or drop the old `Ldap`) after such an error — some
    ## platforms (basic-cli 0.28.1) cannot close the socket on demand, so
    ## reusing the previous value is unsafe even though Roc still holds it.
    ## The errors that leave the connection open are `LdapError`,
    ## `CompareFalse`, `NotFound`, `MissingRootDse`, `WhoAmIMissingValue`,
    ## the referral errors, and the ones raised before anything is sent
    ## (`FilterParse`, `EmptyPassword`, `NtlmBadHash`, `UrlParse`, `LdifParse`
    ## and the `...NotSupportedYet` stubs). Open a new connection after any
    ## other.
    Err : [
        ## The platform could not open the connection.
        Connect(Net.ConnectErr),
        ## A read or write failed. `Io(Closed)` means the server closed the
        ## connection between messages.
        Io(Net.IoErr),
        Protocol(Protocol.DecodeErr),
        TruncatedMessage,
        UnexpectedOp(Protocol),
        FilterParse(Filter.ParseErr),
        ## The TLS handshake after a successful StartTLS response failed.
        StartTls(Net.TlsErr),
        ## The server sent bytes after its StartTLS response, before the
        ## handshake. They would be read as if TLS had protected them.
        StartTlsTrailingData,
        LdapError({ result_code : Protocol.ResultCode, matched_dn : Str, diagnostic : Str }),
        CompareFalse,
        MissingRootDse,
        WhoAmIMissingValue,
        DigestMd5Err([MissingRealm, MissingNonce, BadUtf8]),
        DigestMissingServerCreds,
        BadUtf8({ problem : Utf8Problem, index : U64 }),
        ## The platform's entropy source failed.
        EntropyUnavailable,
        ## The platform's clock failed.
        ClockUnavailable,
        UrlParse(Url.ParseErr),
        NotFound,
        EmptyPassword,
        ## Same situation as go-ldap: needs an external GSSAPI/Kerberos client (FFI).
        GssapiNotSupportedYet,
        NtlmErr(Ntlm.Err),
        NtlmMissingChallenge,
        NtlmBadHash,
        SpnegoErr(Spnego.Err),
        ReferralHopLimit,
        ## A referral broke a rule in `Referrals`; nothing was sent to its host.
        ReferralRefused({ uri : Str, reason : [WeakerTransport, CredentialsNotApproved] }),
        ## A referral hop failed: connecting, binding or searching.
        ReferralFailed({ uri : Str, reason : Str }),
        PoolEmpty,
        PoolAllFailed(List(Str)),
        ## SASL EXTERNAL needs a TLS client certificate, which `Net.Effects` does not offer.
        ExternalBindNotSupportedYet,
        LdifParse(Ldif.ParseErr),
    ]

    default_options : Options
    default_options = {
        connect_timeout_ms: 5_000,
        io_timeout_ms: 30_000,
    }

    ## Open from a Server descriptor, through the platform's `effects`. An
    ## `ldaps` server (`use_ssl`) connects through `effects.connect_tls!`, so TLS
    ## starts before the first LDAP byte.
    connect! : Net.Effects, Server => Try(Ldap, Err)
    connect! = |effects, server| open_endpoint!(effects, server.use_ssl, Server.endpoint(server))

    ## Build a client over a connection the app opened itself, for an app that
    ## wants to keep its platform's own handle (to store it, or to send it
    ## between jobs). `connect!` hides the handle behind closures, so it cannot
    ## serve that case.
    ##
    ## After `start_tls!` the client continues on the connection that
    ## `Net.Connection.start_tls!` returned. The app's own handle is still the
    ## right one only on a platform that upgrades in place.
    from_connection : Net.Effects, Net.Connection -> Ldap
    from_connection = |effects, conn| { effects, conn, next_id: 1, buffer: [] }

    ## Take the session's state off its connection, to `attach` it again later.
    ## Detach only between operations: a `Detached` holds no outstanding request.
    detach : Ldap -> Detached
    detach = |ldap| { next_id: ldap.next_id, buffer: ldap.buffer, tls: ldap.conn.tls }

    ## Rebuild a client from a `Detached` and the connection it was taken from.
    ## Attaching it to any other connection confuses the server's message ids.
    ## The result's `tls` flag is `detached.tls or conn.tls` so a wrapper that
    ## passes `tls: False` after StartTLS/LDAPS cannot open a weaker referral.
    attach : Net.Effects, Net.Connection, Detached -> Ldap
    attach = |effects, conn, detached| {
        effects,
        conn: {
            read!: conn.read!,
            write!: conn.write!,
            start_tls!: conn.start_tls!,
            close!: conn.close!,
            tls: detached.tls or conn.tls,
        },
        next_id: detached.next_id,
        buffer: detached.buffer,
    }

    ## Open a plain (non-TLS) connection to `host:port`.
    open! : Net.Effects, Str, U16, Options => Try(Ldap, Err)
    open! = |effects, host, port, options| {
        endpoint = {
            host,
            port,
            connect_timeout_ms: options.connect_timeout_ms,
            io_timeout_ms: options.io_timeout_ms,
        }
        open_endpoint!(effects, False, endpoint)
    }

    ## Human-readable error for CLIs / logs.
    err_to_str : Err -> Str
    err_to_str = |err| {
        match err {
            Connect(e) => "connect failed: ${Net.connect_err_to_str(e)}"
            Io(e) => "I/O failed: ${Net.io_err_to_str(e)}"
            Protocol(_) => "protocol decode error"
            TruncatedMessage => "connection closed in the middle of an LDAP message"
            UnexpectedOp(_) => "unexpected LDAP operation"
            FilterParse(_) => "filter parse error"
            StartTls(e) => "StartTLS ${Net.tls_err_to_str(e)}"
            StartTlsTrailingData => "server sent data after its StartTLS response"
            LdapError({ result_code, matched_dn, diagnostic }) => {
                code = Protocol.result_code_to_str(result_code)
                if Str.is_empty(diagnostic) {
                    if Str.is_empty(matched_dn) {
                        "ldap ${code}"
                    } else {
                        "ldap ${code} (matched=${matched_dn})"
                    }
                } else if Str.is_empty(matched_dn) {
                    "ldap ${code}: ${diagnostic}"
                } else {
                    "ldap ${code}: ${diagnostic} (matched=${matched_dn})"
                }
            }
            CompareFalse => "compare false"
            MissingRootDse => "missing Root DSE"
            WhoAmIMissingValue => "Who Am I? response missing authzid"
            DigestMd5Err(_) => "DIGEST-MD5 challenge parse error"
            DigestMissingServerCreds => "DIGEST-MD5 missing serverSaslCreds"
            BadUtf8(_) => "invalid UTF-8"
            EntropyUnavailable => "the platform's entropy source failed"
            ClockUnavailable => "the platform's clock failed"
            UrlParse(_) => "LDAP URL parse error"
            NotFound => "not found"
            EmptyPassword => "empty password (use unauthenticated_bind! or bind_anonymous!)"
            GssapiNotSupportedYet => "GSSAPI/Kerberos bind needs FFI (same as go-ldap GSSAPIClient)"
            NtlmErr(_) => "NTLM message error"
            NtlmMissingChallenge => "NTLM missing Type2 challenge"
            NtlmBadHash => "NTLM hash must be 32 hex chars (16 bytes)"
            SpnegoErr(_) => "SPNEGO token error"
            ReferralHopLimit => "referral hop limit reached"
            ReferralRefused({ uri, reason: WeakerTransport }) => "referral to ${uri} refused: weaker transport than the original connection"
            ReferralRefused({ uri, reason: CredentialsNotApproved }) => "referral to ${uri} refused: credentials not approved for that host"
            ReferralFailed({ uri, reason }) => "referral to ${uri} failed: ${reason}"
            PoolEmpty => "server pool is empty"
            PoolAllFailed(_) => "all servers in pool failed"
            ExternalBindNotSupportedYet => "SASL EXTERNAL needs TLS client certs"
            LdifParse(_) => "LDIF parse error"
        }
    }

    ## Connect via ServerPool (round-robin / failover) into an `Ldap` client.
    connect_pool! : Net.Effects, ServerPool => Try({ ldap : Ldap, pool : ServerPool, server : Server }, Err)
    connect_pool! = |effects, pool| {
        match ServerPool.connect_next!(effects, pool) {
            Ok({ conn, pool: next_pool, server }) =>
                Ok({ ldap: { effects, conn, next_id: 1, buffer: [] }, pool: next_pool, server })
            Err(EmptyPool) => Err(PoolEmpty)
            Err(AllFailed(errs)) => Err(PoolAllFailed(errs))
        }
    }

    ## go-ldap `Bind`: rejects empty password (use `unauthenticated_bind!` instead).
    bind! : Ldap, Str, Str => Try(Ldap, Err)
    bind! = |ldap, dn, password| {
        if Str.is_empty(password) {
            Err(EmptyPassword)
        } else {
            simple_bind!(ldap, dn, password)
        }
    }

    ## go-ldap `UnauthenticatedBind`: non-empty bind DN, empty password.
    unauthenticated_bind! : Ldap, Str => Try(Ldap, Err)
    unauthenticated_bind! = |ldap, username| simple_bind!(ldap, username, "")

    ## Anonymous simple bind (empty DN + empty password).
    bind_anonymous! : Ldap => Try(Ldap, Err)
    bind_anonymous! = |ldap| simple_bind!(ldap, "", "")

    ## Simple bind with UPN (`user@domain`).
    bind_upn! : Ldap, Str, Str, Str => Try(Ldap, Err)
    bind_upn! = |ldap, user, domain, password|
        Ldap.bind!(ldap, Auth.upn(user, domain), password)

    ## Simple bind with NetBIOS (`DOMAIN\\user`).
    bind_netbios! : Ldap, Str, Str, Str => Try(Ldap, Err)
    bind_netbios! = |ldap, domain, user, password|
        Ldap.bind!(ldap, Auth.netbios(domain, user), password)

    ## go-ldap `GSSAPIBind` placeholder. Requires a GSS/Kerberos provider (FFI).
    bind_gssapi! : Ldap, Str, Str => Try(Ldap, Err)
    bind_gssapi! = |_ldap, _service_principal, _authzid| Err(GssapiNotSupportedYet)

    ## go-ldap `NTLMBind`: Sicily NTLMv2 (AuthenticationChoice [10]/[11]).
    bind_ntlm! : Ldap, Str, Str, Str => Try(Ldap, Err)
    bind_ntlm! = |ldap, domain, username, password| {
        if Str.is_empty(password) {
            Err(EmptyPassword)
        } else {
            bind_ntlm_bytes!(ldap, domain, username, Ntlm.nt_hash(password))
        }
    }

    ## go-ldap `NTLMBindWithHash`: pass-the-hash (32 hex chars).
    bind_ntlm_hash! : Ldap, Str, Str, Str => Try(Ldap, Err)
    bind_ntlm_hash! = |ldap, domain, username, nt_hash_hex| {
        hash = parse_nt_hash(nt_hash_hex) ? |e| e
        bind_ntlm_bytes!(ldap, domain, username, hash)
    }

    ## SASL GSS-SPNEGO wrapping NTLMv2 (Impacket / Windows-style fingerprint).
    bind_ntlm_spnego! : Ldap, Str, Str, Str => Try(Ldap, Err)
    bind_ntlm_spnego! = |ldap, domain, username, password| {
        if Str.is_empty(password) {
            Err(EmptyPassword)
        } else {
            bind_ntlm_spnego_bytes!(ldap, domain, username, Ntlm.nt_hash(password))
        }
    }

    ## GSS-SPNEGO + pass-the-hash.
    bind_ntlm_spnego_hash! : Ldap, Str, Str, Str => Try(Ldap, Err)
    bind_ntlm_spnego_hash! = |ldap, domain, username, nt_hash_hex| {
        hash = parse_nt_hash(nt_hash_hex) ? |e| e
        bind_ntlm_spnego_bytes!(ldap, domain, username, hash)
    }

    ## go-ldap `ExternalBind` placeholder (SASL EXTERNAL).
    bind_external! : Ldap => Try(Ldap, Err)
    bind_external! = |_ldap| Err(ExternalBindNotSupportedYet)

    ## SASL PLAIN bind (RFC 4616). Works on OpenLDAP; AD usually prefers DIGEST-MD5/GSSAPI.
    bind_sasl_plain! : Ldap, Str, Str, Str => Try(Ldap, Err)
    bind_sasl_plain! = |ldap, authzid, authcid, password| {
        { ldap: next, op } =
            request_response!(
                ldap,
                BindRequest({ version: 3, dn: "", authentication: Auth.sasl_plain(authzid, authcid, password) }),
                [],
            ) ? |e| e
        match_bind!(next, op)
    }

    ## Generic SASL bind with raw credentials bytes.
    bind_sasl! : Ldap, Str, Str, [None, Some(List(U8))] => Try({ ldap : Ldap, op : Protocol }, Err)
    bind_sasl! = |ldap, dn, mechanism, credentials| {
        request_response!(
            ldap,
            BindRequest({ version: 3, dn, authentication: Auth.sasl(mechanism, credentials) }),
            [],
        )
    }

    ## SASL DIGEST-MD5 bind (RFC 2831).
    ## On AD use `username` = sAMAccountName and `digest_uri` = `ldap/<dc-fqdn>`.
    ## Many DCs still reject DIGEST-MD5 unless the account stores a reversible password;
    ## that is a server policy limit, not a missing client step.
    bind_digest_md5! : Ldap, Str, Str, Str => Try(Ldap, Err)
    bind_digest_md5! = |ldap, username, password, digest_uri|
        close_on_failure!(ldap, bind_digest_md5_steps!(ldap, username, password, digest_uri))

    ## Close the connection without an Unbind request. Closing twice is harmless.
    close! : Ldap => {}
    close! = |ldap| (ldap.conn.close!)()

    ## Search using a `Search` builder (uses `req.controls`).
    search! : Ldap, Search => Try({ ldap : Ldap, entries : List(Entry) }, Err)
    search! = |ldap, req| {
        { ldap: next, result } = Ldap.search_result!(ldap, req) ? |e| e
        Ok({ ldap: next, entries: result.entries })
    }

    ## go-ldap `Search`: entries + referrals + response controls.
    search_result! : Ldap, Search => Try({ ldap : Ldap, result : Search.Result }, Err)
    search_result! = |ldap, req| {
        { ldap: next, message_id } =
            send!(
                ldap,
                SearchRequest(
                    {
                        base_dn: req.base_dn,
                        scope: req.scope,
                        deref: req.deref,
                        size_limit: req.size_limit,
                        time_limit: req.time_limit,
                        types_only: req.types_only,
                        filter: req.filter,
                        attributes: req.attributes,
                    },
                ),
                req.controls,
            ) ? |e| e
        collect_search_result!(next, message_id, [], [], [])
    }

    ## Search with extra controls merged onto `req.controls`.
    search_with_controls! : Ldap, Search, List(Control) => Try({ ldap : Ldap, entries : List(Entry) }, Err)
    search_with_controls! = |ldap, req, controls| {
        Ldap.search!(ldap, Search.with_controls(req, List.concat(req.controls, controls)))
    }

    ## go-ldap `DirSync`: search + DirSync control; returns entries + cookie.
    dir_sync! : Ldap, Search, { flags : U32, max_bytes : U32, cookie : List(U8) } => Try({ ldap : Ldap, entries : List(Entry), cookie : List(U8) }, Err)
    dir_sync! = |ldap, req, opts| {
        ctrl = Ad.dirsync(opts)
        { ldap: next, result } =
            Ldap.search_result!(ldap, Search.with_controls(req, List.append(req.controls, ctrl))) ? |e| e
        cookie =
            List.fold(
                result.controls,
                opts.cookie,
                |acc, c| {
                    if c.oid == Ad.dirsync_oid {
                        match c.value {
                            Some(bytes) => {
                                match Ad.decode_dirsync_cookie(bytes) {
                                    Ok(ck) => ck
                                    Err(_) => acc
                                }
                            }
                            None => acc
                        }
                    } else {
                        acc
                    }
                },
            )
        Ok({ ldap: next, entries: result.entries, cookie })
    }

    ## Best-effort abandon of an outstanding message id (no response expected).
    abandon! : Ldap, I64 => Try(Ldap, Err)
    abandon! = |ldap, message_id| {
        { ldap: next, message_id: _ } = send!(ldap, AbandonRequest(message_id), []) ? |e| e
        Ok(next)
    }

    ## RFC 3062 Password Modify extended op (OID 1.3.6.1.4.1.4203.1.11.1).
    password_modify_oid : Str
    password_modify_oid = "1.3.6.1.4.1.4203.1.11.1"

    password_modify! : Ldap, [None, Some(Str)], [None, Some(Str)], [None, Some(Str)] => Try(Ldap, Err)
    password_modify! = |ldap, user_id, old_pass, new_pass| {
        parts = password_modify_parts(user_id, old_pass, new_pass)
        value = Ber.encode_sequence(parts)
        { ldap: next, response: _ } =
            Ldap.extended!(ldap, Ldap.password_modify_oid, Some(value)) ? |e| e
        Ok(next)
    }

    ## Search with an RFC 4515 filter string (ldap3-style).
    search_filter! : Ldap, Str, Str, Protocol.Scope, List(Str) => Try({ ldap : Ldap, entries : List(Entry) }, Err)
    search_filter! = |ldap, base_dn, filter_str, scope, attributes| {
        filter = Filter.parse(filter_str) ? |e| FilterParse(e)
        req =
            match scope {
                WholeSubtree => Search.subtree(base_dn, filter, attributes)
                BaseObject => Search.base(base_dn, filter, attributes)
                SingleLevel => Search.level(base_dn, filter, attributes)
            }
        Ldap.search!(ldap, req)
    }

    search_subtree! : Ldap, Str, Filter, List(Str) => Try({ ldap : Ldap, entries : List(Entry) }, Err)
    search_subtree! = |ldap, base_dn, filter, attributes| {
        Ldap.search!(ldap, Search.subtree(base_dn, filter, attributes))
    }

    ## One page of a paged search (RFC 2696). Empty cookie ends the sequence.
    search_page! : Ldap, {
        base_dn : Str,
        scope : Protocol.Scope,
        filter : Filter,
        attributes : List(Str),
        page_size : U32,
        cookie : List(U8),
    } => Try({ ldap : Ldap, entries : List(Entry), cookie : List(U8) }, Err)
    search_page! = |ldap, req| {
        ctrl = Control.paged_results(req.page_size, req.cookie)
        { ldap: next, message_id } =
            send!(
                ldap,
                SearchRequest(
                    {
                        base_dn: req.base_dn,
                        scope: req.scope,
                        deref: NeverDerefAliases,
                        size_limit: 0,
                        time_limit: 0,
                        types_only: False,
                        filter: req.filter,
                        attributes: req.attributes,
                    },
                ),
                [ctrl],
            ) ? |e| e
        collect_search_page!(next, message_id, [], [])
    }

    ## Fetch every page until the server returns an empty cookie.
    search_paged_all! : Ldap, {
        base_dn : Str,
        scope : Protocol.Scope,
        filter : Filter,
        attributes : List(Str),
        page_size : U32,
    } => Try({ ldap : Ldap, entries : List(Entry) }, Err)
    search_paged_all! = |ldap, req| {
        collect_all_pages!(
            ldap,
            {
                base_dn: req.base_dn,
                scope: req.scope,
                filter: req.filter,
                attributes: req.attributes,
                page_size: req.page_size,
            },
            [],
            [],
        )
    }

    add! : Ldap, Str, List(Protocol.Attribute) => Try(Ldap, Err)
    add! = |ldap, dn, attributes| {
        { ldap: next, op } = request_response!(ldap, AddRequest({ dn, attributes }), []) ? |e| e
        match op {
            AddResponse({ result_code: Success, matched_dn: _, diagnostic: _ }) => Ok(next)
            AddResponse(result) => Err(LdapError(result))
            other => unexpected!(ldap, other)
        }
    }

    delete! : Ldap, Str => Try(Ldap, Err)
    delete! = |ldap, dn| {
        { ldap: next, op } = request_response!(ldap, DelRequest(dn), []) ? |e| e
        match op {
            DelResponse({ result_code: Success, matched_dn: _, diagnostic: _ }) => Ok(next)
            DelResponse(result) => Err(LdapError(result))
            other => unexpected!(ldap, other)
        }
    }

    ## Delete with Tree Delete control (recursive, AD / some servers).
    delete_tree! : Ldap, Str => Try(Ldap, Err)
    delete_tree! = |ldap, dn| {
        { ldap: next, op } = request_response!(ldap, DelRequest(dn), [Control.tree_delete]) ? |e| e
        match op {
            DelResponse({ result_code: Success, matched_dn: _, diagnostic: _ }) => Ok(next)
            DelResponse(result) => Err(LdapError(result))
            other => unexpected!(ldap, other)
        }
    }

    modify! : Ldap, Str, List(Protocol.Change) => Try(Ldap, Err)
    modify! = |ldap, dn, changes| {
        { ldap: next, op } = request_response!(ldap, ModifyRequest({ dn, changes }), []) ? |e| e
        match op {
            ModifyResponse({ result_code: Success, matched_dn: _, diagnostic: _ }) => Ok(next)
            ModifyResponse(result) => Err(LdapError(result))
            other => unexpected!(ldap, other)
        }
    }

    modify_dn! : Ldap, Str, Str, Bool, [None, Some(Str)] => Try(Ldap, Err)
    modify_dn! = |ldap, dn, new_rdn, delete_old_rdn, new_superior| {
        { ldap: next, op } =
            request_response!(
                ldap,
                ModifyDNRequest({ dn, new_rdn, delete_old_rdn, new_superior }),
                [],
            ) ? |e| e
        match op {
            ModifyDNResponse({ result_code: Success, matched_dn: _, diagnostic: _ }) => Ok(next)
            ModifyDNResponse(result) => Err(LdapError(result))
            other => unexpected!(ldap, other)
        }
    }

    ## Returns Ok(ldap) on CompareTrue, Err(CompareFalse) on CompareFalse.
    compare! : Ldap, Str, Str, Str => Try(Ldap, Err)
    compare! = |ldap, dn, attribute, value| {
        { ldap: next, matched } = Ldap.compare_bool!(ldap, dn, attribute, value) ? |e| e
        if matched {
            Ok(next)
        } else {
            Err(CompareFalse)
        }
    }

    ## Compare returning a Bool (True = CompareTrue).
    compare_bool! : Ldap, Str, Str, Str => Try({ ldap : Ldap, matched : Bool }, Err)
    compare_bool! = |ldap, dn, attribute, value| {
        { ldap: next, op } =
            request_response!(ldap, CompareRequest({ dn, attribute, value }), []) ? |e| e
        match op {
            CompareResponse({ result_code: CompareTrue, matched_dn: _, diagnostic: _ }) =>
                Ok({ ldap: next, matched: True })
            CompareResponse({ result_code: CompareFalse, matched_dn: _, diagnostic: _ }) =>
                Ok({ ldap: next, matched: False })
            CompareResponse(result) => Err(LdapError(result))
            other => unexpected!(ldap, other)
        }
    }

    ## Alias for modify_dn! (go-ldap style).
    rename! : Ldap, Str, Str, Bool, [None, Some(Str)] => Try(Ldap, Err)
    rename! = |ldap, dn, new_rdn, delete_old_rdn, new_superior|
        Ldap.modify_dn!(ldap, dn, new_rdn, delete_old_rdn, new_superior)

    ## Apply Entry.diff_changes between two snapshots.
    modify_diff! : Ldap, Entry, Entry => Try(Ldap, Err)
    modify_diff! = |ldap, before, after| {
        changes = Entry.diff_changes(before, after)
        if List.is_empty(changes) {
            Ok(ldap)
        } else {
            Ldap.modify!(ldap, after.dn, changes)
        }
    }

    extended! : Ldap, Str, [None, Some(List(U8))] => Try({ ldap : Ldap, response : Protocol }, Err)
    extended! = |ldap, name, value| {
        { ldap: next, op } = request_response!(ldap, ExtendedRequest({ name, value }), []) ? |e| e
        match op {
            ExtendedResponse({ result_code: Success, matched_dn: _, diagnostic: _, name: _, value: _ }) =>
                Ok({ ldap: next, response: op })
            ExtendedResponse(result) =>
                Err(
                    LdapError(
                        {
                            result_code: result.result_code,
                            matched_dn: result.matched_dn,
                            diagnostic: result.diagnostic,
                        },
                    ),
                )
            other => unexpected!(ldap, other)
        }
    }

    ## Read the Root DSE (base "", scope base) and parse common server info fields.
    root_dse! : Ldap => Try({ ldap : Ldap, info : Info }, Err)
    root_dse! = |ldap| {
        { ldap: next, entries } =
            Ldap.search!(ldap, Search.base("", Filter.present("objectClass"), Info.attributes)) ? |e| e
        match List.first(entries) {
            Ok(entry) => Ok({ ldap: next, info: Info.from_entry(entry) })
            Err(_) => Err(MissingRootDse)
        }
    }

    ## RFC 4532 "Who Am I?" extended operation.
    who_am_i_oid : Str
    who_am_i_oid = "1.3.6.1.4.1.4203.1.11.3"

    who_am_i! : Ldap => Try({ ldap : Ldap, authzid : Str }, Err)
    who_am_i! = |ldap| {
        { ldap: next, response } = Ldap.extended!(ldap, Ldap.who_am_i_oid, None) ? |e| e
        match response {
            ExtendedResponse({ value: Some(bytes), result_code: _, matched_dn: _, diagnostic: _, name: _ }) => {
                authzid = Str.from_utf8(bytes) ? |_| WhoAmIMissingValue
                Ok({ ldap: next, authzid })
            }
            ExtendedResponse({ value: None, result_code: _, matched_dn: _, diagnostic: _, name: _ }) =>
                Err(WhoAmIMissingValue)
            _ => unexpected!(ldap, response)
        }
    }

    ## Send an Unbind request and close the connection.
    unbind! : Ldap => Try({}, Err)
    unbind! = |ldap| {
        sent = send!(ldap, UnbindRequest, [])
        (ldap.conn.close!)()
        match sent {
            Ok(_) => Ok({})
            Err(e) => Err(e)
        }
    }

    ## Fetch a single entry by DN (base search). `None` if noSuchObject / empty.
    get! : Ldap, Str, List(Str) => Try({ ldap : Ldap, entry : [None, Some(Entry)] }, Err)
    get! = |ldap, dn, attributes| {
        { ldap: next, entries } = search_allow_missing!(ldap, Search.of_dn(dn, attributes)) ? |e| e
        match List.first(entries) {
            Ok(e) => Ok({ ldap: next, entry: Some(e) })
            Err(_) => Ok({ ldap: next, entry: None })
        }
    }

    ## True if the DN exists.
    exists! : Ldap, Str => Try({ ldap : Ldap, exists : Bool }, Err)
    exists! = |ldap, dn| {
        { ldap: next, entry } = Ldap.get!(ldap, dn, ["1.1"]) ? |e| e
        Ok(
            {
                ldap: next,
                exists: match entry {
                    Some(_) => True
                    None => False
                },
            },
        )
    }

    ## Search expecting at most one entry (returns first if multiple).
    search_one! : Ldap, Search => Try({ ldap : Ldap, entry : [None, Some(Entry)] }, Err)
    search_one! = |ldap, req| {
        { ldap: next, entries } = Ldap.search!(ldap, req) ? |e| e
        match List.first(entries) {
            Ok(e) => Ok({ ldap: next, entry: Some(e) })
            Err(_) => Ok({ ldap: next, entry: None })
        }
    }

    ## Return only DNs from a search.
    search_dns! : Ldap, Search => Try({ ldap : Ldap, dns : List(Str) }, Err)
    search_dns! = |ldap, req| {
        { ldap: next, entries } = Ldap.search!(ldap, Search.with_attrs(req, ["1.1"])) ? |e| e
        Ok({ ldap: next, dns: List.map(entries, |e| e.dn) })
    }

    ## For each entry, collect the first UTF-8 value of `attr` (skips missing).
    search_attr! : Ldap, Search, Str => Try({ ldap : Ldap, values : List(Str) }, Err)
    search_attr! = |ldap, req, attr| {
        { ldap: next, entries } = Ldap.search!(ldap, req) ? |e| e
        values =
            List.keep_oks(
                List.map(
                    entries,
                    |e| {
                        match Entry.get(e, attr) {
                            Some(v) => Ok(v)
                            None => Err({})
                        }
                    },
                ),
                |x| x,
            )
        Ok({ ldap: next, values })
    }

    ## Find one AD user by sAMAccountName under `base_dn`. Err(NotFound) if missing.
    find_user! : Ldap, Str, Str, List(Str) => Try({ ldap : Ldap, entry : Entry }, Err)
    find_user! = |ldap, base_dn, sam, attributes| {
        attrs = if List.is_empty(attributes) { Ad.user_attrs } else { attributes }
        filter = Filter.parse(Ad.filter_user_sam(sam)) ? |e| FilterParse(e)
        { ldap: next, entry } =
            Ldap.search_one!(ldap, Search.subtree_capped(base_dn, filter, attrs)) ? |e| e
        match entry {
            Some(e) => Ok({ ldap: next, entry: e })
            None => Err(NotFound)
        }
    }

    ## Find one AD group by sAMAccountName under `base_dn`.
    find_group! : Ldap, Str, Str, List(Str) => Try({ ldap : Ldap, entry : Entry }, Err)
    find_group! = |ldap, base_dn, sam, attributes| {
        attrs = if List.is_empty(attributes) { Ad.group_attrs } else { attributes }
        filter = Filter.parse(Ad.filter_group_sam(sam)) ? |e| FilterParse(e)
        { ldap: next, entry } =
            Ldap.search_one!(ldap, Search.subtree_capped(base_dn, filter, attrs)) ? |e| e
        match entry {
            Some(e) => Ok({ ldap: next, entry: e })
            None => Err(NotFound)
        }
    }

    ## Find one AD computer by sAMAccountName (often `NAME$`).
    find_computer! : Ldap, Str, Str, List(Str) => Try({ ldap : Ldap, entry : Entry }, Err)
    find_computer! = |ldap, base_dn, sam, attributes| {
        attrs = if List.is_empty(attributes) { Ad.computer_attrs } else { attributes }
        filter = Filter.parse(Ad.filter_computer_sam(sam)) ? |e| FilterParse(e)
        { ldap: next, entry } =
            Ldap.search_one!(ldap, Search.subtree_capped(base_dn, filter, attrs)) ? |e| e
        match entry {
            Some(e) => Ok({ ldap: next, entry: e })
            None => Err(NotFound)
        }
    }

    ## All member DNs of a group (handles AD range retrieval).
    group_members! : Ldap, Str => Try({ ldap : Ldap, members : List(Str) }, Err)
    group_members! = |ldap, group_dn| {
        { ldap: next, values } = Ldap.get_ranged!(ldap, group_dn, "member") ? |e| e
        Ok({ ldap: next, members: values })
    }

    ## Direct `memberOf` DNs for a user entry (no nested expansion).
    user_groups! : Ldap, Str => Try({ ldap : Ldap, groups : List(Str) }, Err)
    user_groups! = |ldap, user_dn| {
        { ldap: next, entry } = Ldap.get!(ldap, user_dn, ["memberOf"]) ? |e| e
        match entry {
            Some(e) => Ok({ ldap: next, groups: Entry.get_values(e, "memberOf") })
            None => Err(NotFound)
        }
    }

    ## Groups containing `user_dn` via LDAP_MATCHING_RULE_IN_CHAIN (nested).
    user_groups_nested! : Ldap, Str, Str, List(Str) => Try({ ldap : Ldap, entries : List(Entry) }, Err)
    user_groups_nested! = |ldap, base_dn, user_dn, attributes| {
        attrs = if List.is_empty(attributes) { Ad.group_attrs } else { attributes }
        filter = Filter.parse(Ad.filter_member_of_chain(user_dn)) ? |e| FilterParse(e)
        Ldap.search!(ldap, Search.subtree_capped(base_dn, filter, attrs))
    }

    ## Find entries with an exact servicePrincipalName.
    find_spn! : Ldap, Str, Str, List(Str) => Try({ ldap : Ldap, entries : List(Entry) }, Err)
    find_spn! = |ldap, base_dn, spn, attributes| {
        attrs =
            if List.is_empty(attributes) {
                ["cn", "sAMAccountName", "servicePrincipalName", "dNSHostName", "distinguishedName"]
            } else {
                attributes
            }
        filter = Filter.parse(Ad.filter_spn(spn)) ? |e| FilterParse(e)
        Ldap.search!(ldap, Search.subtree_capped(base_dn, filter, attrs))
    }

    ## Users with adminCount=1 under base.
    find_admin_users! : Ldap, Str, List(Str) => Try({ ldap : Ldap, entries : List(Entry) }, Err)
    find_admin_users! = |ldap, base_dn, attributes| {
        attrs = if List.is_empty(attributes) { Ad.user_attrs } else { attributes }
        filter = Filter.parse(Ad.filter_admin_users) ? |e| FilterParse(e)
        Ldap.search!(ldap, Search.subtree_capped(base_dn, filter, attrs))
    }

    ## Unconstrained delegation (TRUSTED_FOR_DELEGATION).
    find_unconstrained_delegation! : Ldap, Str, List(Str) => Try({ ldap : Ldap, entries : List(Entry) }, Err)
    find_unconstrained_delegation! = |ldap, base_dn, attributes| {
        attrs =
            if List.is_empty(attributes) {
                List.concat(Ad.user_attrs, ["msDS-AllowedToDelegateTo", "userAccountControl"])
            } else {
                attributes
            }
        filter = Filter.parse(Ad.filter_unconstrained_delegation) ? |e| FilterParse(e)
        Ldap.search!(ldap, Search.subtree_capped(base_dn, filter, attrs))
    }

    ## Constrained delegation (TRUSTED_TO_AUTH_FOR_DELEGATION).
    find_constrained_delegation! : Ldap, Str, List(Str) => Try({ ldap : Ldap, entries : List(Entry) }, Err)
    find_constrained_delegation! = |ldap, base_dn, attributes| {
        attrs =
            if List.is_empty(attributes) {
                List.concat(Ad.user_attrs, ["msDS-AllowedToDelegateTo", "userAccountControl"])
            } else {
                attributes
            }
        filter = Filter.parse(Ad.filter_constrained_delegation) ? |e| FilterParse(e)
        Ldap.search!(ldap, Search.subtree_capped(base_dn, filter, attrs))
    }

    ## AS-REP roastable users (DONT_REQUIRE_PREAUTH).
    find_asrep! : Ldap, Str, List(Str) => Try({ ldap : Ldap, entries : List(Entry) }, Err)
    find_asrep! = |ldap, base_dn, attributes| {
        attrs = if List.is_empty(attributes) { Ad.user_attrs } else { attributes }
        filter = Filter.parse(Ad.filter_asrep) ? |e| FilterParse(e)
        Ldap.search!(ldap, Search.subtree_capped(base_dn, filter, attrs))
    }

    ## Accounts with msDS-AllowedToDelegateTo set.
    find_allowed_to_delegate! : Ldap, Str, List(Str) => Try({ ldap : Ldap, entries : List(Entry) }, Err)
    find_allowed_to_delegate! = |ldap, base_dn, attributes| {
        attrs =
            if List.is_empty(attributes) {
                ["cn", "sAMAccountName", "msDS-AllowedToDelegateTo", "userAccountControl", "objectClass"]
            } else {
                attributes
            }
        filter = Filter.parse(Ad.filter_allowed_to_delegate) ? |e| FilterParse(e)
        Ldap.search!(ldap, Search.subtree_capped(base_dn, filter, attrs))
    }

    ## Resource-based constrained delegation (msDS-AllowedToActOnBehalfOfOtherIdentity).
    find_allowed_to_act! : Ldap, Str, List(Str) => Try({ ldap : Ldap, entries : List(Entry) }, Err)
    find_allowed_to_act! = |ldap, base_dn, attributes| {
        attrs =
            if List.is_empty(attributes) {
                ["cn", "sAMAccountName", "msDS-AllowedToActOnBehalfOfOtherIdentity", "objectClass"]
            } else {
                attributes
            }
        filter = Filter.parse(Ad.filter_allowed_to_act) ? |e| FilterParse(e)
        Ldap.search!(ldap, Search.subtree_capped(base_dn, filter, attrs))
    }

    ## Apply LDIF change records (add / delete / modify / modrdn). Content records are skipped.
    apply_ldif! : Ldap, Str => Try(Ldap, Err)
    apply_ldif! = |ldap, text| {
        records = Ldif.parse(text) ? |e| LdifParse(e)
        apply_ldif_records!(ldap, records)
    }

    ## Like search!, but also returns referral URIs encountered.
    search_with_referrals! : Ldap, Search => Try({ ldap : Ldap, entries : List(Entry), referrals : List(Str) }, Err)
    search_with_referrals! = |ldap, req| {
        { ldap: ldap2, message_id } =
            send!(
                ldap,
                SearchRequest(
                    {
                        base_dn: req.base_dn,
                        scope: req.scope,
                        deref: req.deref,
                        size_limit: req.size_limit,
                        time_limit: req.time_limit,
                        types_only: req.types_only,
                        filter: req.filter,
                        attributes: req.attributes,
                    },
                ),
                [],
            ) ? |e| e
        collect_search_refs!(ldap2, message_id, [], [])
    }

    ## Replace all values of an attribute (UTF-8 strings).
    modify_replace! : Ldap, Str, Str, List(Str) => Try(Ldap, Err)
    modify_replace! = |ldap, dn, attr, values|
        Ldap.modify!(ldap, dn, [Change.replace(attr, values)])

    ## Add values to an attribute.
    modify_add! : Ldap, Str, Str, List(Str) => Try(Ldap, Err)
    modify_add! = |ldap, dn, attr, values|
        Ldap.modify!(ldap, dn, [Change.add(attr, values)])

    ## Delete specific values from an attribute (empty list = delete attribute).
    modify_delete! : Ldap, Str, Str, List(Str) => Try(Ldap, Err)
    modify_delete! = |ldap, dn, attr, values|
        Ldap.modify!(ldap, dn, [Change.delete(attr, values)])

    ## Add from an `Entry` (dn + attributes).
    add_entry! : Ldap, Entry => Try(Ldap, Err)
    add_entry! = |ldap, entry| Ldap.add!(ldap, entry.dn, entry.attributes)

    ## Follow one referral URI: open a connection to the host it names,
    ## authenticate as `referrals.bind` says, run the search there, and close it.
    ## Returns the caller's client, still on the original connection.
    ##
    ## The rules are in `Referrals`. A hop that breaks one fails with
    ## `ReferralRefused` before any connection is opened; a hop that fails to
    ## connect, bind or search is `ReferralFailed`. Neither closes the caller's
    ## connection.
    chase_referral! : Ldap, Str, Search, Referrals => Try({ ldap : Ldap, entries : List(Entry) }, Err)
    chase_referral! = |ldap, uri, req, referrals| {
        { entries, referrals: _, req: _ } = chase_hop!(ldap, uri, req, referrals) ? |e| e
        Ok({ ldap, entries })
    }

    ## Search, then follow the first referral of each answer, up to
    ## `referrals.max_hops` hops. Returns the caller's client and every entry
    ## found on the way (including those from the first server).
    ##
    ## A hop refused by policy (`ReferralRefused`) or a hop limit stops
    ## chasing and still returns the entries already collected — it does not
    ## fail the whole search. `ReferralFailed` (connect/bind/search on an
    ## approved hop) is still an error. See `chase_referral!` for a single hop
    ## that must succeed.
    search_chase! : Ldap, Search, Referrals => Try({ ldap : Ldap, entries : List(Entry) }, Err)
    search_chase! = |ldap, req, referrals| {
        { ldap: next, entries, referrals: uris } = Ldap.search_with_referrals!(ldap, req) ? |e| e
        chase_loop!(next, entries, uris, req, referrals, referrals.max_hops)
    }

    ## `True` when `err` leaves the LDAP stream in step (connection still
    ## usable). After any other error, drop the old `Ldap` and open again —
    ## especially on platforms where `close!` cannot tear down the socket.
    keeps_connection : Err -> Bool
    keeps_connection = |err| {
        match err {
            LdapError(_) | CompareFalse | NotFound | MissingRootDse | WhoAmIMissingValue => True
            ReferralHopLimit | ReferralRefused(_) | ReferralFailed(_) => True
            FilterParse(_) | EmptyPassword | NtlmBadHash | UrlParse(_) | LdifParse(_) => True
            GssapiNotSupportedYet | ExternalBindNotSupportedYet => True
            _ => False
        }
    }

    ## RFC 3909 Cancel extended operation for an outstanding message id.
    cancel_oid : Str
    cancel_oid = "1.3.6.1.1.8"

    cancel! : Ldap, I64 => Try(Ldap, Err)
    cancel! = |ldap, message_id| {
        value = Ber.encode_sequence([Ber.encode_integer(message_id)])
        { ldap: next, response: _ } = Ldap.extended!(ldap, Ldap.cancel_oid, Some(value)) ? |e| e
        Ok(next)
    }

    ## StartTLS extended request OID (RFC 4511).
    start_tls_oid : Str
    start_tls_oid = "1.3.6.1.4.1.1466.20037"

    ## StartTLS (RFC 4511 section 4.14): send the extended request, require
    ## success, run the TLS handshake through the connection's `start_tls!`, and
    ## continue on the connection that returns. Use the returned client.
    ##
    ## A server that refuses answers `LdapError`, and the connection stays open
    ## and plain. Bytes after the server's response are `StartTlsTrailingData`.
    start_tls! : Ldap => Try(Ldap, Err)
    start_tls! = |ldap| close_on_failure!(ldap, start_tls_steps!(ldap))

    ## Fetch subschema entry from Root DSE `subschemaSubentry` (or explicit DN).
    schema! : Ldap, [None, Some(Str)] => Try({ ldap : Ldap, entry : Entry }, Err)
    schema! = |ldap, dn_opt| {
        match dn_opt {
            Some(dn) => {
                { ldap: next, entry } = Ldap.get!(ldap, dn, Schema.attributes) ? |e| e
                match entry {
                    Some(e) => Ok({ ldap: next, entry: e })
                    None => Err(MissingRootDse)
                }
            }
            None => {
                { ldap: next, entries } =
                    Ldap.search!(ldap, Search.base("", Filter.present("objectClass"), ["subschemaSubentry"])) ? |e| e
                match List.first(entries) {
                    Ok(root) => {
                        match Entry.get(root, "subschemaSubentry") {
                            Some(dn) => Ldap.schema!(next, Some(dn))
                            None => Err(MissingRootDse)
                        }
                    }
                    Err(_) => Err(MissingRootDse)
                }
            }
        }
    }

    ## Pull all values of a potentially ranged AD attribute (e.g. `member`).
    get_ranged! : Ldap, Str, Str => Try({ ldap : Ldap, values : List(Str) }, Err)
    get_ranged! = |ldap, dn, attr_type| {
        collect_ranged!(ldap, dn, attr_type, Attr.with_range_open(attr_type, 0), [])
    }
}

search_allow_missing! : Ldap, Search => Try({ ldap : Ldap, entries : List(Entry) }, Ldap.Err)
search_allow_missing! = |ldap, req| {
    { ldap: ldap2, message_id } =
        send!(
            ldap,
            SearchRequest(
                {
                    base_dn: req.base_dn,
                    scope: req.scope,
                    deref: req.deref,
                    size_limit: req.size_limit,
                    time_limit: req.time_limit,
                    types_only: req.types_only,
                    filter: req.filter,
                    attributes: req.attributes,
                },
            ),
            [],
        ) ? |e| e
    collect_search_soft!(ldap2, message_id, [])
}

collect_search_soft! : Ldap, I64, List(Entry) => Try({ ldap : Ldap, entries : List(Entry) }, Ldap.Err)
collect_search_soft! = |ldap, message_id, entries| {
    { ldap: ldap2, message } = read_message!(ldap) ? |e| e
    if message.message_id != message_id {
        unexpected!(ldap, message.op)
    } else {
        match message.op {
            SearchResultEntry(row) =>
                collect_search_soft!(ldap2, message_id, List.append(entries, Entry.from_search(row)))
            SearchResultReference(_) =>
                collect_search_soft!(ldap2, message_id, entries)
            SearchResultDone({ result_code: Success, matched_dn: _, diagnostic: _ }) =>
                Ok({ ldap: ldap2, entries })
            SearchResultDone({ result_code: NoSuchObject, matched_dn: _, diagnostic: _ }) =>
                Ok({ ldap: ldap2, entries: [] })
            SearchResultDone(result) => Err(LdapError(result))
            other => unexpected!(ldap, other)
        }
    }
}

collect_search_refs! : Ldap, I64, List(Entry), List(Str) => Try({ ldap : Ldap, entries : List(Entry), referrals : List(Str) }, Ldap.Err)
collect_search_refs! = |ldap, message_id, entries, referrals| {
    { ldap: ldap2, message } = read_message!(ldap) ? |e| e
    if message.message_id != message_id {
        unexpected!(ldap, message.op)
    } else {
        match message.op {
            SearchResultEntry(row) =>
                collect_search_refs!(
                    ldap2,
                    message_id,
                    List.append(entries, Entry.from_search(row)),
                    referrals,
                )
            SearchResultReference(uris) =>
                collect_search_refs!(ldap2, message_id, entries, List.concat(referrals, uris))
            SearchResultDone({ result_code: Success, matched_dn: _, diagnostic: _ }) =>
                Ok({ ldap: ldap2, entries, referrals })
            SearchResultDone({ result_code: Referral, matched_dn: _, diagnostic: _ }) =>
                Ok({ ldap: ldap2, entries, referrals })
            SearchResultDone(result) => Err(LdapError(result))
            other => unexpected!(ldap, other)
        }
    }
}

collect_ranged! : Ldap, Str, Str, Str, List(Str) => Try({ ldap : Ldap, values : List(Str) }, Ldap.Err)
collect_ranged! = |ldap, dn, attr_type, request_attr, acc| {
    { ldap: next, entry } = Ldap.get!(ldap, dn, [request_attr]) ? |e| e
    match entry {
        None => Ok({ ldap: next, values: acc })
        Some(e) => {
            plain = Entry.get_values(e, attr_type)
            if !List.is_empty(plain) {
                Ok({ ldap: next, values: List.concat(acc, plain) })
            } else {
                match ranged_chunk(e, attr_type) {
                    None => Ok({ ldap: next, values: acc })
                    Some({ values, high }) => {
                        merged = List.concat(acc, values)
                        match high {
                            Open => Ok({ ldap: next, values: merged })
                            Finite(h) =>
                                collect_ranged!(
                                    next,
                                    dn,
                                    attr_type,
                                    Attr.with_range_open(attr_type, h + 1),
                                    merged,
                                )
                        }
                    }
                }
            }
        }
    }
}

ranged_chunk : Entry, Str -> [None, Some({ values : List(Str), high : [Finite(U64), Open] })]
ranged_chunk = |entry, attr_type| {
    needle = ascii_lower_attr(attr_type)
    List.fold(
        entry.attributes,
        None,
        |acc, attr| {
            match acc {
                Some(_) => acc
                None => {
                    parsed = Attr.parse(attr.type)
                    if ascii_lower_attr(parsed.type) == needle {
                        match Attr.range_of(parsed) {
                            Some({ low: _, high }) =>
                                Some(
                                    {
                                        values: List.keep_oks(List.map(attr.values, Str.from_utf8), |x| x),
                                        high,
                                    },
                                )
                            None => None
                        }
                    } else {
                        None
                    }
                }
            }
        },
    )
}

ascii_lower_attr : Str -> Str
ascii_lower_attr = |s| {
    bytes =
        List.map(
            Str.to_utf8(s),
            |b| {
                if b >= 'A' and b <= 'Z' {
                    b + 32
                } else {
                    b
                }
            },
        )
    match Str.from_utf8(bytes) {
        Ok(out) => out
        Err(_) => s
    }
}

password_modify_parts : [None, Some(Str)], [None, Some(Str)], [None, Some(Str)] -> List(List(U8))
password_modify_parts = |user_id, old_pass, new_pass| {
    var $parts = []
    match user_id {
        Some(u) => {
            $parts = List.append($parts, Ber.encode_context_primitive(0, Str.to_utf8(u)))
        }
        None => {}
    }
    match old_pass {
        Some(p) => {
            $parts = List.append($parts, Ber.encode_context_primitive(1, Str.to_utf8(p)))
        }
        None => {}
    }
    match new_pass {
        Some(p) => {
            $parts = List.append($parts, Ber.encode_context_primitive(2, Str.to_utf8(p)))
        }
        None => {}
    }
    $parts
}

simple_bind! : Ldap, Str, Str => Try(Ldap, Ldap.Err)
simple_bind! = |ldap, dn, password| {
    { ldap: next, op } =
        request_response!(
            ldap,
            BindRequest({ version: 3, dn, authentication: Simple(password) }),
            [],
        ) ? |e| e
    match_bind!(next, op)
}

collect_search_result! : Ldap, I64, List(Entry), List(Str), List(Control) => Try({ ldap : Ldap, result : Search.Result }, Ldap.Err)
collect_search_result! = |ldap, message_id, entries, referrals, ctrls| {
    { ldap: ldap2, message, controls } = read_message_full!(ldap) ? |e| e
    if message.message_id != message_id {
        unexpected!(ldap, message.op)
    } else {
        match message.op {
            SearchResultEntry(row) =>
                collect_search_result!(
                    ldap2,
                    message_id,
                    List.append(entries, Entry.from_search(row)),
                    referrals,
                    ctrls,
                )
            SearchResultReference(uris) =>
                collect_search_result!(
                    ldap2,
                    message_id,
                    entries,
                    List.concat(referrals, uris),
                    ctrls,
                )
            SearchResultDone({ result_code: Success, matched_dn: _, diagnostic: _ }) =>
                Ok(
                    {
                        ldap: ldap2,
                        result: {
                            entries,
                            referrals,
                            controls: List.concat(ctrls, controls),
                        },
                    },
                )
            SearchResultDone({ result_code: Referral, matched_dn: _, diagnostic: _ }) =>
                Ok(
                    {
                        ldap: ldap2,
                        result: {
                            entries,
                            referrals,
                            controls: List.concat(ctrls, controls),
                        },
                    },
                )
            SearchResultDone(result) => Err(LdapError(result))
            other => unexpected!(ldap, other)
        }
    }
}

## After the client DIGEST response: Success (optionally with rspauth) or a third empty step.
finish_digest_md5! : Ldap, Protocol, {
    username : Str,
    password : Str,
    digest_uri : Str,
    cnonce : Str,
    nc : Str,
    challenge : DigestMd5.Challenge,
} => Try(Ldap, Ldap.Err)
finish_digest_md5! = |ldap, op, opts| {
    match op {
        BindResponse({ result_code: Success, server_sasl_creds, matched_dn: _, diagnostic: _ }) => {
            _ = check_rspauth(server_sasl_creds, opts)
            Ok(ldap)
        }
        BindResponse({
            result_code: SaslBindInProgress,
            server_sasl_creds: Some(creds),
            matched_dn: _,
            diagnostic: _,
        }) => {
            # Server sent rspauth and wants an empty follow-up bind.
            _ = check_rspauth(Some(creds), opts)
            { ldap: done, op: final_op } = Ldap.bind_sasl!(ldap, "", "DIGEST-MD5", Some([])) ? |e| e
            match_bind!(done, final_op)
        }
        BindResponse({ result_code: SaslBindInProgress, server_sasl_creds: None, matched_dn: _, diagnostic: _ }) =>
            Err(DigestMissingServerCreds)
        BindResponse({ result_code, matched_dn, diagnostic, server_sasl_creds: _ }) =>
            Err(LdapError({ result_code, matched_dn, diagnostic }))
        other => unexpected!(ldap, other)
    }
}

check_rspauth : [None, Some(List(U8))], {
    username : Str,
    password : Str,
    digest_uri : Str,
    cnonce : Str,
    nc : Str,
    challenge : DigestMd5.Challenge,
} -> Bool
check_rspauth = |creds, opts| {
    match creds {
        None => True
        Some(bytes) => {
            match Str.from_utf8(bytes) {
                Ok(text) => {
                    match DigestMd5.parse_rspauth(text) {
                        None => True
                        Some(got) => got == DigestMd5.expected_rspauth(opts)
                    }
                }
                Err(_) => True
            }
        }
    }
}

parse_nt_hash : Str -> Try(List(U8), Ldap.Err)
parse_nt_hash = |nt_hash_hex| {
    hash = Binary.from_hex(nt_hash_hex) ? |_| NtlmBadHash
    if List.len(hash) != 16 {
        Err(NtlmBadHash)
    } else {
        Ok(hash)
    }
}

referral_search_req : Url, Search -> Search
referral_search_req = |parsed, req| {
    {
        base_dn: if Str.is_empty(parsed.dn) { req.base_dn } else { parsed.dn },
        scope: req.scope,
        deref: req.deref,
        size_limit: req.size_limit,
        time_limit: req.time_limit,
        types_only: req.types_only,
        filter: req.filter,
        attributes: if List.is_empty(parsed.attributes) {
            req.attributes
        } else {
            parsed.attributes
        },
        controls: req.controls,
    }
}

chase_loop! : Ldap, List(Entry), List(Str), Search, Ldap.Referrals, U64 => Try({ ldap : Ldap, entries : List(Entry) }, Ldap.Err)
chase_loop! = |ldap, entries, uris, req, referrals, hops_left| {
    match List.first(uris) {
        Err(_) => Ok({ ldap, entries })
        Ok(_) if hops_left == 0 => Ok({ ldap, entries })
        Ok(uri) => {
            match chase_hop!(ldap, uri, req, referrals) {
                Ok({ entries: more, referrals: more_uris, req: next_req }) =>
                    chase_loop!(ldap, List.concat(entries, more), more_uris, next_req, referrals, hops_left - 1)
                # Policy / hop-limit: keep what the earlier servers already returned.
                Err(ReferralRefused(_)) => Ok({ ldap, entries })
                Err(ReferralHopLimit) => Ok({ ldap, entries })
                Err(e) => Err(e)
            }
        }
    }
}

## One referral hop, checked against the rules in `Ldap.Referrals` before any
## connection is opened. The hop's connection is closed whatever happens.
chase_hop! : Ldap, Str, Search, Ldap.Referrals => Try({ entries : List(Entry), referrals : List(Str), req : Search }, Ldap.Err)
chase_hop! = |ldap, uri, req, referrals| {
    parsed = Url.parse(uri) ? |e| UrlParse(e)
    approved =
        match referrals.bind {
            Anonymous => True
            Simple(_) => (referrals.forward_to)(parsed)
        }
    if ldap.conn.tls and parsed.scheme == Ldap {
        Err(ReferralRefused({ uri, reason: WeakerTransport }))
    } else if !approved {
        Err(ReferralRefused({ uri, reason: CredentialsNotApproved }))
    } else {
        options = { connect_timeout_ms: referrals.connect_timeout_ms, io_timeout_ms: referrals.io_timeout_ms }
        hop = open_url!(ldap.effects, parsed, options) ? |e| ReferralFailed({ uri, reason: Ldap.err_to_str(e) })
        next_req = referral_search_req(parsed, req)
        result = hop_search!(hop, next_req, referrals.bind)
        Ldap.close!(hop)
        match result {
            Ok({ entries, referrals: more }) => Ok({ entries, referrals: more, req: next_req })
            Err(e) => Err(ReferralFailed({ uri, reason: Ldap.err_to_str(e) }))
        }
    }
}

hop_search! : Ldap, Search, [Anonymous, Simple({ dn : Str, password : Str })] => Try({ entries : List(Entry), referrals : List(Str) }, Ldap.Err)
hop_search! = |hop, req, bind| {
    bound =
        match bind {
            Anonymous => hop
            Simple({ dn, password }) => Ldap.bind!(hop, dn, password) ? |e| e
        }
    { ldap: after, entries, referrals } = Ldap.search_with_referrals!(bound, req) ? |e| e
    _ = send!(after, UnbindRequest, [])
    Ok({ entries, referrals })
}

expect {
    url = { scheme: Ldap, host: "h", port: 389, dn: "", attributes: [], scope: Base, filter: "" }
    !(Ldap.default_referrals.forward_to)(url)
}

apply_ldif_records! : Ldap, List(Ldif.Record) => Try(Ldap, Ldap.Err)
apply_ldif_records! = |ldap, records| {
    match records {
        [] => Ok(ldap)
        [rec, .. as rest] => {
            next = apply_ldif_record!(ldap, rec) ? |e| e
            apply_ldif_records!(next, rest)
        }
    }
}

apply_ldif_record! : Ldap, Ldif.Record => Try(Ldap, Ldap.Err)
apply_ldif_record! = |ldap, rec| {
    match rec {
        Content(_) => Ok(ldap)
        ChangeAdd({ dn, attributes }) => Ldap.add!(ldap, dn, attributes)
        ChangeDelete(dn) => Ldap.delete!(ldap, dn)
        ChangeModify({ dn, changes }) => {
            if List.is_empty(changes) {
                Ok(ldap)
            } else {
                Ldap.modify!(ldap, dn, changes)
            }
        }
        ChangeModrdn({ dn, newrdn, deleteoldrdn, newsuperior }) =>
            Ldap.modify_dn!(ldap, dn, newrdn, deleteoldrdn, newsuperior)
    }
}

## SASL GSS-SPNEGO NTLMv2 with a raw 16-byte NT hash.
bind_ntlm_spnego_bytes! : Ldap, Str, Str, List(U8) => Try(Ldap, Ldap.Err)
bind_ntlm_spnego_bytes! = |ldap, domain, username, nt_hash_bytes|
    close_on_failure!(ldap, bind_ntlm_spnego_bytes_steps!(ldap, domain, username, nt_hash_bytes))

bind_ntlm_spnego_bytes_steps! : Ldap, Str, Str, List(U8) => Try(Ldap, Ldap.Err)
bind_ntlm_spnego_bytes_steps! = |ldap, domain, username, nt_hash_bytes| {
    parts = Ntlm.split_user(domain, username)
    type1 = Spnego.wrap_init(Ntlm.negotiate_message(parts.domain, ""))
    { ldap: mid, op: challenge_op } =
        Ldap.bind_sasl!(ldap, "", "GSS-SPNEGO", Some(type1)) ? |e| e
    match challenge_op {
        BindResponse({
            result_code: SaslBindInProgress,
            server_sasl_creds: Some(challenge_bytes),
            matched_dn: _,
            diagnostic: _,
        }) => {
            ntlm_challenge = Spnego.unwrap_ntlm(challenge_bytes) ? |e| SpnegoErr(e)
            challenge = Ntlm.parse_challenge(ntlm_challenge) ? |e| NtlmErr(e)
            client_challenge = random_bytes!(mid, 8) ? |e| e
            timestamp_bytes =
                match challenge.timestamp {
                    Some(ts) => ts
                    None => {
                        now_ms = (mid.effects.now_unix_ms!)() ? |ClockUnavailable| ClockUnavailable
                        Ntlm.filetime_from_unix_nanos(I64.to_i128(now_ms) * 1_000_000)
                    }
                }
            type3_raw =
                Ntlm.authenticate_message(
                    challenge,
                    parts.domain,
                    parts.username,
                    "",
                    nt_hash_bytes,
                    client_challenge,
                    timestamp_bytes,
                )
            type3 = Spnego.wrap_response(type3_raw)
            { ldap: done, op } =
                Ldap.bind_sasl!(mid, "", "GSS-SPNEGO", Some(type3)) ? |e| e
            match_bind!(done, op)
        }
        BindResponse({
            result_code: SaslBindInProgress,
            server_sasl_creds: None,
            matched_dn: _,
            diagnostic: _,
        }) => Err(NtlmMissingChallenge)
        other => match_bind!(mid, other)
    }
}

## Sicily NTLMv2 bind with a raw 16-byte NT hash.
bind_ntlm_bytes! : Ldap, Str, Str, List(U8) => Try(Ldap, Ldap.Err)
bind_ntlm_bytes! = |ldap, domain, username, nt_hash_bytes|
    close_on_failure!(ldap, bind_ntlm_bytes_steps!(ldap, domain, username, nt_hash_bytes))

bind_ntlm_bytes_steps! : Ldap, Str, Str, List(U8) => Try(Ldap, Ldap.Err)
bind_ntlm_bytes_steps! = |ldap, domain, username, nt_hash_bytes| {
    parts = Ntlm.split_user(domain, username)
    type1 = Ntlm.negotiate_message(parts.domain, "")
    { ldap: mid, op: challenge_op } =
        request_response!(
            ldap,
            BindRequest({ version: 3, dn: "", authentication: Auth.sicily_negotiate(type1) }),
            [],
        ) ? |e| e
    match challenge_op {
        BindResponse({
            result_code: SaslBindInProgress,
            server_sasl_creds: Some(challenge_bytes),
            matched_dn: _,
            diagnostic: _,
        }) => {
            challenge = Ntlm.parse_challenge(challenge_bytes) ? |e| NtlmErr(e)
            client_challenge = random_bytes!(mid, 8) ? |e| e
            timestamp_bytes =
                match challenge.timestamp {
                    Some(ts) => ts
                    None => {
                        now_ms = (mid.effects.now_unix_ms!)() ? |ClockUnavailable| ClockUnavailable
                        Ntlm.filetime_from_unix_nanos(I64.to_i128(now_ms) * 1_000_000)
                    }
                }
            type3 =
                Ntlm.authenticate_message(
                    challenge,
                    parts.domain,
                    parts.username,
                    "",
                    nt_hash_bytes,
                    client_challenge,
                    timestamp_bytes,
                )
            { ldap: done, op } =
                request_response!(
                    mid,
                    BindRequest({ version: 3, dn: "", authentication: Auth.sicily_response(type3) }),
                    [],
                ) ? |e| e
            match_bind!(done, op)
        }
        BindResponse({
            result_code: SaslBindInProgress,
            server_sasl_creds: None,
            matched_dn: _,
            diagnostic: _,
        }) => Err(NtlmMissingChallenge)
        other => match_bind!(mid, other)
    }
}

match_bind! : Ldap, Protocol => Try(Ldap, Ldap.Err)
match_bind! = |ldap, op| {
    match op {
        BindResponse({ result_code: Success, matched_dn: _, diagnostic: _, server_sasl_creds: _ }) => Ok(ldap)
        BindResponse({ result_code: SaslBindInProgress, matched_dn: _, diagnostic: _, server_sasl_creds: _ }) =>
            unexpected!(ldap, op) # multi-step SASL not finished; use bind_sasl! / bind_digest_md5!
        BindResponse({ result_code, matched_dn, diagnostic, server_sasl_creds: _ }) =>
            Err(LdapError({ result_code, matched_dn, diagnostic }))
        other => unexpected!(ldap, other)
    }
}

collect_all_pages! : Ldap, {
    base_dn : Str,
    scope : Protocol.Scope,
    filter : Filter,
    attributes : List(Str),
    page_size : U32,
}, List(U8), List(Entry) => Try({ ldap : Ldap, entries : List(Entry) }, Ldap.Err)
collect_all_pages! = |ldap, req, cookie, acc| {
    { ldap: next, entries, cookie: next_cookie } =
        Ldap.search_page!(
            ldap,
            {
                base_dn: req.base_dn,
                scope: req.scope,
                filter: req.filter,
                attributes: req.attributes,
                page_size: req.page_size,
                cookie,
            },
        ) ? |e| e
    merged = List.concat(acc, entries)
    if List.is_empty(next_cookie) {
        Ok({ ldap: next, entries: merged })
    } else {
        collect_all_pages!(next, req, next_cookie, merged)
    }
}

send! : Ldap, Protocol, List(Control) => Try({ ldap : Ldap, message_id : I64 }, Ldap.Err)
send! = |ldap, op, controls| {
    message_id = ldap.next_id
    bytes = Protocol.encode_message_with_controls(message_id, op, controls)
    (ldap.conn.write!)(bytes) ? |e| fail!(ldap, Io(e))
    Ok({ ldap: { effects: ldap.effects, conn: ldap.conn, next_id: message_id + 1, buffer: ldap.buffer }, message_id })
}

request_response! : Ldap, Protocol, List(Control) => Try({ ldap : Ldap, op : Protocol }, Ldap.Err)
request_response! = |ldap, op, controls| {
    { ldap: ldap2, message_id } = send!(ldap, op, controls) ? |e| e
    { ldap: ldap3, message } = read_message!(ldap2) ? |e| e
    if message.message_id != message_id {
        unexpected!(ldap, message.op)
    } else {
        Ok({ ldap: ldap3, op: message.op })
    }
}

collect_search! : Ldap, I64, List(Entry) => Try({ ldap : Ldap, entries : List(Entry) }, Ldap.Err)
collect_search! = |ldap, message_id, entries| {
    { ldap: ldap2, message } = read_message!(ldap) ? |e| e
    if message.message_id != message_id {
        unexpected!(ldap, message.op)
    } else {
        match message.op {
            SearchResultEntry(row) =>
                collect_search!(ldap2, message_id, List.append(entries, Entry.from_search(row)))
            SearchResultReference(_) =>
                collect_search!(ldap2, message_id, entries)
            SearchResultDone({ result_code: Success, matched_dn: _, diagnostic: _ }) =>
                Ok({ ldap: ldap2, entries })
            SearchResultDone(result) => Err(LdapError(result))
            other => unexpected!(ldap, other)
        }
    }
}

collect_search_page! : Ldap, I64, List(Entry), List(Control) => Try({ ldap : Ldap, entries : List(Entry), cookie : List(U8) }, Ldap.Err)
collect_search_page! = |ldap, message_id, entries, ctrls| {
    { ldap: ldap2, message, controls } = read_message_full!(ldap) ? |e| e
    if message.message_id != message_id {
        unexpected!(ldap, message.op)
    } else {
        match message.op {
            SearchResultEntry(row) =>
                collect_search_page!(
                    ldap2,
                    message_id,
                    List.append(entries, Entry.from_search(row)),
                    ctrls,
                )
            SearchResultReference(_) =>
                collect_search_page!(ldap2, message_id, entries, ctrls)
            SearchResultDone({ result_code: Success, matched_dn: _, diagnostic: _ }) => {
                cookie = extract_page_cookie(List.concat(ctrls, controls))
                Ok({ ldap: ldap2, entries, cookie })
            }
            SearchResultDone(result) => Err(LdapError(result))
            other => unexpected!(ldap, other)
        }
    }
}

extract_page_cookie : List(Control) -> List(U8)
extract_page_cookie = |controls| {
    List.fold(
        controls,
        [],
        |acc, ctrl| {
            if ctrl.oid == Control.paged_results_oid {
                match ctrl.value {
                    Some(bytes) => {
                        match Control.decode_paged_results(bytes) {
                            Ok({ cookie, size: _ }) => cookie
                            Err(_) => acc
                        }
                    }
                    None => acc
                }
            } else {
                acc
            }
        },
    )
}

read_message! : Ldap => Try({ ldap : Ldap, message : { message_id : I64, op : Protocol } }, Ldap.Err)
read_message! = |ldap| {
    { ldap: next, message, controls: _ } = read_message_full!(ldap) ? |e| e
    Ok({ ldap: next, message })
}

read_message_full! : Ldap => Try({ ldap : Ldap, message : { message_id : I64, op : Protocol }, controls : List(Control) }, Ldap.Err)
read_message_full! = |ldap| {
    match try_decode(ldap.buffer) {
        Ok({ message, controls, rest }) =>
            Ok({ ldap: { effects: ldap.effects, conn: ldap.conn, next_id: ldap.next_id, buffer: rest }, message, controls })
        Err(NeedMore) => {
            chunk = (ldap.conn.read!)(65536) ? |e| fail!(ldap, map_read_err(e, ldap.buffer))
            read_message_full!({ effects: ldap.effects, conn: ldap.conn, next_id: ldap.next_id, buffer: List.concat(ldap.buffer, chunk) })
        }
        Err(Decode(err)) => Err(fail!(ldap, Protocol(err)))
    }
}

try_decode : List(U8) -> Try({ message : { message_id : I64, op : Protocol }, controls : List(Control), rest : List(U8) }, [NeedMore, Decode(Protocol.DecodeErr)])
try_decode = |buffer| {
    if List.is_empty(buffer) {
        Err(NeedMore)
    } else {
        match message_length(buffer) {
            Err(NeedMore) => Err(NeedMore)
            Err(Bad) => Err(Decode(BerErr(InvalidLength)))
            Ok(total_len) => {
                if List.len(buffer) < total_len {
                    Err(NeedMore)
                } else {
                    frame = List.sublist(buffer, { start: 0, len: total_len })
                    leftover = List.drop_first(buffer, total_len)
                    match Protocol.decode_message(frame) {
                        Ok(decoded) =>
                            Ok(
                                {
                                    message: { message_id: decoded.message_id, op: decoded.op },
                                    controls: decoded.controls,
                                    rest: leftover,
                                },
                            )
                        Err(err) => Err(Decode(err))
                    }
                }
            }
        }
    }
}

message_length : List(U8) -> Try(U64, [NeedMore, Bad])
message_length = |buffer| {
    match buffer {
        [] => Err(NeedMore)
        [_tag, .. as after_tag] => {
            match after_tag {
                [] => Err(NeedMore)
                [first, .. as rest] => {
                    if U8.bitwise_and(first, 0x80) == 0 {
                        Ok(2 + U8.to_u64(first))
                    } else {
                        count = U8.to_u64(U8.bitwise_and(first, 0x7F))
                        if count == 0 or count > 4 {
                            Err(Bad)
                        } else if List.len(rest) < count {
                            Err(NeedMore)
                        } else {
                            raw = List.sublist(rest, { start: 0, len: count })
                            len =
                                List.fold(
                                    raw,
                                    0,
                                    |acc, b| U64.bitwise_or(U64.shl_wrap(acc, 8), U8.to_u64(b)),
                                )
                            Ok(2 + count + len)
                        }
                    }
                }
            }
        }
    }
}

start_tls_steps! : Ldap => Try(Ldap, Ldap.Err)
start_tls_steps! = |ldap| {
    { ldap: next, op } =
        request_response!(ldap, ExtendedRequest({ name: Ldap.start_tls_oid, value: None }), []) ? |e| e
    match op {
        ExtendedResponse({ result_code: Success, matched_dn: _, diagnostic: _, name: _, value: _ }) => {
            if List.is_empty(next.buffer) {
                conn = (next.conn.start_tls!)() ? |e| StartTls(e)
                Ok({ effects: next.effects, conn, next_id: next.next_id, buffer: [] })
            } else {
                Err(StartTlsTrailingData)
            }
        }
        ExtendedResponse(result) =>
            Err(LdapError({ result_code: result.result_code, matched_dn: result.matched_dn, diagnostic: result.diagnostic }))
        other => unexpected!(ldap, other)
    }
}

## Open a client, over TLS from the first byte when `tls` is set.
open_endpoint! : Net.Effects, Bool, Net.Endpoint => Try(Ldap, Ldap.Err)
open_endpoint! = |effects, tls, endpoint| {
    connect! = if tls { effects.connect_tls! } else { effects.connect! }
    conn = connect!(endpoint) ? |e| Connect(e)
    Ok({ effects, conn, next_id: 1, buffer: [] })
}

## Open a client for an LDAP URL: `ldaps://` over TLS from the first byte.
open_url! : Net.Effects, Url, Ldap.Options => Try(Ldap, Ldap.Err)
open_url! = |effects, url, options| {
    endpoint = {
        host: url.host,
        port: url.port,
        connect_timeout_ms: options.connect_timeout_ms,
        io_timeout_ms: options.io_timeout_ms,
    }
    open_endpoint!(effects, url.scheme == Ldaps, endpoint)
}

## Close the connection and hand back `err`, for a failure after which the
## stream is out of step.
fail! : Ldap, Ldap.Err => Ldap.Err
fail! = |ldap, err| {
    (ldap.conn.close!)()
    err
}

## A reply the client did not expect. The stream is out of step: close.
unexpected! : Ldap, Protocol => Try(a, Ldap.Err)
unexpected! = |ldap, op| Err(fail!(ldap, UnexpectedOp(op)))

## Close the connection if `result` failed with anything but a completed LDAP
## result (see `Ldap.Err`).
close_on_failure! : Ldap, Try(a, Ldap.Err) => Try(a, Ldap.Err)
close_on_failure! = |ldap, result| {
    match result {
        Err(e) if !Ldap.keeps_connection(e) => Err(fail!(ldap, e))
        _ => result
    }
}

expect Ldap.keeps_connection(CompareFalse)
expect Ldap.keeps_connection(LdapError({ result_code: InvalidCredentials, matched_dn: "", diagnostic: "" }))
expect !Ldap.keeps_connection(Io(TimedOut))
expect !Ldap.keeps_connection(TruncatedMessage)
expect !Ldap.keeps_connection(NtlmMissingChallenge)
expect !Ldap.keeps_connection(EntropyUnavailable)
expect {
    detached = Ldap.detach(Ldap.from_connection(
        {
            connect!: |_| Err(Refused),
            connect_tls!: |_| Err(Refused),
            random_bytes!: |_| Err(EntropyUnavailable),
            now_unix_ms!: || Err(ClockUnavailable),
        },
        {
            read!: |_| Err(Closed),
            write!: |_| Err(Closed),
            start_tls!: || Err(Unsupported),
            close!: || {},
            tls: True,
        },
    ))
    detached.tls
}

## A peer that closes between messages is `Io(Closed)`; one that closes part
## way through a message is `TruncatedMessage`.
map_read_err : Net.IoErr, List(U8) -> Ldap.Err
map_read_err = |err, buffered| {
    match err {
        Closed if !List.is_empty(buffered) => TruncatedMessage
        other => Io(other)
    }
}

## Exactly `count` bytes from the platform's entropy source.
random_bytes! : Ldap, U64 => Try(List(U8), Ldap.Err)
random_bytes! = |ldap, count| {
    bytes = (ldap.effects.random_bytes!)(count) ? |EntropyUnavailable| EntropyUnavailable
    if List.len(bytes) == count {
        Ok(bytes)
    } else {
        Err(EntropyUnavailable)
    }
}

expect {
    match map_read_err(Closed, []) {
        Io(Closed) => True
        _ => False
    }
}
expect {
    match map_read_err(Closed, [0x30]) {
        TruncatedMessage => True
        _ => False
    }
}
expect {
    match map_read_err(TimedOut, [0x30]) {
        Io(TimedOut) => True
        _ => False
    }
}

bind_digest_md5_steps! : Ldap, Str, Str, Str => Try(Ldap, Ldap.Err)
bind_digest_md5_steps! = |ldap, username, password, digest_uri| {
    { ldap: mid, op: challenge_op } =
        Ldap.bind_sasl!(ldap, "", "DIGEST-MD5", None) ? |e| e
    match challenge_op {
        BindResponse({
            result_code: SaslBindInProgress,
            server_sasl_creds: Some(challenge_bytes),
            matched_dn: _,
            diagnostic: _,
        }) => {
            challenge_str = Str.from_utf8(challenge_bytes) ? |e| e
            challenge = DigestMd5.parse_challenge(challenge_str) ? |e| DigestMd5Err(e)
            nonce_bytes = random_bytes!(mid, 16) ? |e| e
            cnonce = Md5.to_hex(Md5.hash(List.concat(nonce_bytes, Str.to_utf8(digest_uri))))
            opts = {
                username,
                password,
                digest_uri,
                cnonce,
                nc: "00000001",
                challenge,
            }
            response = DigestMd5.build_response(opts)
            { ldap: after, op } =
                Ldap.bind_sasl!(mid, "", "DIGEST-MD5", Some(Str.to_utf8(response))) ? |e| e
            finish_digest_md5!(after, op, opts)
        }
        BindResponse({ server_sasl_creds: None, result_code: SaslBindInProgress, matched_dn: _, diagnostic: _ }) =>
            Err(DigestMissingServerCreds)
        other => match_bind!(mid, other)
    }
}
