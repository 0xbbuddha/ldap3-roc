## LDAP server endpoint description (ldap3 Server / go-ldap Dial style).
import Net
import Url

Server := {
    host : Str,
    port : U16,
    use_ssl : Bool,
    connect_timeout_secs : U64,
    io_timeout_secs : U64,
}.{
    ## ldap://host:389 defaults.
    ldap : Str -> Server
    ldap = |host| {
        {
            host,
            port: 389,
            use_ssl: False,
            connect_timeout_secs: 5,
            io_timeout_secs: 30,
        }
    }

    ## ldaps://host:636 - TLS from the first byte.
    ldaps : Str -> Server
    ldaps = |host| {
        {
            host,
            port: 636,
            use_ssl: True,
            connect_timeout_secs: 5,
            io_timeout_secs: 30,
        }
    }

    ## Build from an LDAP URL (host/port/scheme only).
    from_url : Str -> Try(Server, Url.ParseErr)
    from_url = |raw| {
        u = Url.parse(raw) ? |e| e
        use_ssl =
            match u.scheme {
                Ldaps => True
                Ldap => False
            }
        Ok(
            {
                host: u.host,
                port: u.port,
                use_ssl,
                connect_timeout_secs: 5,
                io_timeout_secs: 30,
            },
        )
    }

    with_port : Server, U16 -> Server
    with_port = |server, port| {
        {
            host: server.host,
            port,
            use_ssl: server.use_ssl,
            connect_timeout_secs: server.connect_timeout_secs,
            io_timeout_secs: server.io_timeout_secs,
        }
    }

    with_timeouts : Server, U64, U64 -> Server
    with_timeouts = |server, connect_secs, io_secs| {
        {
            host: server.host,
            port: server.port,
            use_ssl: server.use_ssl,
            connect_timeout_secs: connect_secs,
            io_timeout_secs: io_secs,
        }
    }

    ## Where `Net.Effects.connect!` should connect, with the timeouts in milliseconds.
    endpoint : Server -> Net.Endpoint
    endpoint = |server| Net.endpoint(server.host, server.port, server.connect_timeout_secs, server.io_timeout_secs)

    uri : Server -> Str
    uri = |server| {
        scheme = if server.use_ssl { "ldaps" } else { "ldap" }
        "${scheme}://${server.host}:${U16.to_str(server.port)}"
    }
}

expect Server.ldap("dc1.example.com").uri() == "ldap://dc1.example.com:389"
expect Server.ldaps("dc1.example.com").uri() == "ldaps://dc1.example.com:636"
expect {
    match Server.from_url("ldap://10.1.10.11:389/") {
        Ok(s) => s.host == "10.1.10.11" and s.port == 389 and s.use_ssl == False
        Err(_) => False
    }
}
expect Server.endpoint(Server.ldap("dc")) == { host: "dc", port: 389, connect_timeout_ms: 5000, io_timeout_ms: 30000 }
