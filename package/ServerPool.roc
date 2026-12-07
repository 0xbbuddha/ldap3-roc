## Simple server pool (ldap3 ServerPool-style) - try hosts in order / round-robin index.
import Server

import pf.Duration
import pf.IOErr
import pf.Tcp

ServerPool := {
    servers : List(Server),
    next_index : U64,
}.{
    from_hosts : List(Str) -> ServerPool
    from_hosts = |hosts| {
        {
            servers: List.map(hosts, Server.ldap),
            next_index: 0,
        }
    }

    from_servers : List(Server) -> ServerPool
    from_servers = |servers| { servers, next_index: 0 }

    ## Apply connect/io timeouts to every server in the pool.
    with_timeouts : ServerPool, U64, U64 -> ServerPool
    with_timeouts = |pool, connect_secs, io_secs| {
        {
            servers: List.map(pool.servers, |s| Server.with_timeouts(s, connect_secs, io_secs)),
            next_index: pool.next_index,
        }
    }

    ## Connect to the next server (round-robin). Returns connection + updated pool.
    connect_next! : ServerPool => Try({ conn : Tcp.Connection, pool : ServerPool, server : Server }, [EmptyPool, Interrupted, TcpErr(IOErr), AllFailed(List(Str))])
    connect_next! = |pool| {
        if List.is_empty(pool.servers) {
            Err(EmptyPool)
        } else {
            try_from!(pool, 0, [])
        }
    }
}

try_from! : ServerPool, U64, List(Str) => Try({ conn : Tcp.Connection, pool : ServerPool, server : Server }, [EmptyPool, Interrupted, TcpErr(IOErr), AllFailed(List(Str))])
try_from! = |pool, attempt, errors| {
    n = List.len(pool.servers)
    if attempt >= n {
        Err(AllFailed(errors))
    } else {
        idx = (pool.next_index + attempt) % n
        match List.get(pool.servers, idx) {
            Err(_) => Err(EmptyPool)
            Ok(server) => {
                if server.use_ssl {
                    try_from!(pool, attempt + 1, List.append(errors, "${Server.uri(server)}:ssl-not-supported"))
                } else {
                    match Tcp.connect!(
                        server.host,
                        server.port,
                        {
                            connect_timeout: Duration.seconds(server.connect_timeout_secs),
                            io_timeout: Duration.seconds(server.io_timeout_secs),
                        },
                    ) {
                        Ok(conn) =>
                            Ok(
                                {
                                    conn,
                                    pool: { servers: pool.servers, next_index: (idx + 1) % n },
                                    server,
                                },
                            )
                        Err(TcpErr(e)) =>
                            try_from!(
                                pool,
                                attempt + 1,
                                List.append(errors, "${Server.uri(server)}:${IOErr.to_str(e)}"),
                            )
                        Err(Interrupted) => Err(Interrupted)
                    }
                }
            }
        }
    }
}

expect List.len(ServerPool.from_hosts(["a", "b"]).servers) == 2
