## A failover list of servers (ldap3 ServerPool-style): try hosts in order from a
## round-robin index. It is not a pool of open connections; each
## `connect_next!` opens a new one.
import Net
import Server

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

    ## Connect to the next server (round-robin), trying each in turn until one
    ## answers. Returns the connection and the pool advanced past that server.
    ## `AllFailed` lists `uri: reason` for every server tried.
    connect_next! : Net.Effects, ServerPool => Try({ conn : Net.Connection, pool : ServerPool, server : Server }, [EmptyPool, AllFailed(List(Str))])
    connect_next! = |effects, pool| {
        if List.is_empty(pool.servers) {
            Err(EmptyPool)
        } else {
            try_from!(effects, pool, 0, [])
        }
    }
}

try_from! : Net.Effects, ServerPool, U64, List(Str) => Try({ conn : Net.Connection, pool : ServerPool, server : Server }, [EmptyPool, AllFailed(List(Str))])
try_from! = |effects, pool, attempt, errors| {
    n = List.len(pool.servers)
    if attempt >= n {
        Err(AllFailed(errors))
    } else {
        idx = (pool.next_index + attempt) % n
        match List.get(pool.servers, idx) {
            Err(_) => Err(EmptyPool)
            Ok(server) => {
                if server.use_ssl {
                    try_from!(effects, pool, attempt + 1, List.append(errors, "${Server.uri(server)}: ssl-not-supported"))
                } else {
                    match (effects.connect!)(Server.endpoint(server)) {
                        Ok(conn) =>
                            Ok(
                                {
                                    conn,
                                    pool: { servers: pool.servers, next_index: (idx + 1) % n },
                                    server,
                                },
                            )
                        Err(e) =>
                            try_from!(
                                effects,
                                pool,
                                attempt + 1,
                                List.append(errors, "${Server.uri(server)}: ${Net.connect_err_to_str(e)}"),
                            )
                    }
                }
            }
        }
    }
}

expect List.len(ServerPool.from_hosts(["a", "b"]).servers) == 2
