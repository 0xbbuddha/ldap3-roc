## Search request builder (defaults like ldap3 / go-ldap).
import Filter
import Protocol

Search := {
    base_dn : Str,
    scope : Protocol.Scope,
    deref : Protocol.DerefAliases,
    size_limit : I64,
    time_limit : I64,
    types_only : Bool,
    filter : Filter,
    attributes : List(Str),
}.{
    subtree : Str, Filter, List(Str) -> Search
    subtree = |base_dn, filter, attributes| {
        {
            base_dn,
            scope: WholeSubtree,
            deref: NeverDerefAliases,
            size_limit: 0,
            time_limit: 0,
            types_only: False,
            filter,
            attributes,
        }
    }

    base : Str, Filter, List(Str) -> Search
    base = |base_dn, filter, attributes| {
        {
            base_dn,
            scope: BaseObject,
            deref: NeverDerefAliases,
            size_limit: 0,
            time_limit: 0,
            types_only: False,
            filter,
            attributes,
        }
    }

    level : Str, Filter, List(Str) -> Search
    level = |base_dn, filter, attributes| {
        {
            base_dn,
            scope: SingleLevel,
            deref: NeverDerefAliases,
            size_limit: 0,
            time_limit: 0,
            types_only: False,
            filter,
            attributes,
        }
    }

    with_size_limit : Search, I64 -> Search
    with_size_limit = |req, size_limit| {
        {
            base_dn: req.base_dn,
            scope: req.scope,
            deref: req.deref,
            size_limit,
            time_limit: req.time_limit,
            types_only: req.types_only,
            filter: req.filter,
            attributes: req.attributes,
        }
    }

    with_time_limit : Search, I64 -> Search
    with_time_limit = |req, time_limit| {
        {
            base_dn: req.base_dn,
            scope: req.scope,
            deref: req.deref,
            size_limit: req.size_limit,
            time_limit,
            types_only: req.types_only,
            filter: req.filter,
            attributes: req.attributes,
        }
    }

    with_attrs : Search, List(Str) -> Search
    with_attrs = |req, attributes| {
        {
            base_dn: req.base_dn,
            scope: req.scope,
            deref: req.deref,
            size_limit: req.size_limit,
            time_limit: req.time_limit,
            types_only: req.types_only,
            filter: req.filter,
            attributes,
        }
    }

    with_deref : Search, Protocol.DerefAliases -> Search
    with_deref = |req, deref| {
        {
            base_dn: req.base_dn,
            scope: req.scope,
            deref,
            size_limit: req.size_limit,
            time_limit: req.time_limit,
            types_only: req.types_only,
            filter: req.filter,
            attributes: req.attributes,
        }
    }

    with_types_only : Search, Bool -> Search
    with_types_only = |req, flag| {
        {
            base_dn: req.base_dn,
            scope: req.scope,
            deref: req.deref,
            size_limit: req.size_limit,
            time_limit: req.time_limit,
            types_only: flag,
            filter: req.filter,
            attributes: req.attributes,
        }
    }

    ## Convenience: search for a single DN (base scope + present objectClass).
    of_dn : Str, List(Str) -> Search
    of_dn = |dn, attributes| Search.base(dn, Filter.present("objectClass"), attributes)
}

expect Search.subtree("DC=x", Filter.present("objectClass"), ["cn"]).scope == WholeSubtree
expect Search.base("", Filter.present("objectClass"), []).scope == BaseObject
