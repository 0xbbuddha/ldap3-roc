## Search request builder (go-ldap SearchRequest / ldap3 style).
import Control
import Entry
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
    controls : List(Control),
}.{
    ## go-ldap SearchResult shape.
    Result : {
        entries : List(Entry),
        referrals : List(Str),
        controls : List(Control),
    }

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
            controls: [],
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
            controls: [],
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
            controls: [],
        }
    }

    ## Like go-ldap `NewSearchRequest`.
    new : {
        base_dn : Str,
        scope : Protocol.Scope,
        deref : Protocol.DerefAliases,
        size_limit : I64,
        time_limit : I64,
        types_only : Bool,
        filter : Filter,
        attributes : List(Str),
        controls : List(Control),
    } -> Search
    new = |req| {
        base_dn: req.base_dn,
        scope: req.scope,
        deref: req.deref,
        size_limit: req.size_limit,
        time_limit: req.time_limit,
        types_only: req.types_only,
        filter: req.filter,
        attributes: req.attributes,
        controls: req.controls,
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
            controls: req.controls,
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
            controls: req.controls,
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
            controls: req.controls,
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
            controls: req.controls,
        }
    }

    with_types_only : Search, Bool -> Search
    with_types_only = |req, types_only| {
        {
            base_dn: req.base_dn,
            scope: req.scope,
            deref: req.deref,
            size_limit: req.size_limit,
            time_limit: req.time_limit,
            types_only,
            filter: req.filter,
            attributes: req.attributes,
            controls: req.controls,
        }
    }

    with_controls : Search, List(Control) -> Search
    with_controls = |req, controls| {
        {
            base_dn: req.base_dn,
            scope: req.scope,
            deref: req.deref,
            size_limit: req.size_limit,
            time_limit: req.time_limit,
            types_only: req.types_only,
            filter: req.filter,
            attributes: req.attributes,
            controls,
        }
    }

    with_filter : Search, Filter -> Search
    with_filter = |req, filter| {
        {
            base_dn: req.base_dn,
            scope: req.scope,
            deref: req.deref,
            size_limit: req.size_limit,
            time_limit: req.time_limit,
            types_only: req.types_only,
            filter,
            attributes: req.attributes,
            controls: req.controls,
        }
    }

    of_dn : Str, List(Str) -> Search
    of_dn = |dn, attributes| Search.base(dn, Filter.present("objectClass"), attributes)

    default_size_limit : I64
    default_size_limit = 1000

    default_time_limit : I64
    default_time_limit = 30

    subtree_capped : Str, Filter, List(Str) -> Search
    subtree_capped = |base_dn, filter, attributes|
        Search.subtree(base_dn, filter, attributes)
            .with_size_limit(Search.default_size_limit)
            .with_time_limit(Search.default_time_limit)

    level_capped : Str, Filter, List(Str) -> Search
    level_capped = |base_dn, filter, attributes|
        Search.level(base_dn, filter, attributes)
            .with_size_limit(Search.default_size_limit)
            .with_time_limit(Search.default_time_limit)
}

expect Search.subtree("DC=x", Filter.present("objectClass"), ["cn"]).scope == WholeSubtree
expect Search.base("", Filter.present("objectClass"), []).scope == BaseObject
expect Search.subtree_capped("DC=x", Filter.present("objectClass"), []).size_limit == 1000
expect List.is_empty(Search.subtree("DC=x", Filter.present("objectClass"), []).controls)
