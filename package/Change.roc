## Modify change builders (ldap3 / go-ldap style).
import Protocol

Change := [Builders].{
    add : Str, List(Str) -> Protocol.Change
    add = |attr, values| {
        { operation: Add, attribute: { type: attr, values: List.map(values, Str.to_utf8) } }
    }

    add_bytes : Str, List(List(U8)) -> Protocol.Change
    add_bytes = |attr, values| {
        { operation: Add, attribute: { type: attr, values } }
    }

    replace : Str, List(Str) -> Protocol.Change
    replace = |attr, values| {
        { operation: Replace, attribute: { type: attr, values: List.map(values, Str.to_utf8) } }
    }

    replace_bytes : Str, List(List(U8)) -> Protocol.Change
    replace_bytes = |attr, values| {
        { operation: Replace, attribute: { type: attr, values } }
    }

    ## Delete specific values; empty list deletes the whole attribute.
    delete : Str, List(Str) -> Protocol.Change
    delete = |attr, values| {
        { operation: Delete, attribute: { type: attr, values: List.map(values, Str.to_utf8) } }
    }

    delete_attr : Str -> Protocol.Change
    delete_attr = |attr| Change.delete(attr, [])
}

expect Change.replace("cn", ["x"]).operation == Replace
expect Change.delete_attr("description").attribute.values == []
