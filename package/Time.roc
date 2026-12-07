## Windows FILETIME helpers (AD `pwdLastSet`, `accountExpires`, ...).
Time := [Filetime].{
    ## 100-ns intervals between 1601-01-01 and 1970-01-01.
    filetime_epoch_offset : U64
    filetime_epoch_offset = 116444736000000000

    ## Convert Windows FILETIME (U64) to Unix seconds.
    filetime_to_unix : U64 -> U64
    filetime_to_unix = |ft| {
        if ft < Time.filetime_epoch_offset {
            0
        } else {
            (ft - Time.filetime_epoch_offset) // 10000000
        }
    }

    ## Convert Unix seconds to Windows FILETIME.
    unix_to_filetime : U64 -> U64
    unix_to_filetime = |secs| secs * 10000000 + Time.filetime_epoch_offset

    ## Parse an AD integer FILETIME string.
    parse_filetime_str : Str -> Try(U64, [BadInt])
    parse_filetime_str = |s| {
        match U64.from_str(s) {
            Ok(v) => Ok(v)
            Err(_) => Err(BadInt)
        }
    }

    ## `pwdLastSet` / `accountExpires` -> Unix seconds (`None` if 0 / never).
    filetime_attr_unix : Str -> [None, Some(U64)]
    filetime_attr_unix = |s| {
        match Time.parse_filetime_str(s) {
            Ok(0) => None
            Ok(9223372036854775807) => None # 0x7FFFFFFFFFFFFFFF - never
            Ok(ft) => Some(Time.filetime_to_unix(ft))
            Err(_) => None
        }
    }

    ## True if accountExpires means "never expires".
    account_never_expires : Str -> Bool
    account_never_expires = |s| {
        s == "0" or s == "9223372036854775807"
    }
}

expect Time.filetime_to_unix(Time.unix_to_filetime(0)) == 0
expect Time.filetime_to_unix(116444736000000000) == 0
expect Time.filetime_attr_unix("0") == None
expect Time.account_never_expires("9223372036854775807")
expect {
    # unix 1_000_000_000 -> filetime -> unix
    Time.filetime_to_unix(Time.unix_to_filetime(1000000000)) == 1000000000
}
