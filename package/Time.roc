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

    ## Parse LDAP GeneralizedTime `YYYYMMDDhhmmssZ` or `YYYYMMDDhhmmss.0Z` to Unix seconds (UTC).
    parse_generalized : Str -> Try(U64, [BadFormat, BadInt])
    parse_generalized = |s| {
        digits = take_digits(s, 14)
        if Str.is_empty(digits) {
            Err(BadFormat)
        } else {
            year = parse_u64_slice(digits, 0, 4) ? |e| e
            month = parse_u64_slice(digits, 4, 2) ? |e| e
            day = parse_u64_slice(digits, 6, 2) ? |e| e
            hour = parse_u64_slice(digits, 8, 2) ? |e| e
            minute = parse_u64_slice(digits, 10, 2) ? |e| e
            second = parse_u64_slice(digits, 12, 2) ? |e| e
            days = days_from_civil(year, month, day) ? |_| BadFormat
            Ok(days * 86400 + hour * 3600 + minute * 60 + second)
        }
    }
}

take_digits : Str, U64 -> Str
take_digits = |s, n| {
    bytes = Str.to_utf8(s)
    var $out = []
    for b in bytes {
        if List.len($out) < n and b >= '0' and b <= '9' {
            $out = List.append($out, b)
        }
    }
    if List.len($out) == n {
        match Str.from_utf8($out) {
            Ok(x) => x
            Err(_) => ""
        }
    } else {
        ""
    }
}

parse_u64_slice : Str, U64, U64 -> Try(U64, [BadInt, BadFormat])
parse_u64_slice = |s, start, len| {
    bytes = Str.to_utf8(s)
    if start + len > List.len(bytes) {
        Err(BadFormat)
    } else {
        match Str.from_utf8(List.sublist(bytes, { start, len })) {
            Ok(part) => {
                match U64.from_str(part) {
                    Ok(v) => Ok(v)
                    Err(_) => Err(BadInt)
                }
            }
            Err(_) => Err(BadFormat)
        }
    }
}

## Days since 1970-01-01 for Gregorian y-m-d (UTC dates >= 1970).
days_from_civil : U64, U64, U64 -> Try(U64, [Bad])
days_from_civil = |y, m, d| {
    if y < 1970 or m < 1 or m > 12 or d < 1 or d > 31 {
        Err(Bad)
    } else {
        # Algorithm works on shifted year so March is month 0.
        y2 = if m <= 2 { y - 1 } else { y }
        era = y2 // 400
        yoe = y2 - era * 400
        mp = if m > 2 { m - 3 } else { m + 9 }
        doy = (153 * mp + 2) // 5 + d - 1
        doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
        # civil epoch day for 1970-01-01 is 719468 in this formulation
        Ok(era * 146097 + doe - 719468)
    }
}

expect Time.filetime_to_unix(Time.unix_to_filetime(0)) == 0
expect Time.filetime_to_unix(116444736000000000) == 0
expect Time.filetime_attr_unix("0") == None
expect Time.account_never_expires("9223372036854775807")
expect {
    Time.filetime_to_unix(Time.unix_to_filetime(1000000000)) == 1000000000
}
expect Time.parse_generalized("20200101000000Z") == Ok(1577836800)
expect Time.parse_generalized("20200101000000.0Z") == Ok(1577836800)
