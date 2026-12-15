## Hand-written BER for the scripted servers in the loopback tests.
##
## Deliberately independent of the package's encoder: the client's decoder is
## what is under test, so the server's bytes are built from RFC 4511 directly.
LdapWire := [].{

	## One LDAPMessage: `SEQUENCE { messageID, protocolOp }`.
	message : I64, List(U8) -> List(U8)
	message = |id, op| tlv(0x30, List.concat(integer(0x02, id), op))

	## BindResponse with a result code (0 = success, 49 = invalidCredentials).
	bind_response : I64 -> List(U8)
	bind_response = |code| tlv(0x61, ldap_result(code))

	## SearchResultEntry with string attribute values.
	search_entry : Str, List((Str, List(Str))) -> List(U8)
	search_entry = |dn, attrs| {
		encoded =
			List.join(
				List.map(
					attrs,
					|(name, values)| tlv(0x30, List.concat(octets(name), tlv(0x31, List.join(List.map(values, octets))))),
				),
			)
		tlv(0x64, List.concat(octets(dn), tlv(0x30, encoded)))
	}

	search_done : I64 -> List(U8)
	search_done = |code| tlv(0x65, ldap_result(code))

	## SearchResultReference with LDAP URLs.
	search_reference : List(Str) -> List(U8)
	search_reference = |uris| tlv(0x73, List.join(List.map(uris, octets)))

	## ExtendedResponse with a result code and no name or value.
	extended_response : I64 -> List(U8)
	extended_response = |code| tlv(0x78, ldap_result(code))

	## The protocolOp tag of the first message in `bytes`, if one is there.
	request_tag : List(U8) -> [None, Some(U8)]
	request_tag = |bytes| {
		# SEQUENCE header, then INTEGER messageID, then the op's tag.
		match skip_header(bytes) {
			Some(body) => {
				match body {
					[0x02, len, .. as rest] => {
						match List.get(rest, U8.to_u64(len)) {
							Ok(tag) => Some(tag)
							Err(_) => None
						}
					}
					_ => None
				}
			}
			None => None
		}
	}

	## Every messageID in a run of messages, in order.
	request_ids : List(U8) -> List(I64)
	request_ids = |bytes| collect_ids(bytes, [])

	## Every protocolOp tag in a run of messages, in order.
	request_tags : List(U8) -> List(U8)
	request_tags = |bytes| collect_tags(bytes, [])
}

collect_ids : List(U8), List(I64) -> List(I64)
collect_ids = |bytes, acc| {
	match (skip_header(bytes), total_len(bytes)) {
		(Some([0x02, len, .. as rest]), Some(n)) => {
			id = List.fold(List.take_first(rest, U8.to_u64(len)), 0, |v, b| v * 256 + U8.to_i64(b))
			collect_ids(List.drop_first(bytes, n), List.append(acc, id))
		}
		_ => acc
	}
}

collect_tags : List(U8), List(U8) -> List(U8)
collect_tags = |bytes, acc| {
	match (LdapWire.request_tag(bytes), total_len(bytes)) {
		(Some(tag), Some(n)) => collect_tags(List.drop_first(bytes, n), List.append(acc, tag))
		_ => acc
	}
}

## Length of the first TLV (header included), when its length is fully present.
total_len : List(U8) -> [None, Some(U64)]
total_len = |bytes| {
	match bytes {
		[_, first, .. as rest] => {
			if U8.bitwise_and(first, 0x80) == 0 {
				Some(2 + U8.to_u64(first))
			} else {
				count = U8.to_u64(U8.bitwise_and(first, 0x7F))
				len = List.fold(List.take_first(rest, count), 0, |acc, b| acc * 256 + U8.to_u64(b))
				Some(2 + count + len)
			}
		}
		_ => None
	}
}

skip_header : List(U8) -> [None, Some(List(U8))]
skip_header = |bytes| {
	match bytes {
		[0x30, first, .. as rest] => {
			if U8.bitwise_and(first, 0x80) == 0 {
				Some(rest)
			} else {
				Some(List.drop_first(rest, U8.to_u64(U8.bitwise_and(first, 0x7F))))
			}
		}
		_ => None
	}
}

ldap_result : I64 -> List(U8)
ldap_result = |code| List.join([integer(0x0A, code), octets(""), octets("")])

octets : Str -> List(U8)
octets = |s| tlv(0x04, Str.to_utf8(s))

## A small non-negative INTEGER or ENUMERATED.
integer : U8, I64 -> List(U8)
integer = |tag, n| {
	if n < 128 {
		[tag, 1, I64.to_u8_wrap(n)]
	} else if n < 32768 {
		[tag, 2, I64.to_u8_wrap(n // 256), I64.to_u8_wrap(n % 256)]
	} else {
		[tag, 3, I64.to_u8_wrap(n // 65536), I64.to_u8_wrap((n // 256) % 256), I64.to_u8_wrap(n % 256)]
	}
}

tlv : U8, List(U8) -> List(U8)
tlv = |tag, content| {
	n = List.len(content)
	header =
		if n < 128 {
			[tag, U64.to_u8_wrap(n)]
		} else if n < 256 {
			[tag, 0x81, U64.to_u8_wrap(n)]
		} else {
			[tag, 0x82, U64.to_u8_wrap(n // 256), U64.to_u8_wrap(n % 256)]
		}
	List.concat(header, content)
}

expect LdapWire.message(1, LdapWire.bind_response(0)) == [0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]
expect LdapWire.request_ids(List.concat(LdapWire.message(1, LdapWire.bind_response(0)), LdapWire.message(300, LdapWire.search_done(0)))) == [1, 300]
expect LdapWire.request_tag(LdapWire.message(3, LdapWire.search_done(0))) == Some(0x65)
expect LdapWire.request_tags(List.concat(LdapWire.message(1, LdapWire.bind_response(0)), LdapWire.message(2, LdapWire.search_done(0)))) == [0x61, 0x65]
