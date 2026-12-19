# Alibaba Cloud public authoritative DNS RPC contract fixture

Snapshot: 2026-12-19. This fixture is based on Alibaba's public product
documentation and does not define or test any signing algorithm.
The real HTTP client is redirected by the test-only hook to 127.0.0.1.
There is no cloud account, SDK call, DNS resolver, or production hostname.

- [DNS product API version and RPC style](https://www.alibabacloud.com/help/en/dns/api-alidns-2015-01-09-overview):
  Alidns, version 2015-01-09. [RPC envelope](https://www.alibabacloud.com/help/en/sdk/product-overview/rpc-mechanism):
  request carries the action and API version. Decode URL/form business fields
  from the HTTP request rather than comparing raw parameter order.
- [DescribeDomainRecords](https://www.alibabacloud.com/help/en/dns/api-alidns-2015-01-09-describedomainrecords):
  DomainName is the hosted root. PageNumber is one-based (default 1).
  PageSize is 1–500 (default 20). RRKeyWord is fuzzy when given with normal
  or ADVANCED search; COMBINATION supports exact matching for supplied
  field filters. Type/TypeKeyWord can select A or AAAA; a lookup that has
  to rule out another record kind or resolution line must not hide it.
  Reply is a top-level object with PageNumber, PageSize, TotalCount,
  RequestId and DomainRecords.Record (array). A record has string RecordId,
  DomainName, RR, Type, Value, Line and Status; TTL is numeric, and Locked
  and LbaStatus are booleans in the documented schema. An earlier
  successful page alone is not proof of complete absence.
- [AddDomainRecord](https://www.alibabacloud.com/help/en/dns/api-alidns-2015-01-09-adddomainrecord):
  DomainName, RR (use @ at zone apex), Type and Value are required.
  For a new ordinary record the fixture expects the documented defaults
  Line=default and TTL=600. Reply has top-level string RecordId and RequestId.
- [UpdateDomainRecord](https://www.alibabacloud.com/help/en/dns/api-alidns-2015-01-09-updatedomainrecord):
  RecordId, RR, Type and Value are required; record ID is a string discovered
  from lookup. TTL and Line are optional with vendor defaults, so an
  update preserving non-default TTL sends the prior TTL; it must not change
  the scope, RR, Type or Line. Reply has top-level string RecordId and RequestId.
- [OpenAPI error envelope](https://www.alibabacloud.com/help/en/openapi/support/how-to-get-requestid):
  an HTTP/RAM permission error has Code, Message and RequestId at the top
  level. It is not a successful empty list.

Application safety assertions are separate from the vendor schema: start with
the designated exact zone/name/type, retain typed A/AAAA separation, do not
touch suspended, locked, special-line or ambiguous records, and do not
create when coverage or permissions are incomplete. When a documented
write succeeds, a fresh exact list must confirm the returned ID/value.
