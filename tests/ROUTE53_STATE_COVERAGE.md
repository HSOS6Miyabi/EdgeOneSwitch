# Route 53 interoperability state fixtures (V2)

The frozen RRset HTTP contract is unchanged. The companion fixture responds to the documented [GetHostedZone](https://docs.aws.amazon.com/Route53/latest/APIReference/API_GetHostedZone.html) scoped GET with ID, DNS zone name and public/private configuration. It sets up 100 weighted A RRsets under one owner and an earlier ordinary RRset, so the discovery page of 100 ends inside one name/type without exceeding the [official quota](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/DNSLimitations.html). The AliasTarget fixture has an existing same-zone backing A RRset.

The actual provider adapter should accept a simple exact RRset and perform atomic DELETE+CREATE while preserving old TTL and the AAAA sibling. An absent A alongside existing AAAA should be proved absent (not pick AAAA as A) and created with CREATE alone. Conflicting late changes must remain intact. Ordinary-only update safeguards should not adopt or create over weighted, alias, or multivalue RRsets. Discovery should send all three AWS cursor components, including the identifier with spaces and a literal plus.

`cargo test --locked official_route53_ -- --nocapture` exercises the real provider calls and observed state. No AWS traffic, real credentials, signature interoperability or authoritative DNS propagation.
