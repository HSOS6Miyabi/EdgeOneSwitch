#!/usr/bin/env python3
"""V3 state-only wrapper for the frozen EdgeOne v2 HTTP contract."""
import argparse
from http.server import ThreadingHTTPServer

from edgeone_contract_mock import BLUE, PRIMARY, SECONDARY, Cloud, Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("direct", "members"))
    parser.add_argument("initial", choices=("ipv4", "ipv6"))
    parser.add_argument("ingress", choices=("on", "off"))
    args = parser.parse_args()
    cloud = Cloud(args.mode)
    origin = PRIMARY if args.initial == "ipv4" else SECONDARY
    # Tencent's OriginInfo (IPv4/IPv6) and IPv6Status are distinct controls.
    cloud.domain["IPv6Status"] = args.ingress
    if args.mode == "direct":
        cloud.domain["OriginDetail"]["Origin"] = origin
    else:
        for record in cloud.groups[BLUE]["Records"]:
            record["Weight"] = 100 if record["Record"] == origin else 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.cloud = cloud
    print(server.server_port, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
