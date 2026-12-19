#!/usr/bin/env python3
"""AWS GetHostedZone and valid bounded fixture states; RRset oracle unchanged."""
import argparse
from http.server import ThreadingHTTPServer
from urllib.parse import urlsplit
import xml.etree.ElementTree as E

from route53_contract_mock import CASES, ROOT, ZONE, Handler, Zone, identity, rec, x


class HostedZoneHandler(Handler):
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != ROOT.rsplit("/", 1)[0] or url.query:
            return super().do_GET()
        with self.server.zone.lock:
            self.server.zone.logs.append({"method":"GET","path":url.path})
            hosted = x("HostedZone",x("Id",f"/hostedzone/{ZONE}"),x("Name","fixture.example."),
                       x("CallerReference","fixture-reference"),x("Config",x("PrivateZone","false")),
                       x("ResourceRecordSetCount",str(len(self.server.zone.rows))))
            delegation = x("DelegationSet",x("NameServers",*(x("NameServer",f"ns{i}.fixture.invalid") for i in range(1,5))))
            reply = x("GetHostedZoneResponse",hosted,delegation)
            self.send(200,E.tostring(reply,encoding="utf-8",xml_declaration=True),"text/xml")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=CASES)
    args = parser.parse_args()
    zone = Zone(args.case)
    if args.case == "weighted":
        # AWS allows up to 100 weighted RRsets under one name/type. Insert a
        # lexicographic predecessor so a full page of 100 ends within the group.
        zone.rows = {k:v for k,v in zone.rows.items() if v["ident"] is None or int(v["ident"].split()[-1]) < 100}
        predecessor = rec(host="aa-before.fixture.example.",values=("198.51.100.19",))
        zone.rows[identity(predecessor)] = predecessor
    if args.case == "alias":
        backing = rec(host="upstream.fixture.example.",values=("198.51.100.29",))
        zone.rows[identity(backing)] = backing
    server = ThreadingHTTPServer(("127.0.0.1",0),HostedZoneHandler)
    server.zone = zone
    print(server.server_port,flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
