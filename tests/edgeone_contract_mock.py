#!/usr/bin/env python3
"""Independent EdgeOne HTTP oracle. Sources and limitations: OFFICIAL-CONTRACT.md."""
import argparse
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import re
from threading import Lock
import uuid

ZONE = "zone-docfixture123"
DOMAIN = "front.fixture.example"
BLUE = "origin-6c506535-6a23-4d04-82d8-e22f76322f27"
GREEN = "origin-467bff1a-6192-4d1a-8799-e34ecd81a497"
PRIMARY = "192.0.2.20"
SECONDARY = "2001:db8::20"
GREEN_ORIGIN = "backup-origin.fixture.example"
CASES = ["members", "switch", "direct", "denied", "stale",
         "unreferenced", "shared", "switch_zero"]


class ContractError(Exception):
    def __init__(self, message, code="InvalidParameter"):
        self.message, self.code = message, code


def demand(ok, message, code="InvalidParameter"):
    if not ok:
        raise ContractError(message, code)


def endpoint(value):
    if not isinstance(value, str) or not value:
        return False
    try:
        ipaddress.ip_address(value)
        return "%" not in value
    except ValueError:
        return bool(
            len(value) <= 253 and "." in value and all(re.fullmatch(
                r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                for label in value.rstrip(".").split("."))
        )


def member(addr, weight, ident):
    return {"Type": "IP_DOMAIN", "Record": addr, "RecordId": "record-" + ident,
            "Weight": weight, "Private": False, "PrivateParameters": []}


def reference(name, instance_type="acceleration-domain"):
    return {"InstanceType": instance_type, "InstanceId": "fixture-instance",
            "InstanceName": name, "ZoneId": ZONE, "ZoneName": "fixture.example",
            "AliasZoneName": ""}


def group(gid, label, records, host):
    return {"GroupId": gid, "Name": label, "Type": "HTTP", "Records": records, "HostHeader": host,
            "References": [], "CreateTime": "2026-01-01T00:00:00Z", "UpdateTime": "2026-01-01T00:00:00Z"}


class Cloud:
    def __init__(self, case):
        self.case = case
        self.lock = Lock()
        self.calls = []
        self.writes = 0
        self.errors = []
        self.groups = {
            BLUE: group(BLUE, "blue", [member(PRIMARY, 100, "principal-0001"),
                                      member(SECONDARY, 40 if case == "switch" else 0, "backup-0002")], "source.fixture.example"),
            GREEN: group(GREEN, "green", [member(GREEN_ORIGIN, 100, "green-0001")], "green.fixture.example"),
        }
        current_type, current_target = ("IP_DOMAIN", PRIMARY) if case == "direct" else ("ORIGIN_GROUP", BLUE)
        # The active association also appears in documented OriginGroup.References.
        if current_type == "ORIGIN_GROUP" and case != "unreferenced":
            self.groups[BLUE]["References"].append(reference(DOMAIN))
        if case == "shared":
            self.groups[BLUE]["References"].append(reference("fixture-lb", "load-balancer"))
        self.domain = {
            "ZoneId": ZONE, "DomainName": DOMAIN, "DomainStatus": "online",
            "OriginDetail": {"OriginType": current_type, "Origin": current_target, "BackupOrigin": "",
                             "PrivateParameters": [], "PrivateAccess": "off", "OriginGroupName": "blue" if current_type == "ORIGIN_GROUP" else "",
                             "BackOriginGroupName": ""},
            "Cname": "ingress.fixture.example", "IdentificationStatus": "finished",
            "CreatedOn": "2026-01-01T00:00:00Z", "ModifiedOn": "2026-01-01T00:00:00Z",
            "OriginProtocol": "HTTPS", "HttpOriginPort": 80, "HttpsOriginPort": 443,
            "IPv6Status": "on",
        }

    def snapshot(self):
        return deepcopy(dict(case=self.case, calls=self.calls, writes=self.writes, errors=self.errors,
                             group=self.groups[BLUE], domain=self.domain))

    @staticmethod
    def page(records, body, max_limit):
        offset, limit = body.get("Offset", 0), body.get("Limit", 20)
        demand(type(offset) is int and offset >= 0 and type(limit) is int and 1 <= limit <= max_limit,
               "bad page")
        return records[offset:offset+limit], len(records)

    @staticmethod
    def filters(body, allowed):
        clauses = body.get("Filters", [])
        demand(isinstance(clauses, list), "Filters must be an array")
        result = []
        for clause in clauses:
            demand(isinstance(clause, dict) and not (set(clause) - {"Name","Values","Fuzzy"}),
                   "invalid advanced filter")
            name, values, fuzzy = clause.get("Name"), clause.get("Values"), clause.get("Fuzzy", False)
            demand(name in allowed and isinstance(values,list) and 1 <= len(values) <= 20
                   and all(isinstance(v,str) for v in values) and type(fuzzy) is bool,
                   "invalid advanced filter")
            demand(name != "origin-group-id" or not fuzzy, "group id cannot be fuzzy")
            result.append((name, values, fuzzy))
        return result

    @staticmethod
    def select(records, body, keymap):
        clauses = Cloud.filters(body,keymap)
        mode = body.get("Match","all")
        demand(mode in ("any","all"), "bad matching mode")
        choose = any if mode == "any" and clauses else all
        return [r for r in records if choose(
            any(v.casefold() in keymap[n](r).casefold() if fuzzy
                else keymap[n](r).casefold() == v.casefold() for v in vals)
            for n,vals,fuzzy in clauses)]

    def invoke(self, action, body):
        demand(type(body) is dict, "body must be a JSON object")
        if action == "DescribeAccelerationDomains":
            demand(body.get("ZoneId") == ZONE,"wrong acceleration zone","ResourceNotFound")
            valid = {"ZoneId","Offset","Limit","Filters","Order","Direction","Match"}
            demand(not (set(body)-valid),"unsupported acceleration-list fields")
            rows = self.select([self.domain],body,{
                "domain-name":lambda r:r["DomainName"],"origin-type":lambda r:r["OriginDetail"]["OriginType"],
                "domain-cname":lambda r:r["Cname"],"origin":lambda r:r["OriginDetail"]["Origin"]})
            page,total = self.page(rows, body, 200)
            return {"AccelerationDomains":page,"TotalCount":total}
        if action == "DescribeOriginGroup":
            demand(not (set(body)-{"ZoneId","Offset","Limit","Filters"}),"unsupported group-list fields")
            query=self.filters(body,{"origin-group-id","origin-group-name"})
            # Tencent's parameter prose asks for ZoneId; its published request example omits it when group ID is used.
            demand(body.get("ZoneId")==ZONE or ("ZoneId" not in body and any(f[0]=="origin-group-id" for f in query)),
                   "group scope missing or wrong","ResourceNotFound")
            rows=self.select(list(self.groups.values()),body,{"origin-group-id":lambda r:r["GroupId"],
                              "origin-group-name":lambda r:r["Name"]})
            page,total=self.page(rows,body,1000)
            return {"OriginGroups":page,"TotalCount":total}
        if action == "ModifyOriginGroup":
            demand(body.get("ZoneId") == ZONE and body.get("GroupId") in self.groups,"unknown group","ResourceNotFound")
            demand(not (set(body)-{"ZoneId","GroupId","Name","Type","Records","HostHeader"}),"unsupported group fields")
            old = self.groups[body["GroupId"]]
            demand(body.get("Type",old["Type"]) == old["Type"],"group kind is immutable")
            records=body.get("Records")
            demand(isinstance(records,list) and 1<=len(records)<=20,"expected full replacement record list")
            updated=[]
            for row in records:
                demand(isinstance(row,dict) and not (set(row)-{"Record","Type","RecordId","Weight","Private","PrivateParameters"}),
                       "unsupported origin row fields")
                demand(row.get("Type","IP_DOMAIN").upper()=="IP_DOMAIN" and endpoint(row.get("Record")),
                       "invalid IP_DOMAIN record","InvalidParameter.InvalidOrigin")
                weight=row.get("Weight",100)
                demand(type(weight) is int and 0<=weight<=100,"weight must be an integer 0-100")
                same=next((item for item in old["Records"] if item["Record"]==row["Record"]),None)
                ref=row.get("RecordId",(same or {}).get("RecordId"))
                updated.append({"Record":row["Record"],"RecordId":ref or "record-new-fixture",
                                "Type":"IP_DOMAIN","Weight":weight,"Private":row.get("Private",False),
                                "PrivateParameters":row.get("PrivateParameters",[])})
            demand(any(row["Weight"]>0 for row in updated),"all origin records have zero weight")
            # Product safety envelope: this fixture is a weight-only change to the selected cluster.
            demand(self.case in {"members","denied","stale"} and body["GroupId"]==BLUE,"unexpected group mutation","OperationDenied")
            demand({r["Record"] for r in updated}=={PRIMARY,SECONDARY}
                   and len(updated)==2 and updated[0]["Record"]!=updated[1]["Record"],
                   "weight-only action must keep both origins")
            demand(body.get("Name",old["Name"])==old["Name"] and body.get("HostHeader","")==old["HostHeader"],
                   "weight-only action must not rename or change HostHeader")
            if self.case=="denied":
                raise ContractError("fixture rejects group deployment","OperationDenied.AccelerationDomainStatusNotInOnline")
            self.writes += 1
            if self.case!="stale":
                old["Records"]=updated
            return {}
        if action == "ModifyAccelerationDomain":
            demand((body.get("ZoneId"), body.get("DomainName")) == (ZONE, DOMAIN),"wrong acceleration domain","ResourceNotFound")
            demand(not (set(body)-{"ZoneId","DomainName","OriginInfo","OriginProtocol","HttpOriginPort","HttpsOriginPort","IPv6Status"}),
                   "unknown update field")
            info=body.get("OriginInfo")
            demand(isinstance(info,dict) and isinstance(info.get("OriginType"),str)
                   and not (set(info)-{"OriginType","Origin","BackupOrigin","HostHeader","PrivateAccess","PrivateParameters"}),
                   "invalid OriginInfo")
            typ,target=info["OriginType"].upper(),info.get("Origin")
            if typ=="ORIGIN_GROUP":
                demand("HostHeader" not in info,"group uses its HostHeader, not OriginInfo.HostHeader","InvalidParameter.InvalidOrigin")
                demand(self.case=="switch" and target==GREEN,"unexpected group switch","InvalidParameter.InvalidOrigin")
            else:
                demand(typ=="IP_DOMAIN" and self.case=="direct" and endpoint(target),
                       "unexpected direct origin","InvalidParameter.InvalidOrigin")
            for field in ("OriginProtocol","HttpOriginPort","HttpsOriginPort","IPv6Status"):
                demand(field not in body or body[field]==self.domain[field],"origin update changed "+field)
            self.writes += 1
            detail = self.domain["OriginDetail"]
            if typ == "ORIGIN_GROUP":
                self.groups[detail["Origin"]]["References"] = [
                    item for item in self.groups[detail["Origin"]]["References"]
                    if item["InstanceName"] != DOMAIN
                ]
                self.groups[target]["References"].append(reference(DOMAIN))
                detail["OriginGroupName"] = self.groups[target]["Name"]
            detail.update(OriginType=typ,Origin=target)
            if "HostHeader" in info:
                self.domain["OriginDetail"]["HostHeader"]=info["HostHeader"]
            return {}
        raise ContractError("unknown action","InvalidAction")


class Handler(BaseHTTPRequestHandler):
    server_version = "OfficialEdgeOneFixture"
    def log_message(self, *_): pass

    def _send(self, code, data):
        wire=json.dumps(data,separators=(",",":")).encode()
        self.send_response(code)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(wire)))
        self.end_headers()
        self.wfile.write(wire)

    def do_GET(self):
        if self.path=="/__fixture_state":
            with self.server.cloud.lock:
                return self._send(200,self.server.cloud.snapshot())
        self._send(405,{"error":"fixture requires JSON POST /"})

    def do_POST(self):
        rid=str(uuid.uuid4())
        cloud=self.server.cloud
        action=self.headers.get("X-TC-Action","")
        with cloud.lock:
            cloud.calls.append(action)
            try:
                demand(self.path=="/","wrong path","InvalidAction")
                demand(self.headers.get("X-TC-Version")=="2022-09-01","missing API version","MissingParameter")
                demand(self.headers.get_content_type()=="application/json" and self.headers.get("Authorization")
                       and self.headers.get("X-TC-Timestamp","").isdigit(),"missing common API headers","MissingParameter")
                size=int(self.headers.get("Content-Length","0"))
                demand(0<size<=32768,"invalid body size","InvalidParameter")
                result=cloud.invoke(action,json.loads(self.rfile.read(size)))
                response={"RequestId":rid,**result}
            except ContractError as e:
                cloud.errors.append({"action":action,"code":e.code,"message":e.message})
                response={"RequestId":rid,"Error":{"Code":e.code,"Message":e.message}}
            except (TypeError,ValueError,AttributeError) as e:
                cloud.errors.append({"action":action,"code":"InvalidParameter","message":"malformed input"})
                response={"RequestId":rid,"Error":{"Code":"InvalidParameter","Message":"malformed input"}}
            self._send(200,{"Response":response})


def serve(case):
    server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    server.cloud=Cloud(case)
    print(server.server_port,flush=True)
    server.serve_forever()


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("case",choices=CASES)
    serve(parser.parse_args().case)
