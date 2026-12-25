"""SNMP v2c / v3 client (pysnmp) for router & switch monitoring.

Only numeric OIDs from standard MIBs are used (SNMPv2-MIB, IF-MIB, BRIDGE-MIB,
Q-BRIDGE-MIB, LLDP-MIB, CISCO-CDP-MIB, ENTITY-MIB), so no MIB compilation is needed.
Credentials are decrypted only in memory right before a request and never logged.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
from dataclasses import dataclass

from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    Udp6TransportTarget,
    UdpTransportTarget,
    UsmUserData,
    bulk_walk_cmd,
    get_cmd,
    usmAesCfb128Protocol,
    usmAesCfb192Protocol,
    usmAesCfb256Protocol,
    usmDESPrivProtocol,
    usmHMAC128SHA224AuthProtocol,
    usmHMAC192SHA256AuthProtocol,
    usmHMAC256SHA384AuthProtocol,
    usmHMAC384SHA512AuthProtocol,
    usmHMACMD5AuthProtocol,
    usmHMACSHAAuthProtocol,
    usmNoAuthProtocol,
    usmNoPrivProtocol,
)

from ..models import SNMPCredential
from ..security import decrypt_secret

log = logging.getLogger("nextrace.snmp")

AUTH_PROTOCOLS = {
    "MD5": usmHMACMD5AuthProtocol, "SHA": usmHMACSHAAuthProtocol, "SHA224": usmHMAC128SHA224AuthProtocol,
    "SHA256": usmHMAC192SHA256AuthProtocol, "SHA384": usmHMAC256SHA384AuthProtocol, "SHA512": usmHMAC384SHA512AuthProtocol,
}
PRIV_PROTOCOLS = {"DES": usmDESPrivProtocol, "AES": usmAesCfb128Protocol, "AES128": usmAesCfb128Protocol,
                  "AES192": usmAesCfb192Protocol, "AES256": usmAesCfb256Protocol}

SYS = {
    "descr": "1.3.6.1.2.1.1.1.0", "object_id": "1.3.6.1.2.1.1.2.0", "uptime": "1.3.6.1.2.1.1.3.0",
    "contact": "1.3.6.1.2.1.1.4.0", "name": "1.3.6.1.2.1.1.5.0", "location": "1.3.6.1.2.1.1.6.0",
    "services": "1.3.6.1.2.1.1.7.0",
}
IF_COLUMNS = {
    "index": "1.3.6.1.2.1.2.2.1.1", "descr": "1.3.6.1.2.1.2.2.1.2", "type": "1.3.6.1.2.1.2.2.1.3",
    "mtu": "1.3.6.1.2.1.2.2.1.4", "speed": "1.3.6.1.2.1.2.2.1.5", "mac": "1.3.6.1.2.1.2.2.1.6",
    "admin": "1.3.6.1.2.1.2.2.1.7", "oper": "1.3.6.1.2.1.2.2.1.8", "in_octets": "1.3.6.1.2.1.2.2.1.10",
    "in_discards": "1.3.6.1.2.1.2.2.1.13", "in_errors": "1.3.6.1.2.1.2.2.1.14",
    "out_octets": "1.3.6.1.2.1.2.2.1.16", "out_discards": "1.3.6.1.2.1.2.2.1.19", "out_errors": "1.3.6.1.2.1.2.2.1.20",
    "name": "1.3.6.1.2.1.31.1.1.1.1", "hc_in_octets": "1.3.6.1.2.1.31.1.1.1.6", "hc_out_octets": "1.3.6.1.2.1.31.1.1.1.10",
    "high_speed": "1.3.6.1.2.1.31.1.1.1.15", "alias": "1.3.6.1.2.1.31.1.1.1.18",
}
IF_STATUS = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown"}
IF_TYPES = {6: "ethernet", 24: "loopback", 53: "virtual", 131: "tunnel", 135: "l2vlan", 136: "l3vlan", 161: "lag",
            71: "wireless", 23: "ppp", 1: "other", 117: "gigabitEthernet", 209: "bridge"}
ENTERPRISES = {
    9: "Cisco", 2636: "Juniper", 14988: "MikroTik", 41112: "Ubiquiti", 10002: "Ubiquiti", 11: "HP", 25506: "HPE/H3C",
    47196: "HPE Aruba", 14823: "Aruba", 2011: "Huawei", 12356: "Fortinet", 25461: "Palo Alto", 8072: "Net-SNMP",
    6876: "VMware", 674: "Dell", 6027: "Dell/Force10", 1916: "Extreme", 4526: "Netgear", 11863: "TP-Link",
    171: "D-Link", 6574: "Synology", 24681: "QNAP", 30065: "Arista", 3375: "F5", 207: "Allied Telesis",
    1991: "Brocade/Foundry", 311: "Microsoft", 12325: "pfSense/FreeBSD", 2620: "Check Point", 3076: "Cisco (Altiga)",
    5624: "Enterasys", 89: "RAD", 890: "Zyxel", 13191: "OneAccess", 1588: "Brocade", 3955: "Linksys", 4115: "Teltonika",
    26543: "IBM", 2: "IBM", 8741: "SonicWall", 21296: "Infoblox", 6486: "Alcatel-Lucent", 637: "Nokia",
    17713: "Cambium", 4329: "Siemens", 10418: "Avocent", 318: "APC", 534: "Eaton", 9303: "Ubiquiti (legacy)",
}
LLDP_REM_CHASSIS = "1.0.8802.1.1.2.1.4.1.1.5"
LLDP_REM_PORTID = "1.0.8802.1.1.2.1.4.1.1.7"
LLDP_REM_PORTDESC = "1.0.8802.1.1.2.1.4.1.1.8"
LLDP_REM_SYSNAME = "1.0.8802.1.1.2.1.4.1.1.9"
LLDP_REM_SYSDESC = "1.0.8802.1.1.2.1.4.1.1.10"
LLDP_REM_MANADDR = "1.0.8802.1.1.2.1.4.2.1.3"
LLDP_LOC_PORTID = "1.0.8802.1.1.2.1.3.7.1.3"
LLDP_LOC_PORTDESC = "1.0.8802.1.1.2.1.3.7.1.4"
CDP_ADDR = "1.3.6.1.4.1.9.9.23.1.2.1.1.4"
CDP_DEVID = "1.3.6.1.4.1.9.9.23.1.2.1.1.6"
CDP_PORT = "1.3.6.1.4.1.9.9.23.1.2.1.1.7"
CDP_PLATFORM = "1.3.6.1.4.1.9.9.23.1.2.1.1.8"
DOT1D_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
DOT1D_FDB_STATUS = "1.3.6.1.2.1.17.4.3.1.3"
DOT1Q_FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"
DOT1Q_FDB_STATUS = "1.3.6.1.2.1.17.7.1.2.2.1.3"
DOT1D_BASEPORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
ENT_MODEL = "1.3.6.1.2.1.47.1.1.1.1.13"
ENT_MFG = "1.3.6.1.2.1.47.1.1.1.1.12"
ENT_SERIAL = "1.3.6.1.2.1.47.1.1.1.1.11"
FDB_STATUS = {1: "other", 2: "invalid", 3: "learned", 4: "self", 5: "mgmt"}

_engine: SnmpEngine | None = None


def engine() -> SnmpEngine:
    global _engine
    if _engine is None:
        _engine = SnmpEngine()
    return _engine


class SNMPError(Exception):
    pass


@dataclass
class SNMPAuth:
    version: str
    community: str | None = None
    username: str | None = None
    auth_protocol: str | None = None
    auth_key: str | None = None
    priv_protocol: str | None = None
    priv_key: str | None = None
    port: int = 161
    timeout_s: float = 2.0
    retries: int = 1

    @classmethod
    def from_credential(cls, c: SNMPCredential) -> "SNMPAuth":
        return cls(
            version=c.version, community=decrypt_secret(c.community_enc), username=c.username,
            auth_protocol=c.auth_protocol, auth_key=decrypt_secret(c.auth_key_enc),
            priv_protocol=c.priv_protocol, priv_key=decrypt_secret(c.priv_key_enc),
            port=c.port, timeout_s=c.timeout_s, retries=c.retries,
        )

    def auth_data(self):
        if self.version == "2c":
            return CommunityData(self.community or "", mpModel=1)
        if self.version == "1":
            return CommunityData(self.community or "", mpModel=0)
        auth_proto = AUTH_PROTOCOLS.get((self.auth_protocol or "").upper(), usmNoAuthProtocol) if self.auth_key else usmNoAuthProtocol
        priv_proto = PRIV_PROTOCOLS.get((self.priv_protocol or "").upper(), usmNoPrivProtocol) if self.priv_key else usmNoPrivProtocol
        return UsmUserData(
            self.username or "",
            authKey=self.auth_key if auth_proto is not usmNoAuthProtocol else None,
            privKey=self.priv_key if priv_proto is not usmNoPrivProtocol else None,
            authProtocol=auth_proto, privProtocol=priv_proto,
        )

    def __repr__(self) -> str:  # never leak secrets via logs / tracebacks
        return f"SNMPAuth(version={self.version!r}, username={self.username!r}, port={self.port})"


async def _target(host: str, auth: SNMPAuth):
    if ipaddress.ip_address(host).version == 6:
        return await Udp6TransportTarget.create((host, auth.port), timeout=auth.timeout_s, retries=auth.retries)
    return await UdpTransportTarget.create((host, auth.port), timeout=auth.timeout_s, retries=auth.retries)


def _val(v):
    """Convert a pysnmp value to a plain Python value."""
    cls = v.__class__.__name__
    if cls in ("NoSuchObject", "NoSuchInstance", "EndOfMibView", "Null"):
        return None
    if cls in ("Integer", "Integer32", "Counter32", "Counter64", "Gauge32", "Unsigned32", "TimeTicks"):
        return int(v)
    if cls == "ObjectIdentifier":
        return ".".join(str(x) for x in tuple(v))
    if cls == "IpAddress":
        return ".".join(str(b) for b in v.asOctets())
    if cls == "OctetString":
        raw = v.asOctets()
        try:
            s = raw.decode("utf-8")
            if s.isprintable() or all(c.isprintable() or c in "\r\n\t" for c in s):
                return s.strip("\x00")
        except UnicodeDecodeError:
            pass
        return raw
    return v.prettyPrint()


async def get(host: str, auth: SNMPAuth, oids: list[str]) -> dict[str, object]:
    target = await _target(host, auth)
    err_ind, err_stat, err_idx, binds = await get_cmd(
        engine(), auth.auth_data(), target, ContextData(), *[ObjectType(ObjectIdentity(o)) for o in oids]
    )
    if err_ind:
        raise SNMPError(str(err_ind))
    if err_stat:
        raise SNMPError(f"{err_stat.prettyPrint()} at {err_idx}")
    return {str(name): _val(val) for name, val in binds}


async def walk(host: str, auth: SNMPAuth, oid: str, max_rows: int = 5000) -> dict[str, object]:
    """Walk a subtree; returns {index_suffix: value}."""
    target = await _target(host, auth)
    out: dict[str, object] = {}
    prefix = oid + "."
    use_bulk = auth.version != "1"
    gen = bulk_walk_cmd(
        engine(), auth.auth_data(), target, ContextData(), 0, 25, ObjectType(ObjectIdentity(oid)), lexicographicMode=False
    ) if use_bulk else None
    async for err_ind, err_stat, err_idx, binds in gen:  # type: ignore[union-attr]
        if err_ind:
            raise SNMPError(str(err_ind))
        if err_stat:
            raise SNMPError(f"{err_stat.prettyPrint()}")
        for name, val in binds:
            n = str(name)
            if not n.startswith(prefix):
                return out
            out[n[len(prefix):]] = _val(val)
            if len(out) >= max_rows:
                return out
    return out


def _mac(v) -> str | None:
    if isinstance(v, (bytes, bytearray)) and len(v) == 6:
        return ":".join(f"{b:02x}" for b in v)
    if isinstance(v, str) and len(v) == 6:
        return ":".join(f"{ord(c):02x}" for c in v)
    return None


def _str(v) -> str | None:
    if v is None:
        return None
    if isinstance(v, (bytes, bytearray)):
        m = _mac(v)
        return m or v.hex()
    return str(v)


def vendor_from_oid(oid: str | None) -> str | None:
    if not oid or not oid.startswith("1.3.6.1.4.1."):
        return None
    try:
        return ENTERPRISES.get(int(oid.split(".")[6]))
    except (IndexError, ValueError):
        return None


def classify_from_sys(descr: str | None, services: int | None) -> tuple[str | None, str | None]:
    d = (descr or "").lower()
    rules = [
        (("routeros", "router", "ios xr", "junos", "vyos", "edgeos", "pfsense", "opnsense"), "router"),
        (("fortigate", "fortios", "pan-os", "asa ", "sonicwall", "firewall"), "firewall"),
        (("switch", "procurve", "catalyst", "nexus", "nx-os", "extremexos", "comware", "edgeswitch", "cumulus"), "switch"),
        (("access point", "unifi ap", "aironet", "airos", " ap ", "wireless"), "access_point"),
        (("printer", "laserjet", "officejet", "jetdirect", "brother", "kyocera", "ricoh", "xerox", "lexmark", "epson"), "printer"),
        (("synology", "diskstation", "qnap", "truenas", "freenas", "readynas", "netapp"), "nas"),
        (("windows", "linux", "freebsd", "esxi", "vmware"), "server"),
    ]
    for needles, t in rules:
        if any(n in d for n in needles):
            return t, f"SNMP sysDescr matches '{t}' keyword"
    if services is not None:
        if services & 0x04:
            return "router", "SNMP sysServices advertises layer-3 forwarding"
        if services & 0x02:
            return "switch", "SNMP sysServices advertises layer-2 bridging"
    return None, None


async def system_info(host: str, auth: SNMPAuth) -> dict:
    vals = await get(host, auth, list(SYS.values()))
    inv = {v: k for k, v in SYS.items()}
    out = {inv[k]: (_str(v) if not isinstance(v, int) else v) for k, v in vals.items() if k in inv}
    out["vendor"] = vendor_from_oid(out.get("object_id"))
    if isinstance(out.get("uptime"), int):
        out["uptime_s"] = out["uptime"] / 100
    # ENTITY-MIB model/serial (optional)
    try:
        models = await asyncio.wait_for(walk(host, auth, ENT_MODEL, max_rows=50), auth.timeout_s * 4)
        out["model"] = next((str(v) for v in models.values() if v), None)
        serials = await asyncio.wait_for(walk(host, auth, ENT_SERIAL, max_rows=50), auth.timeout_s * 4)
        out["serial"] = next((str(v) for v in serials.values() if v), None)
        if not out.get("vendor"):
            mfg = await asyncio.wait_for(walk(host, auth, ENT_MFG, max_rows=50), auth.timeout_s * 4)
            out["vendor"] = next((str(v) for v in mfg.values() if v), None)
    except (SNMPError, asyncio.TimeoutError):
        pass
    t, reason = classify_from_sys(out.get("descr"), out.get("services"))
    out["device_type"] = t
    out["type_reason"] = reason
    return out


async def interfaces(host: str, auth: SNMPAuth) -> list[dict]:
    cols: dict[str, dict[str, object]] = {}
    for key, oid in IF_COLUMNS.items():
        try:
            cols[key] = await walk(host, auth, oid)
        except SNMPError:
            if key in ("index", "descr"):
                raise
            cols[key] = {}
    out = []
    for idx, _ in cols.get("index", {}).items():
        def c(k):
            return cols.get(k, {}).get(idx)
        high = c("high_speed")
        speed = int(high) * 1_000_000 if isinstance(high, int) and high > 0 else (c("speed") if isinstance(c("speed"), int) else None)
        if not speed:
            speed = None
        hc_in, hc_out = c("hc_in_octets"), c("hc_out_octets")
        out.append(
            {
                "if_index": int(idx),
                "name": _str(c("name")) or _str(c("descr")) or f"if{idx}",
                "description": _str(c("descr")),
                "alias": _str(c("alias")) or None,
                "type": IF_TYPES.get(c("type"), str(c("type")) if c("type") is not None else None),
                "mtu": c("mtu"),
                "speed_bps": speed,
                "mac": _mac(c("mac")),
                "admin_status": IF_STATUS.get(c("admin")),
                "oper_status": IF_STATUS.get(c("oper")),
                "counters": {
                    "rx_bytes": hc_in if isinstance(hc_in, int) else c("in_octets"),
                    "tx_bytes": hc_out if isinstance(hc_out, int) else c("out_octets"),
                    "bits": 64 if isinstance(hc_in, int) else 32,
                    "rx_errors": c("in_errors"), "tx_errors": c("out_errors"),
                    "rx_drops": c("in_discards"), "tx_drops": c("out_discards"),
                },
            }
        )
    return out


def _mac_from_index(parts: list[str]) -> str | None:
    if len(parts) < 6:
        return None
    try:
        return ":".join(f"{int(p):02x}" for p in parts[-6:])
    except ValueError:
        return None


async def mac_table(host: str, auth: SNMPAuth, if_names: dict[int, str]) -> list[dict]:
    try:
        base_port = await walk(host, auth, DOT1D_BASEPORT_IFINDEX)
    except SNMPError:
        base_port = {}
    port_to_if = {int(k): v for k, v in base_port.items() if isinstance(v, int)}
    entries = []
    try:
        q_ports = await walk(host, auth, DOT1Q_FDB_PORT, max_rows=20000)
        q_status = await walk(host, auth, DOT1Q_FDB_STATUS, max_rows=20000)
    except SNMPError:
        q_ports, q_status = {}, {}
    if q_ports:
        for idx, port in q_ports.items():
            parts = idx.split(".")
            mac = _mac_from_index(parts)
            ifi = port_to_if.get(port) if isinstance(port, int) else None
            entries.append({"mac": mac, "vlan": int(parts[0]) if parts[0].isdigit() else None, "bridge_port": port,
                            "if_index": ifi, "if_name": if_names.get(ifi) if ifi else None,
                            "status": FDB_STATUS.get(q_status.get(idx))})
    else:
        try:
            d_ports = await walk(host, auth, DOT1D_FDB_PORT, max_rows=20000)
            d_status = await walk(host, auth, DOT1D_FDB_STATUS, max_rows=20000)
        except SNMPError:
            d_ports, d_status = {}, {}
        for idx, port in d_ports.items():
            mac = _mac_from_index(idx.split("."))
            ifi = port_to_if.get(port) if isinstance(port, int) else None
            entries.append({"mac": mac, "vlan": None, "bridge_port": port, "if_index": ifi,
                            "if_name": if_names.get(ifi) if ifi else None, "status": FDB_STATUS.get(d_status.get(idx))})
    return [e for e in entries if e["mac"]]


async def lldp_neighbors(host: str, auth: SNMPAuth) -> list[dict]:
    try:
        names = await walk(host, auth, LLDP_REM_SYSNAME)
    except SNMPError:
        return []
    if not names:
        return []
    ports = await walk(host, auth, LLDP_REM_PORTID)
    pdesc = await walk(host, auth, LLDP_REM_PORTDESC)
    chassis = await walk(host, auth, LLDP_REM_CHASSIS)
    sysdesc = await walk(host, auth, LLDP_REM_SYSDESC)
    loc_ports = await walk(host, auth, LLDP_LOC_PORTDESC)
    loc_ids = await walk(host, auth, LLDP_LOC_PORTID)
    try:
        manaddr = await walk(host, auth, LLDP_REM_MANADDR)
    except SNMPError:
        manaddr = {}
    addr_by_key: dict[str, str] = {}
    for idx in manaddr:
        p = idx.split(".")
        # timeMark.localPort.remIndex.addrSubtype.addrLen.addr...
        if len(p) >= 9 and p[3] == "1" and p[4] == "4":
            addr_by_key[".".join(p[:3])] = ".".join(p[5:9])
    out = []
    for idx, name in names.items():
        p = idx.split(".")
        local = p[1] if len(p) >= 3 else None
        out.append({
            "protocol": "lldp",
            "local_port": _str(loc_ports.get(local)) or _str(loc_ids.get(local)) or local,
            "remote_name": _str(name),
            "remote_port": _str(pdesc.get(idx)) or _str(ports.get(idx)),
            "remote_chassis": _str(chassis.get(idx)),
            "remote_platform": (_str(sysdesc.get(idx)) or "")[:255] or None,
            "remote_address": addr_by_key.get(idx),
        })
    return out


async def cdp_neighbors(host: str, auth: SNMPAuth, if_names: dict[int, str]) -> list[dict]:
    try:
        devids = await walk(host, auth, CDP_DEVID)
    except SNMPError:
        return []
    if not devids:
        return []
    ports = await walk(host, auth, CDP_PORT)
    plats = await walk(host, auth, CDP_PLATFORM)
    addrs = await walk(host, auth, CDP_ADDR)
    out = []
    for idx, dev in devids.items():
        ifidx = int(idx.split(".")[0])
        a = addrs.get(idx)
        addr = ".".join(str(b) for b in a) if isinstance(a, (bytes, bytearray)) and len(a) == 4 else None
        out.append({
            "protocol": "cdp", "local_port": if_names.get(ifidx, str(ifidx)), "remote_name": _str(dev),
            "remote_port": _str(ports.get(idx)), "remote_platform": _str(plats.get(idx)), "remote_address": addr,
            "remote_chassis": None,
        })
    return out


async def probe(host: str, auth: SNMPAuth, include_interfaces: bool = True) -> dict:
    """Used by the SNMP Probe diagnostic tool."""
    info = await system_info(host, auth)
    result = {"system": info, "interfaces": []}
    if include_interfaces:
        ifs = await interfaces(host, auth)
        result["interfaces"] = [{k: v for k, v in i.items() if k != "counters"} | {"counters": i["counters"]} for i in ifs]
    return result


# --------------------------------------------------------------------------- resources, VLANs, addresses
HR_PROC_LOAD = "1.3.6.1.2.1.25.3.3.1.2"
HR_STORAGE_TYPE = "1.3.6.1.2.1.25.2.3.1.2"
HR_STORAGE_UNITS = "1.3.6.1.2.1.25.2.3.1.4"
HR_STORAGE_SIZE = "1.3.6.1.2.1.25.2.3.1.5"
HR_STORAGE_USED = "1.3.6.1.2.1.25.2.3.1.6"
HR_STORAGE_RAM = "1.3.6.1.2.1.25.2.1.2"
UCD_MEM = {"total": "1.3.6.1.4.1.2021.4.5.0", "avail": "1.3.6.1.4.1.2021.4.6.0", "buffer": "1.3.6.1.4.1.2021.4.14.0",
           "cached": "1.3.6.1.4.1.2021.4.15.0"}
UCD_CPU_IDLE = "1.3.6.1.4.1.2021.11.11.0"
CISCO_CPU_5MIN = "1.3.6.1.4.1.9.9.109.1.1.1.1.8"
CISCO_MEM_USED = "1.3.6.1.4.1.9.9.48.1.1.1.5"
CISCO_MEM_FREE = "1.3.6.1.4.1.9.9.48.1.1.1.6"
Q_VLAN_NAME = "1.3.6.1.2.1.17.7.1.4.3.1.1"
Q_VLAN_UNTAGGED = "1.3.6.1.2.1.17.7.1.4.3.1.4"
Q_VLAN_STATUS = "1.3.6.1.2.1.17.7.1.4.3.1.5"
Q_PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"
CISCO_VTP_NAME = "1.3.6.1.4.1.9.9.46.1.3.1.1.4"
CISCO_VTP_STATE = "1.3.6.1.4.1.9.9.46.1.3.1.1.2"
CISCO_VM_VLAN = "1.3.6.1.4.1.9.9.68.1.2.2.1.2"
IP_AD_IFINDEX = "1.3.6.1.2.1.4.20.1.2"
IP_AD_NETMASK = "1.3.6.1.2.1.4.20.1.3"
ROW_STATUS = {1: "active", 2: "notInService", 3: "notReady"}
VTP_STATE = {1: "operational", 2: "suspended", 3: "mtuTooBigForDevice", 4: "mtuTooBigForTrunk"}


async def _try_walk(host: str, auth: SNMPAuth, oid: str, max_rows: int = 5000) -> dict[str, object]:
    try:
        return await asyncio.wait_for(walk(host, auth, oid, max_rows), max(auth.timeout_s * (auth.retries + 1) * 6, 10))
    except (SNMPError, asyncio.TimeoutError):
        return {}


async def resources(host: str, auth: SNMPAuth) -> dict:
    """CPU % and memory from HOST-RESOURCES-MIB, UCD-SNMP-MIB or CISCO-PROCESS/MEMORY-POOL MIBs.
    Values the device does not expose are returned as None, never estimated."""
    out: dict = {"cpu_pct": None, "mem_total": None, "mem_used": None, "mem_pct": None, "source": None}
    loads = [v for v in (await _try_walk(host, auth, HR_PROC_LOAD, 512)).values() if isinstance(v, int)]
    if loads:
        out["cpu_pct"], out["source"] = round(sum(loads) / len(loads), 1), "host-resources"
    else:
        cisco = [v for v in (await _try_walk(host, auth, CISCO_CPU_5MIN, 64)).values() if isinstance(v, int)]
        if cisco:
            out["cpu_pct"], out["source"] = round(sum(cisco) / len(cisco), 1), "cisco-process"
        else:
            try:
                idle = (await get(host, auth, [UCD_CPU_IDLE])).get(UCD_CPU_IDLE)
                if isinstance(idle, int):
                    out["cpu_pct"], out["source"] = float(100 - idle), "ucd"
            except SNMPError:
                pass
    # memory: UCD (Linux, excludes buffers/cache) > HOST-RESOURCES RAM > Cisco memory pools
    try:
        u = await get(host, auth, list(UCD_MEM.values()))
        vals = {k: u.get(o) for k, o in UCD_MEM.items()}
        if isinstance(vals["total"], int) and isinstance(vals["avail"], int) and vals["total"] > 0:
            used = vals["total"] - vals["avail"] - (vals["buffer"] or 0) - (vals["cached"] or 0)
            out.update(mem_total=vals["total"] * 1024, mem_used=max(used, 0) * 1024)
            out["source"] = out["source"] or "ucd"
    except SNMPError:
        pass
    if out["mem_total"] is None:
        types = await _try_walk(host, auth, HR_STORAGE_TYPE, 256)
        ram = [i for i, t in types.items() if t == HR_STORAGE_RAM]
        if ram:
            units = await _try_walk(host, auth, HR_STORAGE_UNITS, 256)
            size = await _try_walk(host, auth, HR_STORAGE_SIZE, 256)
            used = await _try_walk(host, auth, HR_STORAGE_USED, 256)
            i = ram[0]
            if all(isinstance(x.get(i), int) for x in (units, size, used)) and size[i]:
                out.update(mem_total=size[i] * units[i], mem_used=used[i] * units[i])
    if out["mem_total"] is None:
        cu = await _try_walk(host, auth, CISCO_MEM_USED, 32)
        cf = await _try_walk(host, auth, CISCO_MEM_FREE, 32)
        if cu and cf:
            used = sum(v for v in cu.values() if isinstance(v, int))
            free = sum(v for v in cf.values() if isinstance(v, int))
            if used + free:
                out.update(mem_total=used + free, mem_used=used)
    if out["mem_total"]:
        out["mem_pct"] = round(100 * out["mem_used"] / out["mem_total"], 1)
    return out


def _portlist(v) -> list[int]:
    if isinstance(v, str):
        v = v.encode("latin-1", errors="ignore")
    if not isinstance(v, (bytes, bytearray)):
        return []
    ports = []
    for byte_i, b in enumerate(v):
        for bit in range(8):
            if b & (0x80 >> bit):
                ports.append(byte_i * 8 + bit + 1)
    return ports


async def vlans(host: str, auth: SNMPAuth, if_names: dict[int, str]) -> tuple[list[dict], dict[str, int]]:
    """VLAN list (Q-BRIDGE-MIB, else CISCO-VTP-MIB) and access VLAN per interface name."""
    base = await _try_walk(host, auth, DOT1D_BASEPORT_IFINDEX, 4096)
    port_to_if = {int(k): v for k, v in base.items() if isinstance(v, int)}

    def pname(bridge_port: int) -> str:
        ifi = port_to_if.get(bridge_port)
        return if_names.get(ifi, f"port {bridge_port}") if ifi else f"port {bridge_port}"

    out: list[dict] = []
    port_vlan: dict[str, int] = {}
    names = await _try_walk(host, auth, Q_VLAN_NAME, 4096)
    if names:
        status = await _try_walk(host, auth, Q_VLAN_STATUS, 4096)
        untagged = await _try_walk(host, auth, Q_VLAN_UNTAGGED, 4096)
        for idx, name in names.items():
            if not idx.isdigit():
                continue
            out.append({"vlan_id": int(idx), "name": _str(name), "status": ROW_STATUS.get(status.get(idx), None),
                        "untagged_ports": [pname(p) for p in _portlist(untagged.get(idx))][:512], "source": "qbridge"})
        for idx, pvid in (await _try_walk(host, auth, Q_PVID, 4096)).items():
            if idx.isdigit() and isinstance(pvid, int):
                port_vlan[pname(int(idx))] = pvid
    else:
        vtp = await _try_walk(host, auth, CISCO_VTP_NAME, 4096)
        if vtp:
            state = await _try_walk(host, auth, CISCO_VTP_STATE, 4096)
            for idx, name in vtp.items():
                parts = idx.split(".")
                if len(parts) == 2 and parts[1].isdigit():
                    out.append({"vlan_id": int(parts[1]), "name": _str(name), "status": VTP_STATE.get(state.get(idx)),
                                "untagged_ports": None, "source": "cisco-vtp"})
            for idx, vid in (await _try_walk(host, auth, CISCO_VM_VLAN, 4096)).items():
                if idx.isdigit() and isinstance(vid, int):
                    port_vlan[if_names.get(int(idx), idx)] = vid
    return sorted(out, key=lambda v: v["vlan_id"]), port_vlan


async def ip_addresses(host: str, auth: SNMPAuth) -> list[dict]:
    """Interface addresses from IP-MIB ipAddrTable (used for router subnet discovery)."""
    ifs = await _try_walk(host, auth, IP_AD_IFINDEX, 1024)
    masks = await _try_walk(host, auth, IP_AD_NETMASK, 1024)
    out = []
    for ip, ifi in ifs.items():
        m = masks.get(ip)
        try:
            net = ipaddress.ip_interface(f"{ip}/{m}").network if m else None
        except ValueError:
            net = None
        out.append({"ip": ip, "if_index": ifi, "netmask": m, "network": str(net) if net else None})
    return out
