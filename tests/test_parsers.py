import struct
import unittest

from lanprobe.parsers import (
    build_nbstat_request,
    build_snmp_get_sysdescr,
    encode_netbios_name,
    parse_ip_neigh,
    parse_mdns,
    parse_nbns,
    parse_proc_arp,
    parse_snmp_string,
    parse_ssdp,
    parse_upnp_xml,
    parse_windows_arp,
    parse_wsd,
)


def _dns_name(name: str) -> bytes:
    encoded = bytearray()
    for label in name.split("."):
        raw = label.encode()
        encoded.append(len(raw))
        encoded.extend(raw)
    encoded.append(0)
    return bytes(encoded)


class ParserTests(unittest.TestCase):
    def test_mdns_ptr_extracts_service_and_instance(self):
        rdata = _dns_name("Living-Room._googlecast._tcp.local")
        packet = struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 0)
        packet += _dns_name("_googlecast._tcp.local")
        packet += struct.pack(">HHIH", 12, 1, 120, len(rdata)) + rdata
        parsed = parse_mdns(packet)
        self.assertIn("_googlecast._tcp", parsed["services"])
        self.assertIn("Living-Room", parsed["names"])

    def test_netbios_request_and_response(self):
        request = build_nbstat_request(b"\xab\xcd")
        self.assertTrue(request.startswith(b"\xab\xcd"))
        self.assertIn(b"CK", request)

        label = b"DESKTOP-7K2M1QA"  # NetBIOS 名固定 15 字节
        group = b"WORKGROUP".ljust(15)
        rdata = bytes([2]) + label + bytes([0x00, 0x04, 0x00]) + group + bytes([0x00, 0x80, 0x00])
        packet = b"\x12\x34\x84\x00" + struct.pack(">HHHH", 0, 1, 0, 0)
        packet += encode_netbios_name(b"*" + b"\x00" * 15)
        packet += struct.pack(">HHIH", 0x21, 1, 0, len(rdata)) + rdata
        self.assertEqual(parse_nbns(packet), ["DESKTOP-7K2M1QA"])

    def test_ssdp_and_upnp(self):
        raw = (
            "HTTP/1.1 200 OK\r\n"
            "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
            "LOCATION: http://192.168.1.1:1900/igd.xml\r\n"
            "SERVER: TP-LINK/1.0\r\n"
            "\r\n"
        ).encode()
        parsed = parse_ssdp(raw)
        self.assertEqual(parsed["location"], "http://192.168.1.1:1900/igd.xml")
        self.assertIn("InternetGatewayDevice", parsed["st"])

        xml = """<?xml version="1.0"?>
        <root xmlns="urn:schemas-upnp-org:device-1-0">
          <device>
            <friendlyName>Archer AX55</friendlyName>
            <manufacturer>TP-Link</manufacturer>
            <modelName>Archer AX55</modelName>
            <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
          </device>
        </root>"""
        info = parse_upnp_xml(xml)
        self.assertEqual(info["model"], "Archer AX55")
        self.assertEqual(info["manufacturer"], "TP-Link")
        self.assertIn("InternetGatewayDevice", info["device_type"])

    def test_onvif_scope(self):
        payload = b"""<?xml version="1.0"?>
        <soap:Envelope>
          <soap:Body>
            <wsd:ProbeMatches>
              <wsd:Types>dn:NetworkVideoTransmitter</wsd:Types>
              <wsd:Scopes>onvif://www.onvif.org/hardware/DS-2CD2143G2-I onvif://www.onvif.org/name/Hikvision</wsd:Scopes>
            </wsd:ProbeMatches>
          </soap:Body>
        </soap:Envelope>"""
        parsed = parse_wsd(payload)
        self.assertIn("NetworkVideoTransmitter", parsed["types"])
        self.assertEqual(parsed["hardware"], "DS-2CD2143G2-I")
        self.assertEqual(parsed["name"], "Hikvision")

    def test_snmp_keeps_the_description_and_skips_the_community(self):
        def tlv(tag: int, content: bytes) -> bytes:
            return bytes([tag, len(content)]) + content

        packet = tlv(0x30, tlv(0x04, b"public") + tlv(0x04, b"RouterOS RB951Ui-2HnD"))
        self.assertEqual(parse_snmp_string(packet), "RouterOS RB951Ui-2HnD")
        self.assertTrue(build_snmp_get_sysdescr().startswith(b"\x30"))

    def test_neighbor_tables(self):
        windows = """
        Interface: 192.168.1.10 --- 0x4
          Internet Address      Physical Address      Type
          192.168.1.1           00-11-22-33-44-55     dynamic
          192.168.1.50          00-00-00-00-00-00     invalid
          192.168.1.88          01-00-5e-00-00-16     static
          192.168.3.1           aa-bb-cc-dd-ee-ff     动态
          192.168.3.9           11-22-33-44-55-66     无效
        """
        found = parse_windows_arp(windows)
        self.assertEqual(found["192.168.1.1"], "00:11:22:33:44:55")
        self.assertEqual(found["192.168.3.1"], "AA:BB:CC:DD:EE:FF")
        self.assertNotIn("192.168.1.50", found)
        self.assertNotIn("192.168.1.88", found)
        self.assertNotIn("192.168.3.9", found)

        neigh = "\n".join(
            [
                "192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE",
                "192.168.1.2 dev eth0 lladdr 11:22:33:44:55:66 STALE",
                "192.168.1.3 dev eth0 FAILED",
            ]
        )
        self.assertEqual(parse_ip_neigh(neigh), {"192.168.1.1": "AA:BB:CC:DD:EE:FF"})

        proc = "\n".join(
            [
                "IP address       HW type     Flags       HW address            Mask     Device",
                "192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0",
                "192.168.1.2      0x1         0x0         00:00:00:00:00:00     *        eth0",
            ]
        )
        self.assertEqual(parse_proc_arp(proc), {"192.168.1.1": "AA:BB:CC:DD:EE:FF"})


if __name__ == "__main__":
    unittest.main()
