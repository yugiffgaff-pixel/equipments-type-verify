import unittest

from lanprobe.netrange import (
    RangeError,
    expand_cidr,
    expand_span,
    make_subnet,
    order_subnets,
    parse_ip_addr,
    parse_ipconfig,
)


CHINESE_IPCONFIG = """
Windows IP 配置

以太网适配器 以太网:

   连接特定的 DNS 后缀 . . . . . . . : 
   IPv4 地址 . . . . . . . . . . . . : 192.168.3.15
   子网掩码  . . . . . . . . . . . . : 255.255.255.0
   默认网关. . . . . . . . . . . . . : 192.168.3.1

无线局域网适配器 WLAN:

   媒体状态  . . . . . . . . . . . . : 媒体已断开连接
   连接特定的 DNS 后缀 . . . . . . . : 

以太网适配器 本地连接:

   自动配置 IPv4 地址. . . . . . . . : 169.254.8.9
   子网掩码  . . . . . . . . . . . . : 255.255.0.0
   默认网关. . . . . . . . . . . . . : 
"""

ENGLISH_IPCONFIG = """
Ethernet adapter Ethernet:

   IPv4 Address. . . . . . . . . . . : 10.0.0.8
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 10.0.0.1
"""


class RangeTests(unittest.TestCase):
    def test_span_is_inclusive(self):
        self.assertEqual(expand_span("192.168.1.1", "192.168.1.3"), ["192.168.1.1", "192.168.1.2", "192.168.1.3"])

    def test_span_rejects_reverse_and_huge_ranges(self):
        with self.assertRaises(RangeError):
            expand_span("192.168.1.10", "192.168.1.1")
        with self.assertRaises(RangeError):
            expand_span("10.0.0.0", "10.1.0.0")

    def test_cidr_skips_network_and_broadcast(self):
        self.assertEqual(expand_cidr("192.168.1.9/30"), ["192.168.1.9", "192.168.1.10"])
        self.assertEqual(expand_cidr("192.168.1.8/32"), ["192.168.1.8"])
        self.assertEqual(expand_cidr("192.168.1.0/31"), ["192.168.1.0", "192.168.1.1"])

    def test_invalid_input(self):
        with self.assertRaises(RangeError):
            expand_span("192.168.1", "192.168.1.2")
        with self.assertRaises(RangeError):
            expand_cidr("not-a-cidr")


class LocalSubnetTests(unittest.TestCase):
    def test_chinese_and_english_ipconfig(self):
        chinese = parse_ipconfig(CHINESE_IPCONFIG)
        self.assertEqual(len(chinese), 1)
        self.assertEqual(chinese[0].ip, "192.168.3.15")
        self.assertEqual(chinese[0].start, "192.168.3.1")
        self.assertEqual(chinese[0].end, "192.168.3.254")

        english = parse_ipconfig(ENGLISH_IPCONFIG)
        self.assertEqual(english[0].ip, "10.0.0.8")
        self.assertEqual(english[0].network, "10.0.0.0/24")

    def test_ip_addr_skips_loopback(self):
        text = "\n".join(
            [
                "1: lo    inet 127.0.0.1/8 scope host lo",
                "2: eth0    inet 192.168.3.15/24 brd 192.168.3.255 scope global eth0",
            ]
        )
        found = parse_ip_addr(text)
        self.assertEqual([item.ip for item in found], ["192.168.3.15"])
        self.assertFalse(found[0].truncated)

    def test_large_subnet_is_narrowed_to_the_local_24(self):
        item = make_subnet("10.1.2.30", "255.255.0.0", "eth0")
        self.assertIsNotNone(item)
        assert item is not None
        self.assertTrue(item.truncated)
        self.assertEqual(item.network, "10.1.0.0/16")
        self.assertEqual(item.start, "10.1.2.1")
        self.assertEqual(item.end, "10.1.2.254")

    def test_preferred_address_comes_first(self):
        items = parse_ipconfig(ENGLISH_IPCONFIG + "\n\n" + CHINESE_IPCONFIG)
        ordered = order_subnets(items, "192.168.3.15")
        self.assertEqual(ordered[0].ip, "192.168.3.15")


if __name__ == "__main__":
    unittest.main()
