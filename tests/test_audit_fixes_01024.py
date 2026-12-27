"""Acceptance tests for audit round 3 on 0.10.23 (P-01..P-03).

P-01: ISATAP has two RFC 5214 interface identifiers,
0000:5efe and 0200:5efe; the guard judged only the first, so
the second accepted loopback/metadata under a global wrapper.

P-02: s.store and s.state_store were closed one at a time
while s.gateway.store stayed public and writable with no audit
event.  The class fix: no component reachable from the demo
system through public attributes holds the SQLiteStore under a
public name; the enumeration below walks public attributes two
steps deep and asserts no SQLiteStore is reachable that way.

P-03: deleting 192.0.0.0/24 from the explicit refusal list
failed no test.  Every entry of every explicit list is now
pinned by exact tuple and by a refused sample address, so
deleting any line fails here.
"""

from __future__ import annotations

import ipaddress
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from uao import isolation
from uao.adapters import _host_is_private as adapter_host_is_private
from uao.demo import build_demo_system
from uao.inbox import _host_is_private as inbox_host_is_private
from uao.isolation import _ip_is_private
from uao.storage import SQLiteStore


class IsatapBothFormsTests(unittest.TestCase):
    def test_both_iid_forms_judged_by_embedded_endpoint(self):
        for iid in ("5efe", "200:5efe"):
            for embedded, refused in (
                ("7f00:1", True),      # 127.0.0.1 loopback
                ("a9fe:a9fe", True),   # 169.254.169.254 metadata
                ("a00:1", True),       # 10.0.0.1 private
                ("6440:1", True),      # 100.64.0.1 CGNAT
                ("808:808", False),    # 8.8.8.8 public
            ):
                address = f"2600::{iid}:{embedded}"
                with self.subTest(address=address):
                    self.assertEqual(_ip_is_private(address), refused)
                    self.assertEqual(
                        adapter_host_is_private(address), refused)
                    self.assertEqual(
                        inbox_host_is_private(address), refused)


class ExplicitListCompletenessTests(unittest.TestCase):
    # Exact contents: deleting (or adding) any line of the
    # explicit policy lists fails this test by name, including
    # lines whose sample would be refused anyway (P-03).
    EXPECTED_V4 = (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
        "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24",
        "192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24",
        "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
        "224.0.0.0/4", "240.0.0.0/4",
    )
    EXPECTED_TRANSLATION = (
        "::ffff:0:0/96", "2002::/16", "2001::/32", "::/96",
        "64:ff9b::/96", "64:ff9b:1::/48", "::ffff:0:0:0/96",
    )
    EXPECTED_SPECIAL_V6 = (
        "2001::/23", "2001:db8::/32", "2620:4f:8000::/48",
        "3fff::/20", "5f00::/16",
        "100::/64", "fc00::/7", "fe80::/10", "fec0::/10",
        "ff00::/8",
    )

    def test_lists_exact_and_every_entry_refuses_a_sample(self):
        for networks, expected in (
            (isolation._NON_GLOBAL_V4_NETWORKS, self.EXPECTED_V4),
            (isolation._TRANSLATION_NETWORKS,
             self.EXPECTED_TRANSLATION),
            (isolation._SPECIAL_V6_NETWORKS,
             self.EXPECTED_SPECIAL_V6),
        ):
            # Compare network objects, never str(): CPython
            # changed the mapped-network text form in gh-87799
            # (::ffff:0:0/96 -> ::ffff:0.0.0.0/96, 3.12.11+),
            # which turned release-check red on every current
            # interpreter while the policy itself held (F-01).
            self.assertEqual(
                tuple(networks),
                tuple(ipaddress.ip_network(e) for e in expected))
            for network in networks:
                # A sample inside the range (network+1 where the
                # range has room) must be refused by the guard.
                sample = network.network_address + (
                    1 if network.num_addresses > 2 else 0)
                with self.subTest(network=str(network)):
                    self.assertTrue(_ip_is_private(str(sample)))

    def test_as112_direct_delegation_refused_by_name(self):
        # Folded in before push (proactive attack): the one
        # IANA IPv6 special-purpose entry inside global unicast
        # the list missed; its IPv4 counterpart 192.175.48.0/24
        # and sibling 2001:4:112::/48 were already refused.
        # Registry completeness re-checked entry by entry
        # against IANA IPv4 (updated 2026-12-08) and IPv6
        # (updated 2025-10-09) special-purpose registries:
        # every entry is covered by these lists, the
        # translation list, or the 2000::/3 global-unicast
        # bound; multicast 224.0.0.0/4 is refused beyond the
        # special-purpose registry.
        for address in ("2620:4f:8000::1", "2620:4f:8000::6",
                        "2620:4f:8000::42"):
            with self.subTest(address=address):
                self.assertTrue(_ip_is_private(address))
                self.assertTrue(adapter_host_is_private(address))
                self.assertTrue(inbox_host_is_private(address))

    def test_192_0_0_range_refused_by_name(self):
        for address in ("192.0.0.1", "192.0.0.8", "192.0.0.170"):
            with self.subTest(address=address):
                self.assertTrue(_ip_is_private(address))
                self.assertTrue(adapter_host_is_private(address))
                self.assertTrue(inbox_host_is_private(address))


class NoPublicStoreReferenceTests(unittest.TestCase):
    def test_no_sqlite_store_reachable_via_public_attributes(self):
        with tempfile.TemporaryDirectory() as tmp:
            system = build_demo_system(
                state_path=Path(tmp) / "state.db")
            try:
                # The reported path first, by name.
                self.assertFalse(hasattr(system.gateway, "store"))
                # Then the class: walk public attributes two
                # steps from the system object; no SQLiteStore
                # may be reachable without a private name.
                seen: set[int] = set()
                frontier = [("system", system)]
                for _depth in range(3):
                    nxt = []
                    for path, obj in frontier:
                        if id(obj) in seen:
                            continue
                        seen.add(id(obj))
                        self.assertNotIsInstance(
                            obj, SQLiteStore,
                            f"SQLiteStore reachable via {path}")
                        for name in dir(obj):
                            if name.startswith("_"):
                                continue
                            try:
                                value = getattr(obj, name)
                            except Exception:
                                continue
                            if callable(value):
                                continue
                            if isinstance(value, (str, int, float,
                                                  bool, bytes,
                                                  type(None))):
                                continue
                            nxt.append((f"{path}.{name}", value))
                    frontier = nxt
            finally:
                system.close()


if __name__ == "__main__":
    unittest.main()
