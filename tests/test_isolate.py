import unittest

from rpl import isolate

BASE = '''services:
  other:
    image: x
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.other.rule=Host(`a.example.org`)"

  tool:
    image: y:1
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.tool.rule=Host(`t.example.org`)"
      - "traefik.http.routers.tool.middlewares=auth@docker"
      - "traefik.http.routers.tool.entrypoints=websecure"
      - "traefik.http.routers.tool.entrypoints=websecure"
      - "traefik.http.services.tool.loadbalancer.server.port=8080"
    networks:
      - proxy

networks:
  proxy:
'''
LAN = "192.168.0.0/24"


class Isolate(unittest.TestCase):
    def test_adds_the_definition_and_puts_the_middleware_first(self):
        new, routers = isolate.isolate(BASE, "tool", LAN)
        self.assertEqual(routers, ["tool"])
        self.assertIn('- "traefik.http.middlewares.rpl-lan-tool.ipallowlist.sourcerange=192.168.0.0/24"', new)
        self.assertIn('middlewares=rpl-lan-tool@docker,auth@docker"', new)
        self.assertTrue(isolate.is_isolated(new, "tool"))

    def test_other_services_are_not_touched(self):
        new, _ = isolate.isolate(BASE, "tool", LAN)
        self.assertEqual(new.split("  tool:")[0], BASE.split("  tool:")[0])
        self.assertFalse(isolate.is_isolated(new, "other"))

    def test_idempotent(self):
        new, _ = isolate.isolate(BASE, "tool", LAN)
        self.assertEqual(isolate.isolate(new, "tool", LAN)[0], new)

    def test_round_trip_is_exact(self):
        new, _ = isolate.isolate(BASE, "tool", LAN)
        back, changed = isolate.restore(new, "tool")
        self.assertTrue(changed)
        self.assertEqual(back, BASE)

    def test_restore_without_isolation_changes_nothing(self):
        back, changed = isolate.restore(BASE, "tool")
        self.assertFalse(changed)
        self.assertEqual(back, BASE)

    def test_router_without_middlewares_gets_one_and_loses_it_on_the_way_back(self):
        new, _ = isolate.isolate(BASE, "other", LAN)
        self.assertIn("routers.other.middlewares=rpl-lan-other@docker", new)
        self.assertEqual(isolate.restore(new, "other")[0], BASE)

    def test_several_routers(self):
        text = BASE.replace('      - "traefik.http.services.tool', '      - "traefik.http.routers.second.rule=Host(`s.example.org`)"\n      - "traefik.http.services.tool')
        new, routers = isolate.isolate(text, "tool", LAN)
        self.assertEqual(routers, ["second", "tool"])
        self.assertEqual(new.count("rpl-lan-tool@docker"), 2)
        self.assertEqual(isolate.restore(new, "tool")[0], text)

    def test_labels_without_quotes_keep_their_style(self):
        text = BASE.replace('"', "")
        new, _ = isolate.isolate(text, "tool", LAN)
        self.assertIn("- traefik.http.middlewares.rpl-lan-tool.ipallowlist.sourcerange=192.168.0.0/24", new)
        self.assertEqual(isolate.restore(new, "tool")[0], text)

    def test_refuses_unknown_service_without_router_and_bad_names(self):
        with self.assertRaises(isolate.Refusal):
            isolate.isolate(BASE, "absent", LAN)
        with self.assertRaises(isolate.Refusal):
            isolate.isolate("services:\n  bare:\n    image: z\n", "bare", LAN)
        with self.assertRaises(isolate.Refusal):
            isolate.isolate(BASE, "tool; rm", LAN)
        with self.assertRaises(isolate.Refusal):
            isolate.isolate(BASE, "tool", "everybody")

    def test_refuses_dictionary_labels_and_ambiguous_routers(self):
        text = "services:\n  d:\n    labels:\n      traefik.enable: \"true\"\n      traefik.http.routers.d.rule: x\n"
        with self.assertRaises(isolate.Refusal):
            isolate.isolate(text, "d", LAN)
        text = BASE.replace('      - "traefik.http.routers.tool.entrypoints=websecure"\n',
                            '      - "traefik.http.routers.tool.middlewares=other@docker"\n', 1)
        with self.assertRaises(isolate.Refusal):
            isolate.isolate(text, "tool", LAN)

    def test_refuses_a_gluetun_stack_and_a_shared_network(self):
        text = BASE.replace("\n  tool:", "\n  gluetun:\n    image: g\n\n  tool:")
        with self.assertRaises(isolate.Refusal):
            isolate.isolate(text, "tool", LAN)
        text = BASE.replace("    networks:\n      - proxy\n", "    network_mode: service:other\n")
        with self.assertRaises(isolate.Refusal):
            isolate.isolate(text, "tool", LAN)


if __name__ == "__main__":
    unittest.main()
