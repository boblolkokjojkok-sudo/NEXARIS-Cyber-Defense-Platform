import unittest
import rule_builder, detection_playbooks, event_flow_diff, sensor_registry

class TestV40Advanced(unittest.TestCase):
    def test_rule_builder(self):
        r={"id":"TEST_V40","enabled":True,"match":{"protocol":"TCP"},"severity":"LOW","description":"test"}
        self.assertTrue(rule_builder.add(r)["ok"]); self.assertTrue(any(x["id"]=="TEST_V40" for x in rule_builder.list_rules())); rule_builder.remove("TEST_V40")
    def test_playbook(self): self.assertTrue(detection_playbooks.recommend("TCP_RELIABILITY")["steps"])
    def test_flow_diff(self):
        a=[{"src_ip":"a","src_port":1,"dst_ip":"b","dst_port":2,"protocol":"TCP","bytes":10}]
        b=[{"src_ip":"a","src_port":1,"dst_ip":"b","dst_port":2,"protocol":"TCP","bytes":20}]
        self.assertTrue(event_flow_diff.compare_flows(a,b)["changed_flows"])
    def test_sensor_registry(self):
        x=sensor_registry.register(name="test"); self.assertEqual(sensor_registry.heartbeat(x["sensor_id"])["status"],"ONLINE")

if __name__=="__main__": unittest.main()
