import unittest
from delegationproof.core import evaluate,DelegationError
def chain():
 root={"actor":"ROOT-SYN","actions":["read","write"],"max_value":100,"max_depth":3,"expires_at":100,"revoked":False}
 child={"actor":"CHILD-SYN","actions":["read"],"max_value":40,"max_depth":2,"expires_at":80,"revoked":False}
 return [root,child]
class DelegationTests(unittest.TestCase):
 def test_valid(self): self.assertEqual(evaluate(chain(),"read",20,10)["decision"],"ALLOW_SYNTHETIC")
 def test_action_denied(self):
  with self.assertRaises(DelegationError): evaluate(chain(),"write",20,10)
 def test_value_limit(self):
  with self.assertRaises(DelegationError): evaluate(chain(),"read",41,10)
 def test_depth_limit(self):
  c=chain(); c.extend([dict(c[-1],actor="THIRD-SYN"),dict(c[-1],actor="FOURTH-SYN")])
  with self.assertRaises(DelegationError): evaluate(c,"read",1,10)
 def test_expired_parent(self):
  c=chain(); c[0]["expires_at"]=10
  with self.assertRaises(DelegationError): evaluate(c,"read",1,10)
 def test_expired_child(self):
  with self.assertRaises(DelegationError): evaluate(chain(),"read",1,80)
 def test_revocation_cascade_parent(self):
  c=chain(); c[0]["revoked"]=True
  with self.assertRaises(DelegationError): evaluate(c,"read",1,10)
 def test_revocation_cascade_child(self):
  c=chain(); c[1]["revoked"]=True
  with self.assertRaises(DelegationError): evaluate(c,"read",1,10)
 def test_child_cannot_expand_actions(self):
  c=chain(); c[1]["actions"]=["read","admin"]
  with self.assertRaises(DelegationError): evaluate(c,"read",1,10)
 def test_child_cannot_expand_value(self):
  c=chain(); c[1]["max_value"]=101
  with self.assertRaises(DelegationError): evaluate(c,"read",1,10)
 def test_child_cannot_extend_expiry(self):
  c=chain(); c[1]["expires_at"]=101
  with self.assertRaises(DelegationError): evaluate(c,"read",1,10)
 def test_missing_field_fails(self):
  c=chain(); del c[1]["revoked"]
  with self.assertRaises(DelegationError): evaluate(c,"read",1,10)
if __name__=="__main__": unittest.main()
