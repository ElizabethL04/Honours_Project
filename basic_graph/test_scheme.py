import unittest
from math import gcd
from functools import reduce
import networkx as nx
import sys
from pathlib import Path
from cryptography.fernet import InvalidToken
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from policy import build_policy
from akl_taylor import Authority,derive
from encryption import encrypt,decrypt,cipher

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.nodes=list('ABCD')
        cls.edges=[('A','B'),('A','C'),('B','D'),('C','D')]
        cls.classes,cls.labels=build_policy(cls.nodes,cls.edges)
        cls.ca=Authority(cls.labels)
        cls.pub=cls.ca.public
    def test_pairs(self):
        g=nx.DiGraph(self.edges)
        for s in self.nodes:
            source=self.classes[s]
            token=encrypt(self.ca.issue(source),b'test',self.pub)
            for r in self.nodes:
                cred=self.ca.issue(self.classes[r])
                if nx.has_path(g,s,r):
                    self.assertEqual(derive(cred,source,self.pub),self.ca.issue(source).secret)
                    self.assertEqual(decrypt(cred,source,token,self.pub),b'test')
                else:
                    with self.assertRaises(ValueError):
                        decrypt(cred,source,token,self.pub)
                    with self.assertRaises(InvalidToken):
                        cipher(cred.secret,self.pub.modulus).decrypt(token)
    def test_collusion(self):
        for target in self.labels:
            unauthorized=[self.pub.exponents[c] for c in self.labels if target not in self.labels[c]]
            if unauthorized:
                self.assertNotEqual(self.pub.exponents[target]%reduce(gcd,unauthorized),0)
    def test_cycles(self):
        c,l=build_policy(list('ABCD'),[('A','B'),('B','A'),('B','C')])
        self.assertEqual(c['A'],c['B'])
        self.assertIn(c['A'],l[c['C']])
        self.assertEqual(l[c['D']],{c['D']})
    def test_tampering(self):
        c=self.ca.issue(self.classes['A'])
        token=encrypt(c,b'test',self.pub)
        with self.assertRaises(InvalidToken):
            decrypt(c,c.security_class,token[:20],self.pub)
