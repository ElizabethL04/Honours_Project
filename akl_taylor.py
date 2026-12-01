from math import prod, gcd
from secrets import randbelow
from dataclasses import dataclass
from cryptography.hazmat.primitives.asymmetric import rsa

def primes():
    found=[]
    n=2
    while True:
        if all(n%p for p in found if p*p<=n):
            found.append(n)
            yield n
        n+=1

def public_exponents(labels):
    assigned=dict(zip(sorted(labels),primes()))
    return {c:prod(assigned[x] for x in labels.keys()-labels[c]) for c in labels}

@dataclass(frozen=True)
class PublicParameters:
    modulus: int
    exponents: dict

@dataclass(frozen=True)
class Credential:
    security_class: tuple
    secret: int

class Authority:
    def __init__(self,labels):
        # RSA library is used only to generate a composite modulus.
        m=rsa.generate_private_key(public_exponent=65537,key_size=2048).public_key().public_numbers().n
        k=randbelow(m-3)+2
        while gcd(k,m)!=1:
            k=randbelow(m-3)+2
        self.public=PublicParameters(m,public_exponents(labels))
        self._keys={c:pow(k,t,m) for c,t in self.public.exponents.items()}
    def issue(self,c):
        return Credential(c,self._keys[c])

def derive(credential,target,public):
    own=public.exponents[credential.security_class]
    wanted=public.exponents[target]
    if wanted%own:
        raise ValueError('Unauthorized derivation: exponent is not integral')
    return pow(credential.secret,wanted//own,public.modulus)
