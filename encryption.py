import base64
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from akl_taylor import derive

def cipher(secret,modulus):
    raw=secret.to_bytes((modulus.bit_length()+7)//8,'big')
    key=HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=b'akl-taylor-demo').derive(raw)
    return Fernet(base64.urlsafe_b64encode(key))

def encrypt(credential,message,public):
    return cipher(credential.secret,public.modulus).encrypt(message)

def decrypt(credential,source,token,public):
    return cipher(derive(credential,source,public),public.modulus).decrypt(token)
