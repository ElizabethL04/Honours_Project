from policy import build_policy
from akl_taylor import Authority
from encryption import encrypt,decrypt,cipher
from cryptography.fernet import InvalidToken

def main():
    nodes=list('ABCD')
    edges=[('A','B'),('A','C'),('B','D'),('C','D')]
    classes,labels=build_policy(nodes,edges)
    ca=Authority(labels)
    public=ca.public
    credentials={x:ca.issue(classes[x]) for x in nodes}
    print('Public exponents:',{x:public.exponents[classes[x]] for x in nodes})
    for source in nodes:
        token=encrypt(credentials[source],f'Secret from {source}'.encode(),public)
        # Every receiver obtains the same ciphertext, regardless of policy.
        for receiver in nodes:
            try:
                print(source,'->',receiver, decrypt(credentials[receiver],classes[source],token,public).decode())
            except ValueError:
                print(source,'->',receiver,'No authorized derivation')
    token=encrypt(credentials['B'],b'Secret from B',public)
    try:
        cipher(credentials['C'].secret,public.modulus).decrypt(token)
    except InvalidToken:
        print('Direct wrong-key attempt: authentication failed')

if __name__=='__main__':
    main()
