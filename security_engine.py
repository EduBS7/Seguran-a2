import time
import uuid
import pyotp
import jwt
from datetime import datetime, timedelta
from passlib.hash import argon2
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from passlib.hash import argon2
import argon2 as argon2_lib
import hashlib
from uuid7 import uuid7

class SecurityEngine:
    def __init__(self):
        self.ph = argon2.using(time_cost=3, memory_cost=65536, parallelism=4, type="ID")
        
        self.jwt_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwt_pub = self.jwt_priv.public_key()
        
        self.jwt_priv_pem = self.jwt_priv.private_bytes(
            encoding=serialization.Encoding.PEM, 
            format=serialization.PrivateFormat.PKCS8, 
            encryption_algorithm=serialization.NoEncryption()
        )
        
        # DEFESA: Agora exportamos a chave pública para poder VERIFICAR o token depois
        self.jwt_pub_pem = self.jwt_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    def hash_password(self, pwd: str) -> str:
        #defesa:REQ-01.se tiver menos de 12 chars ou faltar simbolo, a API vai barrar antes de chegar aqui
        return self.ph.hash(pwd)

    def verify_password(self, pwd: str, hash_pwd: str) -> bool:
        try: return self.ph.verify(pwd, hash_pwd)
        except: return False

    def generate_totp_secret(self) -> str:
        #defesa:REQ-12.gera segredo d 160 bits (32 chars base32) pro 2FA
        return pyotp.random_base32(length=32)

    def verify_totp(self, secret: str, code: str) -> bool:
        #defesa:REQ-11.valida a janla d 30s atual e +- 1 janela p compensar delay do telemovel
        totp = pyotp.TOTP(secret)
        return totp.verify(code, valid_window=1)

    def generate_user_rsa_keys(self):
        #defesa:REQ-45.gera par rsa2048 no momento q o utilizador cria a conta p ele assinar pdfs
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub = priv.public_key()
        priv_pem = priv.private_bytes(encoding=serialization.Encoding.PEM, format=serialization.PrivateFormat.PKCS8, encryption_algorithm=serialization.NoEncryption())
        pub_pem = pub.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo)
        return priv_pem.decode('utf-8'), pub_pem.decode('utf-8')

    def generate_access_token(self, user_id: str, ip: str, ua: str, session_id: str) -> tuple:
        # defesa:REQ-18. tempo de vida curto e engessado em 15mins
        exp = datetime.utcnow() + timedelta(minutes=15)
        
        # defesa:REQ-19. Usando UUID v7 ordenável no lugar do v4
        jti = str(uuid7())
        
        # defesa:REQ-26 e REQ-27. Mascarando os dados da rede e do cliente
        ip_hash = hashlib.sha256(ip.encode('utf-8')).hexdigest()
        ua_hash = hashlib.sha256(ua.encode('utf-8')).hexdigest()
        
        # defesa:REQ-24,REQ-25,REQ-26,REQ-27,REQ-28. claims q travam o token no contexto
        payload = {
            "sub": str(user_id), 
            "jti": jti, 
            "iat": datetime.utcnow(), 
            "exp": exp, 
            "ip_hash": ip_hash, 
            "ua_hash": ua_hash, 
            "session_id": session_id
        }
        
        # defesa:REQ-17. usa RS256 obrigatoriamente
        token = jwt.encode(payload, self.jwt_priv_pem, algorithm="RS256")
        
        return token, jti

    def generate_refresh_token(self) -> str:
        #defesa:REQ-19.gera um UUID opaco q vale p 7 dias. n tem payload
        return str(uuid.uuid4())