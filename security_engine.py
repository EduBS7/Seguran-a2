import time
import uuid
import pyotp
import jwt
from datetime import datetime, timedelta
from passlib.hash import argon2
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

class SecurityEngine:
    def __init__(self):
        #defesa:REQ-02.força o argon2id com os parametros militares do OWASP q o prof pediu
        self.ph = argon2.using(time_cost=3, memory_cost=65536, parallelism=4, type="ID")
        
        #defesa:REQ-17.gera chave assimetrica na RAM do server p assinar os JWT(RS256)
        self.jwt_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwt_pub = self.jwt_priv.public_key()
        self.jwt_priv_pem = self.jwt_priv.private_bytes(encoding=serialization.Encoding.PEM, format=serialization.PrivateFormat.PKCS8, encryption_algorithm=serialization.NoEncryption())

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

    def generate_access_token(self, user_id: str, ip: str, ua: str, session_id: str) -> str:
        #defesa:REQ-18.tempo d vida curto e engessado em 15mins
        exp = datetime.utcnow() + timedelta(minutes=15)
        jti = str(uuid.uuid4())
        #defesa:REQ-24,REQ-25,REQ-26,REQ-27,REQ-28.claims q travam o token no contexto atual do pc do kra
        payload = {"sub": user_id, "jti": jti, "iat": datetime.utcnow(), "exp": exp, "ip": ip, "ua_hash": ua, "session_id": session_id}
        #defesa:REQ-17.usa RS256 obrigatoriamente
        return jwt.encode(payload, self.jwt_priv_pem, algorithm="RS256"), jti

    def generate_refresh_token(self) -> str:
        #defesa:REQ-19.gera um UUID opaco q vale p 7 dias. n tem payload
        return str(uuid.uuid4())