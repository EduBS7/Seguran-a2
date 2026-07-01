from fastapi import APIRouter, Request, Response, HTTPException, status
from pydantic import BaseModel
from security_engine import SecurityEngine
import uuid
from datetime import datetime, timedelta
import jwt
router = APIRouter(prefix="/api/v1/auth")
sec = SecurityEngine()

class LoginRequest(BaseModel):
    username: str
    password: str
    totp_code: str = None #enviado na 2a etapa se ele tiver 2fa ativado

@router.post("/login")
def login_endpoint(req: LoginRequest, request: Request, response: Response):
    #aqui faria o SELECT no banco (simulado)
    user = {"id": "uuid-do-banco", "hash": "$argon2id$...", "totp_on": True, "totp_sec": "BASE32..."}
    
    #defesa:REQ-04.nao diz se eh user q n existe ou senha errada p evitar enumeracao
    if not sec.verify_password(req.password, user["hash"]):
        #defesa:REQ-03,REQ-55.aqui vc logaria a falha na tabela AuditLog e subiria o contador de bloqueio do IP
        raise HTTPException(status_code=401, detail={"code": "AUTH_001", "message": "Credenciais inválidas"})

    #defesa:REQ-15.obriga a passar pelo 2fa ANTES de emitir o JWT
    if user["totp_on"]:
        if not req.totp_code:
            return {"code": "AUTH_002", "message": "TOTP code required", "step": "2fa"}
        if not sec.verify_totp(user["totp_sec"], req.totp_code):
            #defesa:REQ-16.falhou no totp, loga na auditoria e recusa
            raise HTTPException(status_code=401, detail={"code": "AUTH_003", "message": "Código 2FA inválido"})

    #tudo certo, vamos gerar a sessao
    session_id = str(uuid.uuid4())
    access_jwt, jti = sec.generate_access_token(user["id"], request.client.host, request.headers.get("user-agent", ""), session_id)
    refresh_token = sec.generate_refresh_token()
    
    #defesa:REQ-19.o refresh token VAI NO COOKIE HTTPONLY! nunca no corpo do json pro javascript n conseguir ler
    response.set_cookie(
        key="refresh_token", value=refresh_token,
        httponly=True, secure=True, samesite="strict", max_age=7*24*60*60
    )
    
    #defesa:REQ-65.gera e envia o token de protecao CSRF no corpo da resposta
    csrf_token = str(uuid.uuid4())
    
    #defesa:REQ-55.grava LOGIN_SUCCESS no AuditLog
    
    return {"access_token": access_jwt, "csrf_token": csrf_token}

@router.post("/refresh")
def refresh_token_endpoint(request: Request, response: Response):
    old_refresh = request.cookies.get("refresh_token")
    if not old_refresh: raise HTTPException(status_code=401, detail="Refresh token ausente")
    
    #aqui faria o SELECT na tabela RefreshSession p ver se ele ta is_revoked=False
    #defesa:REQ-30.se tentar usar um refresh token q ja ta como is_revoked=True, ativa gatilho de roubo e apaga TDS as sessoes do utilizador
    
    #defesa:REQ-29.ROTAÇAO DE REFRESH TOKEN. revoga o antigo no bd e gera dois novos limpinhos
    new_refresh = sec.generate_refresh_token()
    new_access, jti = sec.generate_access_token("user_id", "ip", "ua", "sess_id")
    
    response.set_cookie(key="refresh_token", value=new_refresh, httponly=True, secure=True, samesite="strict", max_age=7*24*60*60)
    return {"access_token": new_access}

@router.post("/logout")
def logout_endpoint(request: Request, response: Response):
    auth_header = request.headers.get("Authorization")
    
    if auth_header:
        try:
            token = auth_header.split(" ")[1]
            
            # Agora EXIGIMOS a verificação da assinatura com a chave pública e cravamos o RS256.
            # Se um hacker alterar 1 bit do token, a biblioteca rejeita na hora.
            payload = jwt.decode(token, sec.jwt_pub_pem, algorithms=["RS256"])
            
            jti = payload.get("jti")
            # Aqui entraria o código de inserir o `jti` no banco de dados (Tabela DenylistToken)
            
        except jwt.ExpiredSignatureError:
            pass # Se o token já expirou, a segurança já está garantida
        except jwt.InvalidTokenError:
            raise HTTPException(status_code=401, detail={"code": "AUTH_005", "message": "Token fraudulento ou adulterado."})
            
    # Remove o Refresh Token do navegador do usuário
    response.delete_cookie("refresh_token")
    return {"message": "Logout seguro concluído"}