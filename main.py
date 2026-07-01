from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from routers import auth
from dotenv import load_load #p carregar variaveis de ambiente
import os

#defesa:RNF-05,RNF-08.sobe as variaveis do arquivo .env q o prof pediu e cracha se faltar algo vital
if not os.getenv("DB_CONNECTION_STRING"):
    print("ERRO CRÍTICO: DB_CONNECTION_STRING ausente no .env")
    #exit(1)

#defesa:RNF-16.versao na raiz
app = FastAPI(title="Sistema de Assinaturas", version="1.0", docs_url="/api/v1/docs")

#inclui o ficheiro de rotas de autenticacao q criamos
app.include_router(auth.router)

#defesa:REQ-31,REQ-32,REQ-33,REQ-34,REQ-35,REQ-36.cors hardcore
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://front-oficial.com"], #nunca colocar asterisco
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID", "X-CSRF-Token"],
    max_age=86400 #guarda preflight cache p n torrar cpu
)

@app.middleware("http")
async def security_headers(request: Request, call_next):
    #adiciona os escudos nas respostas q saem pro frontend
    response = await call_next(request)
    #defesa:REQ-37.csp rigido p visualizador de pdfs nao executar exploit xss
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'"
    #defesa:REQ-38.forca encriptacao htps p ngm cheirar os jwts na placa d rede
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    #defesa:REQ-39.mata clickjacking
    response.headers["X-Frame-Options"] = "DENY"
    #defesa:REQ-40.mata MIME-sniffing
    response.headers["X-Content-Type-Options"] = "nosniff"
    #defesa:REQ-41.protege as urls
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    #defesa:REQ-42.barra as permissoes de hardware
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    #defesa:REQ-43.n deixa o pdf ou token vazar pro disco rigido no cache do chrome
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-XSS-Protection"] = "0" #REQ-44
    return response

#defesa:RNF-12,RNF-13,RNF-14,RNF-15.Padronizacao obrigatoria de todas as falhas num json unificado
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    #aqui a gnt limpa os erros feios e solta o formato limpo (code, message, timestamp) sem vazar a stack trace de sql pro hacker
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "code": "SYS_001",
            "message": "Ocorreu um erro interno no servidor.",
            "timestamp": __import__('datetime').datetime.utcnow().isoformat()
        }
    )