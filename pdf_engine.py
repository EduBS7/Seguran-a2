import hashlib
from fastapi import UploadFile, HTTPException

class PDFSecurityEngine:
    async def validate_and_hash(self, file: UploadFile) -> str:
        #defesa:REQ-61.verifica tamanho maximo limitando leitura a 20MB. se passar, corta
        contents = await file.read(20 * 1024 * 1024 + 1)
        if len(contents) > 20 * 1024 * 1024:
            raise HTTPException(status_code=400, detail={"code": "DOC_001", "message": "Ficheiro excede limite de 20MB"})
            
        #defesa:REQ-60.verifica os magic bytes na cabeca do ficheiro p garantir q eh PDF msm e n executavel forcado
        if not contents.startswith(b"%PDF-"):
            raise HTTPException(status_code=400, detail={"code": "DOC_002", "message": "O ficheiro não é um PDF válido"})
            
        #defesa:REQ-63.heuristica basica p vetar javascript embutido antes de repassar p biblioteca de parser
        if b"/JS" in contents or b"/JavaScript" in contents:
            raise HTTPException(status_code=400, detail={"code": "DOC_003", "message": "PDF contém código ativo não permitido"})
            
        return hashlib.sha256(contents).hexdigest()

    def sign_document(self, pdf_bytes: bytes, user_priv_key_pem: str, coords: tuple):
        #defesa:REQ-46.aqui entraria a lib "pyHanko" pra assinar no padrao ISO 32000
        #o pyhanko usa a rsa_priv_encrypted do user (desbloqueada pela senha q ele digitou) p embutir a PKCS7 dentro dos bytes do pdf
        
        #defesa:REQ-47.a lib tb insere o selo visual (nome, utc timestamp, e hash) nas coords(x,y)
        
        #retorna os novos bytes assinados, o novo hash e limpa a chave da ram
        signed_bytes = b"%PDF-signed-fake"
        new_hash = hashlib.sha256(signed_bytes).hexdigest()
        return signed_bytes, new_hash