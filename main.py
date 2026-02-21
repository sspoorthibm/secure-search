from fastapi import FastAPI
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Hash import HMAC, SHA256
import base64

app = FastAPI()

AES_KEY = b'12345678901234567890123456789012'
HMAC_KEY = b'12345678901234567890123456789012'

database = {}
secure_index = {}

def encrypt_data(data):
    cipher = AES.new(AES_KEY, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(data.encode())
    return {
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "nonce": base64.b64encode(cipher.nonce).decode(),
        "tag": base64.b64encode(tag).decode()
    }

def decrypt_data(enc_data):
    cipher = AES.new(AES_KEY, AES.MODE_EAX, nonce=base64.b64decode(enc_data["nonce"]))
    plaintext = cipher.decrypt_and_verify(
        base64.b64decode(enc_data["ciphertext"]),
        base64.b64decode(enc_data["tag"])
    )
    return plaintext.decode()

def generate_token(keyword):
    h = HMAC.new(HMAC_KEY, digestmod=SHA256)
    h.update(keyword.encode())
    return h.hexdigest()

@app.post("/upload/")
def upload(doc_id: str, content: str):
    encrypted = encrypt_data(content)
    database[doc_id] = encrypted

    words = content.lower().split()
    for word in words:
        token = generate_token(word)
        if token not in secure_index:
            secure_index[token] = []
        secure_index[token].append(doc_id)

    return {"message": "Document encrypted successfully"}

@app.get("/search/")
def search(keyword: str):
    token = generate_token(keyword.lower())

    if token not in secure_index:
        return {"results": []}

    results = []
    for doc_id in secure_index[token]:
        encrypted_doc = database[doc_id]
        decrypted_doc = decrypt_data(encrypted_doc)
        results.append({"doc_id": doc_id, "content": decrypted_doc})

    return {"results": results}