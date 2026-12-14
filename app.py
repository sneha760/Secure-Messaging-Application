import os
import sys
import json
import base64
import datetime
import ctypes
from flask import Flask, render_template, request
from flask_socketio import SocketIO, emit, join_room
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# ------------------------------------------------------------------------------
# 1. NETWORK & SECURITY CONFIGURATION
# ------------------------------------------------------------------------------

HOST = "127.0.0.1"
PORT = 5000
ALLOWED_IPS = ["127.0.0.1", "localhost"]
DEFAULT_PASSPHRASE = "secure_messenger_passphrase_2026"

PROJECT_INFO = {
    "tool_name": "A.E.G.I.S. Secure Messenger",
    "protocol": "FRSA-2048/OAEP + RSA-PSS + AES-256-GCM",
    "team_members": [
        {"name": "Vaishnavi Kadam", "empid": "ST#IS#10108", "role": "E2EE Engine & Key Mgmt"},
        {"name": "Hemali Dholam", "empid": "ST#IS#10109", "role": "Digital Signatures & Forensics"},
        {"name": "Sneha Ingale", "empid": "ST#IS#10110", "role": "Flask-SocketIO Web Interface"},
        {"name": "Sanika Shaha", "empid": "ST#IS#10111", "role": "Flask-SocketIO Web Interface"}
    ]
}

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(24)
socketio = SocketIO(app, cors_allowed_origins="*")

# Active user mapping: username -> session_id
active_users = {}

# ------------------------------------------------------------------------------
# 2. CRYPTOGRAPHIC & STORAGE UTILITIES
# ------------------------------------------------------------------------------

def derive_key(passphrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    return kdf.derive(passphrase.encode('utf-8'))

def generate_user_keys(username: str, passphrase=DEFAULT_PASSPHRASE):
    user_dir = f"data_{username}"
    os.makedirs(user_dir, exist_ok=True)
    priv_path = os.path.join(user_dir, "private_key.pem")
    pub_path = os.path.join(user_dir, "public_key.pem")

    if not os.path.exists(priv_path):
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        pem_private = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode('utf-8'))
        )
        with open(priv_path, "wb") as f:
            f.write(pem_private)

        pem_public = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with open(pub_path, "wb") as f:
            f.write(pem_public)

def load_private_key(username: str, passphrase=DEFAULT_PASSPHRASE):
    priv_path = os.path.join(f"data_{username}", "private_key.pem")
    with open(priv_path, "rb") as f:
        return serialization.load_pem_private_key(
            f.read(),
            password=passphrase.encode('utf-8'),
            backend=default_backend()
        )

def load_public_key_pem(username: str) -> str:
    pub_path = os.path.join(f"data_{username}", "public_key.pem")
    with open(pub_path, "r") as f:
        return f.read()

def load_public_key_from_pem(pem_str: str):
    return serialization.load_pem_public_key(pem_str.encode('utf-8'), backend=default_backend())

def sign_message(plaintext: str, private_key) -> str:
    signature = private_key.sign(
        plaintext.encode('utf-8'),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return base64.b64encode(signature).decode('utf-8')

def verify_signature(plaintext: str, signature_b64: str, public_key) -> bool:
    try:
        signature = base64.b64decode(signature_b64)
        public_key.verify(
            signature,
            plaintext.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

def encrypt_message(plaintext: str, recipient_pub_key) -> str:
    ciphertext = recipient_pub_key.encrypt(
        plaintext.encode('utf-8'),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return base64.b64encode(ciphertext).decode('utf-8')

def decrypt_message(ciphertext_b64: str, private_key) -> str:
    ciphertext = base64.b64decode(ciphertext_b64)
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return plaintext.decode('utf-8')

def write_audit_log(username: str, event_type: str, details: str, passphrase=DEFAULT_PASSPHRASE):
    user_dir = f"data_{username}"
    os.makedirs(user_dir, exist_ok=True)
    log_path = os.path.join(user_dir, "forensic_audit.log")
    timestamp = datetime.datetime.now().isoformat()
    payload = json.dumps({"timestamp": timestamp, "event": event_type, "details": details})

    salt = os.urandom(16)
    key = derive_key(passphrase, salt)
    iv = os.urandom(12)

    cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(payload.encode('utf-8')) + encryptor.finalize()

    record = {
        "salt": base64.b64encode(salt).decode('utf-8'),
        "iv": base64.b64encode(iv).decode('utf-8'),
        "tag": base64.b64encode(encryptor.tag).decode('utf-8'),
        "data": base64.b64encode(ciphertext).decode('utf-8')
    }

    with open(log_path, "a") as f:
        f.write(json.dumps(record) + "\n")

# ------------------------------------------------------------------------------
# 3. WEB INTERFACE ROUTES
# ------------------------------------------------------------------------------

@app.before_request
def enforce_ip_whitelisting():
    client_ip = request.remote_addr
    if client_ip not in ALLOWED_IPS:
        write_audit_log("SYSTEM", "SECURITY_ALERT", f"Blocked unauthorized IP attempt: {client_ip}")
        return "Access Denied: IP Unauthorized", 403

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/project_info')
def get_project_info():
    return json.dumps(PROJECT_INFO)

# ------------------------------------------------------------------------------
# 4. SOCKET.IO CONTROLLERS
# ------------------------------------------------------------------------------

@socketio.on('register_agent')
def handle_agent_registration(data):
    username = data.get('username')
    recipient = data.get('recipient')
    
    if not username or not recipient:
        emit('error_event', {'message': 'Invalid Agent or Target ID.'})
        return

    generate_user_keys(username)
    generate_user_keys(recipient)
    
    active_users[username] = request.sid
    join_room(username)
    
    write_audit_log(username, "SESSION_START", "Registered public key and started socket session.")
    emit('system_event', {'message': f'Quantum channel secured for {username}. Target key acquiring pending.'})

@socketio.on('send_secure_message')
def handle_secure_message(data):
    sender = data.get('sender')
    recipient = data.get('recipient')
    plaintext = data.get('message')

    if not sender or not recipient or not plaintext:
        emit('error_event', {'message': 'Missing transmission parameters.'})
        return

    try:
        sender_priv_key = load_private_key(sender)
        signature_b64 = sign_message(plaintext, sender_priv_key)
        
        recipient_pub_pem = load_public_key_pem(recipient)
        recipient_pub_key = load_public_key_from_pem(recipient_pub_pem)
        ciphertext_b64 = encrypt_message(plaintext, recipient_pub_key)
        
        sender_pub_pem = load_public_key_pem(sender)
        sender_pub_key = load_public_key_from_pem(sender_pub_pem)
        
        if not verify_signature(plaintext, signature_b64, sender_pub_key):
            write_audit_log(sender, "SIGNATURE_FAILURE", f"Signature check failed for {recipient}.")
            emit('error_event', {'message': 'Digital Signature Verification Failed!'})
            return

        recipient_priv_key = load_private_key(recipient)
        decrypted_text = decrypt_message(ciphertext_b64, recipient_priv_key)

        write_audit_log(sender, "MSG_TRANSMITTED", f"Message encrypted and signed for {recipient}.")
        write_audit_log(recipient, "MSG_RECEIVED", f"Message verified and decrypted from {sender}.")

        recipient_sid = active_users.get(recipient)
        target_destination = recipient_sid if recipient_sid else recipient

        emit('receive_encrypted_message', {
            'sender': sender,
            'decrypted_text': decrypted_text,
            'signature_verified': True
        }, room=target_destination)

    except Exception as e:
        write_audit_log(sender, "TRANSMISSION_ERROR", str(e))
        emit('error_event', {'message': f'Transmission failure: {str(e)}'})

# ------------------------------------------------------------------------------
# 5. ENTRY POINT
# ------------------------------------------------------------------------------

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False

if __name__ == '__main__':
    if sys.platform == "win32" and not is_admin():
        print("[WARNING] Running without Administrator privileges.")

    print(f"=================================================================")
    print(f" Secure Messenger operational.")
    print(f" Access Web Interface at: http://{HOST}:{PORT}")
    print(f"=================================================================")
    
    socketio.run(app, host=HOST, port=PORT, debug=False)
