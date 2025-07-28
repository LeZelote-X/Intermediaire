#!/usr/bin/env python3
"""
API de Hashage et Chiffrement - Projet 08
Système complet d'API REST pour les opérations cryptographiques
Auteur: Système de Sécurité Informatique
Date: Juillet 2025
"""

import os
import base64
import hashlib
import hmac
import secrets
import logging
from typing import Optional, Dict, Any, List
from datetime import datetime, timedelta
import json

from fastapi import FastAPI, HTTPException, Depends, status, Security
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, validator
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
import bcrypt
import argon2
import uvicorn

# Configuration du logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('crypto_api.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Configuration de l'application
app = FastAPI(
    title="API de Hashage et Chiffrement",
    description="API REST complète pour les opérations cryptographiques sécurisées",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# Configuration CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Sécurité API
security = HTTPBearer()
API_KEY = os.getenv("CRYPTO_API_KEY", "secure_api_key_change_in_production")

# Modèles Pydantic
class HashRequest(BaseModel):
    """Modèle pour les requêtes de hashage"""
    password: str = Field(..., min_length=1, max_length=1000, description="Mot de passe à hasher")
    algorithm: str = Field(default="bcrypt", description="Algorithme de hashage (bcrypt, argon2, pbkdf2, scrypt)")
    salt_length: int = Field(default=32, ge=16, le=64, description="Longueur du salt en bytes")
    
    @validator('algorithm')
    def validate_algorithm(cls, v):
        allowed = ['bcrypt', 'argon2', 'pbkdf2', 'scrypt', 'sha256', 'sha512']
        if v not in allowed:
            raise ValueError(f'Algorithm must be one of: {allowed}')
        return v

class VerifyHashRequest(BaseModel):
    """Modèle pour la vérification de hash"""
    password: str = Field(..., min_length=1, max_length=1000)
    hash_value: str = Field(..., min_length=1, description="Hash à vérifier")
    algorithm: str = Field(..., description="Algorithme utilisé pour le hash")

class EncryptRequest(BaseModel):
    """Modèle pour les requêtes de chiffrement"""
    data: str = Field(..., min_length=1, description="Données à chiffrer")
    algorithm: str = Field(default="AES-256-GCM", description="Algorithme de chiffrement")
    key: Optional[str] = Field(None, description="Clé de chiffrement (base64). Si non fournie, sera générée")
    
    @validator('algorithm')
    def validate_algorithm(cls, v):
        allowed = ['AES-256-GCM', 'AES-256-CBC', 'AES-128-GCM', 'ChaCha20-Poly1305']
        if v not in allowed:
            raise ValueError(f'Algorithm must be one of: {allowed}')
        return v

class DecryptRequest(BaseModel):
    """Modèle pour les requêtes de déchiffrement"""
    encrypted_data: str = Field(..., description="Données chiffrées (base64)")
    key: str = Field(..., description="Clé de déchiffrement (base64)")
    algorithm: str = Field(..., description="Algorithme utilisé")
    iv: Optional[str] = Field(None, description="Vecteur d'initialisation (base64)")
    nonce: Optional[str] = Field(None, description="Nonce pour GCM (base64)")
    tag: Optional[str] = Field(None, description="Tag d'authentification pour GCM (base64)")

class KeyGenerationRequest(BaseModel):
    """Modèle pour la génération de clés"""
    key_type: str = Field(..., description="Type de clé (symmetric, rsa, ecdsa)")
    key_size: int = Field(default=256, description="Taille de la clé en bits")
    
    @validator('key_type')
    def validate_key_type(cls, v):
        allowed = ['symmetric', 'rsa', 'ecdsa']
        if v not in allowed:
            raise ValueError(f'Key type must be one of: {allowed}')
        return v
    
    @validator('key_size')
    def validate_key_size(cls, v, values):
        if values.get('key_type') == 'symmetric' and v not in [128, 192, 256]:
            raise ValueError('Symmetric key size must be 128, 192, or 256 bits')
        elif values.get('key_type') == 'rsa' and v not in [2048, 3072, 4096]:
            raise ValueError('RSA key size must be 2048, 3072, or 4096 bits')
        return v

# Classes de service
class CryptoService:
    """Service principal pour les opérations cryptographiques"""
    
    @staticmethod
    def generate_salt(length: int = 32) -> bytes:
        """Génère un salt cryptographiquement sécurisé"""
        return secrets.token_bytes(length)
    
    @staticmethod
    def hash_password_bcrypt(password: str, salt_rounds: int = 12) -> tuple:
        """Hash un mot de passe avec bcrypt"""
        try:
            salt = bcrypt.gensalt(rounds=salt_rounds)
            hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
            return hashed.decode('utf-8'), salt.decode('utf-8')
        except Exception as e:
            logger.error(f"Erreur bcrypt: {e}")
            raise HTTPException(status_code=500, detail=f"Erreur de hashage bcrypt: {str(e)}")
    
    @staticmethod
    def hash_password_argon2(password: str) -> tuple:
        """Hash un mot de passe avec Argon2"""
        try:
            ph = argon2.PasswordHasher(
                time_cost=3,  # 3 iterations
                memory_cost=65536,  # 64 MB
                parallelism=1,  # 1 thread
                hash_len=32,  # 32 bytes hash
                salt_len=16   # 16 bytes salt
            )
            hashed = ph.hash(password)
            return hashed, "argon2"
        except Exception as e:
            logger.error(f"Erreur argon2: {e}")
            raise HTTPException(status_code=500, detail=f"Erreur de hashage argon2: {str(e)}")
    
    @staticmethod
    def hash_password_pbkdf2(password: str, salt_length: int = 32) -> tuple:
        """Hash un mot de passe avec PBKDF2"""
        try:
            salt = CryptoService.generate_salt(salt_length)
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
                backend=default_backend()
            )
            key = kdf.derive(password.encode('utf-8'))
            
            # Combiner salt et hash pour stockage
            stored_hash = base64.b64encode(salt + key).decode('utf-8')
            return stored_hash, base64.b64encode(salt).decode('utf-8')
        except Exception as e:
            logger.error(f"Erreur PBKDF2: {e}")
            raise HTTPException(status_code=500, detail=f"Erreur de hashage PBKDF2: {str(e)}")
    
    @staticmethod
    def hash_password_scrypt(password: str, salt_length: int = 32) -> tuple:
        """Hash un mot de passe avec Scrypt"""
        try:
            salt = CryptoService.generate_salt(salt_length)
            kdf = Scrypt(
                length=32,
                salt=salt,
                n=2**14,  # CPU cost parameter
                r=8,      # Block size parameter
                p=1,      # Parallelization parameter
                backend=default_backend()
            )
            key = kdf.derive(password.encode('utf-8'))
            
            # Combiner salt et hash pour stockage
            stored_hash = base64.b64encode(salt + key).decode('utf-8')
            return stored_hash, base64.b64encode(salt).decode('utf-8')
        except Exception as e:
            logger.error(f"Erreur Scrypt: {e}")
            raise HTTPException(status_code=500, detail=f"Erreur de hashage Scrypt: {str(e)}")
    
    @staticmethod
    def verify_bcrypt(password: str, hashed: str) -> bool:
        """Vérifie un mot de passe avec bcrypt"""
        try:
            return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))
        except Exception as e:
            logger.error(f"Erreur vérification bcrypt: {e}")
            return False
    
    @staticmethod
    def verify_argon2(password: str, hashed: str) -> bool:
        """Vérifie un mot de passe avec Argon2"""
        try:
            ph = argon2.PasswordHasher()
            ph.verify(hashed, password)
            return True
        except argon2.exceptions.VerifyMismatchError:
            return False
        except Exception as e:
            logger.error(f"Erreur vérification argon2: {e}")
            return False
    
    @staticmethod
    def encrypt_aes_gcm(data: str, key: bytes = None) -> Dict[str, str]:
        """Chiffre des données avec AES-256-GCM"""
        try:
            if key is None:
                key = secrets.token_bytes(32)  # 256-bit key
            
            # Génération du nonce (12 bytes pour GCM)
            nonce = secrets.token_bytes(12)
            
            # Chiffrement
            cipher = Cipher(algorithms.AES(key), modes.GCM(nonce), backend=default_backend())
            encryptor = cipher.encryptor()
            ciphertext = encryptor.update(data.encode('utf-8')) + encryptor.finalize()
            
            return {
                'encrypted_data': base64.b64encode(ciphertext).decode('utf-8'),
                'key': base64.b64encode(key).decode('utf-8'),
                'nonce': base64.b64encode(nonce).decode('utf-8'),
                'tag': base64.b64encode(encryptor.tag).decode('utf-8'),
                'algorithm': 'AES-256-GCM'
            }
        except Exception as e:
            logger.error(f"Erreur chiffrement AES-GCM: {e}")
            raise HTTPException(status_code=500, detail=f"Erreur de chiffrement: {str(e)}")
    
    @staticmethod
    def decrypt_aes_gcm(encrypted_data: str, key: str, nonce: str, tag: str) -> str:
        """Déchiffre des données avec AES-256-GCM"""
        try:
            # Décoder les données base64
            key_bytes = base64.b64decode(key)
            nonce_bytes = base64.b64decode(nonce)
            tag_bytes = base64.b64decode(tag)
            ciphertext = base64.b64decode(encrypted_data)
            
            # Déchiffrement
            cipher = Cipher(algorithms.AES(key_bytes), modes.GCM(nonce_bytes, tag_bytes), backend=default_backend())
            decryptor = cipher.decryptor()
            plaintext = decryptor.update(ciphertext) + decryptor.finalize()
            
            return plaintext.decode('utf-8')
        except Exception as e:
            logger.error(f"Erreur déchiffrement AES-GCM: {e}")
            raise HTTPException(status_code=500, detail=f"Erreur de déchiffrement: {str(e)}")
    
    @staticmethod
    def generate_symmetric_key(size: int = 256) -> str:
        """Génère une clé symétrique"""
        try:
            key_size = size // 8  # Conversion bits vers bytes
            key = secrets.token_bytes(key_size)
            return base64.b64encode(key).decode('utf-8')
        except Exception as e:
            logger.error(f"Erreur génération clé symétrique: {e}")
            raise HTTPException(status_code=500, detail=f"Erreur de génération de clé: {str(e)}")
    
    @staticmethod
    def generate_rsa_keypair(key_size: int = 2048) -> Dict[str, str]:
        """Génère une paire de clés RSA"""
        try:
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=key_size,
                backend=default_backend()
            )
            public_key = private_key.public_key()
            
            # Sérialisation des clés
            private_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
            
            public_pem = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            
            return {
                'private_key': private_pem.decode('utf-8'),
                'public_key': public_pem.decode('utf-8')
            }
        except Exception as e:
            logger.error(f"Erreur génération RSA: {e}")
            raise HTTPException(status_code=500, detail=f"Erreur de génération RSA: {str(e)}")

# Authentification
def verify_api_key(credentials: HTTPAuthorizationCredentials = Security(security)):
    """Vérifie la clé API"""
    if credentials.credentials != API_KEY:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Clé API invalide",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return credentials.credentials

# Routes API
@app.get("/")
async def root():
    """Point d'entrée principal de l'API"""
    return {
        "message": "API de Hashage et Chiffrement",
        "version": "1.0.0",
        "endpoints": {
            "documentation": "/docs",
            "health": "/health",
            "hash": "/hash",
            "verify": "/verify",
            "encrypt": "/encrypt",
            "decrypt": "/decrypt",
            "generate-key": "/generate-key"
        }
    }

@app.get("/health")
async def health_check():
    """Vérification de l'état de l'API"""
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "version": "1.0.0"
    }

@app.post("/hash")
async def hash_password(request: HashRequest, api_key: str = Depends(verify_api_key)):
    """Hash un mot de passe avec l'algorithme spécifié"""
    try:
        logger.info(f"Requête de hashage avec algorithme: {request.algorithm}")
        
        if request.algorithm == "bcrypt":
            hashed, salt = CryptoService.hash_password_bcrypt(request.password)
            return {
                "hash": hashed,
                "algorithm": "bcrypt",
                "salt": salt,
                "timestamp": datetime.now().isoformat()
            }
        
        elif request.algorithm == "argon2":
            hashed, salt = CryptoService.hash_password_argon2(request.password)
            return {
                "hash": hashed,
                "algorithm": "argon2",
                "salt": salt,
                "timestamp": datetime.now().isoformat()
            }
        
        elif request.algorithm == "pbkdf2":
            hashed, salt = CryptoService.hash_password_pbkdf2(request.password, request.salt_length)
            return {
                "hash": hashed,
                "algorithm": "pbkdf2",
                "salt": salt,
                "timestamp": datetime.now().isoformat()
            }
        
        elif request.algorithm == "scrypt":
            hashed, salt = CryptoService.hash_password_scrypt(request.password, request.salt_length)
            return {
                "hash": hashed,
                "algorithm": "scrypt",
                "salt": salt,
                "timestamp": datetime.now().isoformat()
            }
        
        elif request.algorithm in ["sha256", "sha512"]:
            # Hash simple (non recommandé pour les mots de passe)
            salt = CryptoService.generate_salt(request.salt_length)
            if request.algorithm == "sha256":
                hash_obj = hashlib.sha256()
            else:
                hash_obj = hashlib.sha512()
            
            hash_obj.update(salt)
            hash_obj.update(request.password.encode('utf-8'))
            hashed = base64.b64encode(salt + hash_obj.digest()).decode('utf-8')
            
            return {
                "hash": hashed,
                "algorithm": request.algorithm,
                "salt": base64.b64encode(salt).decode('utf-8'),
                "warning": "SHA sans salt fort n'est pas recommandé pour les mots de passe",
                "timestamp": datetime.now().isoformat()
            }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Erreur lors du hashage: {e}")
        raise HTTPException(status_code=500, detail=f"Erreur interne: {str(e)}")

@app.post("/verify")
async def verify_hash(request: VerifyHashRequest, api_key: str = Depends(verify_api_key)):
    """Vérifie un mot de passe contre son hash"""
    try:
        logger.info(f"Vérification de hash avec algorithme: {request.algorithm}")
        
        if request.algorithm == "bcrypt":
            is_valid = CryptoService.verify_bcrypt(request.password, request.hash_value)
        elif request.algorithm == "argon2":
            is_valid = CryptoService.verify_argon2(request.password, request.hash_value)
        else:
            # Pour PBKDF2, Scrypt, SHA - vérification manuelle nécessaire
            return {
                "error": f"Vérification automatique non implémentée pour {request.algorithm}",
                "suggestion": "Utilisez le endpoint /hash pour générer un nouveau hash et comparer"
            }
        
        return {
            "valid": is_valid,
            "algorithm": request.algorithm,
            "timestamp": datetime.now().isoformat()
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Erreur lors de la vérification: {e}")
        raise HTTPException(status_code=500, detail=f"Erreur interne: {str(e)}")

@app.post("/encrypt")
async def encrypt_data(request: EncryptRequest, api_key: str = Depends(verify_api_key)):
    """Chiffre des données avec l'algorithme spécifié"""
    try:
        logger.info(f"Requête de chiffrement avec algorithme: {request.algorithm}")
        
        key_bytes = None
        if request.key:
            key_bytes = base64.b64decode(request.key)
        
        if request.algorithm == "AES-256-GCM":
            result = CryptoService.encrypt_aes_gcm(request.data, key_bytes)
            result["timestamp"] = datetime.now().isoformat()
            return result
        else:
            raise HTTPException(status_code=400, detail=f"Algorithme {request.algorithm} non supporté")
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Erreur lors du chiffrement: {e}")
        raise HTTPException(status_code=500, detail=f"Erreur interne: {str(e)}")

@app.post("/decrypt")
async def decrypt_data(request: DecryptRequest, api_key: str = Depends(verify_api_key)):
    """Déchiffre des données"""
    try:
        logger.info(f"Requête de déchiffrement avec algorithme: {request.algorithm}")
        
        if request.algorithm == "AES-256-GCM":
            if not all([request.nonce, request.tag]):
                raise HTTPException(status_code=400, detail="Nonce et tag requis pour AES-GCM")
            
            decrypted = CryptoService.decrypt_aes_gcm(
                request.encrypted_data,
                request.key,
                request.nonce,
                request.tag
            )
            
            return {
                "decrypted_data": decrypted,
                "algorithm": request.algorithm,
                "timestamp": datetime.now().isoformat()
            }
        else:
            raise HTTPException(status_code=400, detail=f"Algorithme {request.algorithm} non supporté")
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Erreur lors du déchiffrement: {e}")
        raise HTTPException(status_code=500, detail=f"Erreur interne: {str(e)}")

@app.post("/generate-key")
async def generate_key(request: KeyGenerationRequest, api_key: str = Depends(verify_api_key)):
    """Génère une clé cryptographique"""
    try:
        logger.info(f"Génération de clé: {request.key_type} - {request.key_size} bits")
        
        if request.key_type == "symmetric":
            key = CryptoService.generate_symmetric_key(request.key_size)
            return {
                "key": key,
                "key_type": "symmetric",
                "key_size": request.key_size,
                "format": "base64",
                "timestamp": datetime.now().isoformat()
            }
        
        elif request.key_type == "rsa":
            keypair = CryptoService.generate_rsa_keypair(request.key_size)
            return {
                "private_key": keypair["private_key"],
                "public_key": keypair["public_key"],
                "key_type": "rsa",
                "key_size": request.key_size,
                "format": "PEM",
                "timestamp": datetime.now().isoformat()
            }
        
        else:
            raise HTTPException(status_code=400, detail=f"Type de clé {request.key_type} non supporté")
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Erreur lors de la génération de clé: {e}")
        raise HTTPException(status_code=500, detail=f"Erreur interne: {str(e)}")

@app.get("/algorithms")
async def list_algorithms():
    """Liste tous les algorithmes supportés"""
    return {
        "hash_algorithms": {
            "bcrypt": {
                "description": "Algorithme de hashage sécurisé basé sur Blowfish",
                "recommended": True,
                "parameters": ["salt_rounds"]
            },
            "argon2": {
                "description": "Algorithme de hashage moderne, vainqueur du concours PHC",
                "recommended": True,
                "parameters": ["time_cost", "memory_cost", "parallelism"]
            },
            "pbkdf2": {
                "description": "Password-Based Key Derivation Function 2",
                "recommended": True,
                "parameters": ["iterations", "salt_length"]
            },
            "scrypt": {
                "description": "Fonction de dérivation de clé résistante aux attaques par hardware",
                "recommended": True,
                "parameters": ["n", "r", "p", "salt_length"]
            },
            "sha256": {
                "description": "SHA-256 (non recommandé seul pour les mots de passe)",
                "recommended": False,
                "parameters": ["salt_length"]
            },
            "sha512": {
                "description": "SHA-512 (non recommandé seul pour les mots de passe)",
                "recommended": False,
                "parameters": ["salt_length"]
            }
        },
        "encryption_algorithms": {
            "AES-256-GCM": {
                "description": "Advanced Encryption Standard 256-bit en mode GCM",
                "recommended": True,
                "key_size": 256,
                "authenticated": True
            }
        },
        "key_types": {
            "symmetric": {
                "description": "Clés symétriques pour chiffrement AES",
                "sizes": [128, 192, 256]
            },
            "rsa": {
                "description": "Paires de clés RSA pour chiffrement asymétrique",
                "sizes": [2048, 3072, 4096]
            }
        }
    }

# Gestion des erreurs globales
@app.exception_handler(ValueError)
async def value_error_handler(request, exc):
    logger.error(f"Erreur de validation: {exc}")
    return HTTPException(status_code=400, detail=str(exc))

@app.exception_handler(Exception)
async def general_exception_handler(request, exc):
    logger.error(f"Erreur inattendue: {exc}")
    return HTTPException(status_code=500, detail="Erreur interne du serveur")

if __name__ == "__main__":
    # Configuration pour le développement
    uvicorn.run(
        "crypto_api:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )