# 🔐 API de Hashage et Chiffrement - Projet 08

## 📋 Description

API REST complète et sécurisée pour les opérations cryptographiques essentielles en sécurité informatique. Cette API fournit des services de hashage de mots de passe, de chiffrement/déchiffrement de données, et de génération de clés cryptographiques.

## 🎯 Objectifs du Projet

- **Sécurité** : Implémenter les meilleures pratiques cryptographiques
- **Polyvalence** : Support de multiples algorithmes de hashage et chiffrement  
- **Performance** : Optimisé pour les environnements de production
- **Documentation** : API complètement documentée avec OpenAPI/Swagger
- **Robustesse** : Gestion d'erreurs complète et logging détaillé

## 🚀 Fonctionnalités Principales

### 🔐 Hashage de Mots de Passe
- **bcrypt** - Algorithme recommandé pour les mots de passe
- **Argon2** - Vainqueur du Password Hashing Competition (PHC)
- **PBKDF2** - Standard NIST pour la dérivation de clés
- **Scrypt** - Résistant aux attaques par hardware spécialisé
- **SHA-256/512** - Hashage rapide (avec avertissement sécurité)

### 🔒 Chiffrement Symétrique
- **AES-256-GCM** - Chiffrement authentifié de niveau militaire
- **Génération automatique** de clés et vecteurs d'initialisation
- **Protection contre** les attaques par modification

### 🗝️ Génération de Clés
- **Clés symétriques** (128, 192, 256 bits)
- **Paires de clés RSA** (2048, 3072, 4096 bits)
- **Générateur cryptographiquement sécurisé**

### 🛡️ Sécurité
- **Authentification par clé API**
- **Validation stricte** des entrées
- **Logging complet** des opérations
- **Gestion d'erreurs** robuste

## 📦 Installation

### Prérequis
```bash
Python 3.8+
pip ou poetry pour la gestion des dépendances
```

### Installation des Dépendances
```bash
cd 08-api-hashage-chiffrement
pip install -r requirements.txt
```

### Configuration de l'Environnement
```bash
# Créer un fichier .env (optionnel)
echo "CRYPTO_API_KEY=votre_cle_api_securisee" > .env
```

## 🏃‍♂️ Utilisation

### Démarrage du Serveur
```bash
# Mode production
python crypto_api.py

# Mode développement avec auto-reload
uvicorn crypto_api:app --reload --host 0.0.0.0 --port 8000
```

### Accès à la Documentation
- **Swagger UI** : http://localhost:8000/docs
- **ReDoc** : http://localhost:8000/redoc
- **Schéma OpenAPI** : http://localhost:8000/openapi.json

### Authentification
Toutes les routes (sauf `/`, `/health`, `/algorithms`) nécessitent une authentification par Bearer Token :

```bash
curl -H "Authorization: Bearer votre_cle_api" http://localhost:8000/endpoint
```

## 🔧 Endpoints API

### 📊 Informations Générales

#### `GET /`
Point d'entrée principal avec informations sur l'API
```json
{
  "message": "API de Hashage et Chiffrement",
  "version": "1.0.0",
  "endpoints": {...}
}
```

#### `GET /health`
Vérification de l état de l'API
```json
{
  "status": "healthy",
  "timestamp": "2025-07-28T14:30:00",
  "version": "1.0.0"
}
```

#### `GET /algorithms`
Liste tous les algorithmes supportés avec leurs paramètres

### 🔐 Hashage de Mots de Passe

#### `POST /hash`
Hash un mot de passe avec l'algorithme spécifié

**Paramètres** :
```json
{
  "password": "motdepasse123",
  "algorithm": "bcrypt",
  "salt_length": 32
}
```

**Réponse** :
```json
{
  "hash": "$2b$12$...",
  "algorithm": "bcrypt",
  "salt": "...",
  "timestamp": "2025-07-28T14:30:00"
}
```

**Exemples par algorithme** :

```bash
# bcrypt (recommandé)
curl -X POST "http://localhost:8000/hash" \
  -H "Authorization: Bearer votre_cle_api" \
  -H "Content-Type: application/json" \
  -d '{"password": "test123", "algorithm": "bcrypt"}'

# Argon2 (très sécurisé)
curl -X POST "http://localhost:8000/hash" \
  -H "Authorization: Bearer votre_cle_api" \
  -H "Content-Type: application/json" \
  -d '{"password": "test123", "algorithm": "argon2"}'

# PBKDF2 (standard)
curl -X POST "http://localhost:8000/hash" \
  -H "Authorization: Bearer votre_cle_api" \
  -H "Content-Type: application/json" \
  -d '{"password": "test123", "algorithm": "pbkdf2", "salt_length": 32}'
```

#### `POST /verify`
Vérifie un mot de passe contre son hash

**Paramètres** :
```json
{
  "password": "motdepasse123",
  "hash_value": "$2b$12$...",
  "algorithm": "bcrypt"
}
```

**Réponse** :
```json
{
  "valid": true,
  "algorithm": "bcrypt",
  "timestamp": "2025-07-28T14:30:00"
}
```

### 🔒 Chiffrement/Déchiffrement

#### `POST /encrypt`
Chiffre des données

**Paramètres** :
```json
{
  "data": "Données sensibles à chiffrer",
  "algorithm": "AES-256-GCM",
  "key": "base64_encoded_key_optional"
}
```

**Réponse** :
```json
{
  "encrypted_data": "base64_encrypted_data",
  "key": "base64_encoded_key",
  "nonce": "base64_encoded_nonce",
  "tag": "base64_encoded_tag",
  "algorithm": "AES-256-GCM",
  "timestamp": "2025-07-28T14:30:00"
}
```

**Exemple** :
```bash
curl -X POST "http://localhost:8000/encrypt" \
  -H "Authorization: Bearer votre_cle_api" \
  -H "Content-Type: application/json" \
  -d '{
    "data": "Message secret à chiffrer", 
    "algorithm": "AES-256-GCM"
  }'
```

#### `POST /decrypt`
Déchiffre des données

**Paramètres** :
```json
{
  "encrypted_data": "base64_encrypted_data",
  "key": "base64_encoded_key",
  "algorithm": "AES-256-GCM",
  "nonce": "base64_encoded_nonce",
  "tag": "base64_encoded_tag"
}
```

**Réponse** :
```json
{
  "decrypted_data": "Message original",
  "algorithm": "AES-256-GCM",
  "timestamp": "2025-07-28T14:30:00"
}
```

### 🗝️ Génération de Clés

#### `POST /generate-key`
Génère une clé cryptographique

**Paramètres** :
```json
{
  "key_type": "symmetric",
  "key_size": 256
}
```

**Réponse pour clé symétrique** :
```json
{
  "key": "base64_encoded_symmetric_key",
  "key_type": "symmetric",
  "key_size": 256,
  "format": "base64",
  "timestamp": "2025-07-28T14:30:00"
}
```

**Réponse pour clés RSA** :
```json
{
  "private_key": "-----BEGIN PRIVATE KEY-----\n...",
  "public_key": "-----BEGIN PUBLIC KEY-----\n...",
  "key_type": "rsa",
  "key_size": 2048,
  "format": "PEM",
  "timestamp": "2025-07-28T14:30:00"
}
```

**Exemples** :
```bash
# Clé symétrique AES-256
curl -X POST "http://localhost:8000/generate-key" \
  -H "Authorization: Bearer votre_cle_api" \
  -H "Content-Type: application/json" \
  -d '{"key_type": "symmetric", "key_size": 256}'

# Paire de clés RSA 2048 bits
curl -X POST "http://localhost:8000/generate-key" \
  -H "Authorization: Bearer votre_cle_api" \
  -H "Content-Type: application/json" \
  -d '{"key_type": "rsa", "key_size": 2048}'
```

## 🧪 Exemples d'Utilisation Complets

### Cas d'Usage 1 : Hashage et Vérification de Mot de Passe

```python
import requests
import json

API_BASE = "http://localhost:8000"
API_KEY = "votre_cle_api"
headers = {"Authorization": f"Bearer {API_KEY}"}

# 1. Hasher un mot de passe
hash_response = requests.post(
    f"{API_BASE}/hash",
    headers=headers,
    json={
        "password": "monMotDePasseSecret123!",
        "algorithm": "bcrypt"
    }
)
hash_data = hash_response.json()
print(f"Hash créé: {hash_data['hash']}")

# 2. Vérifier le mot de passe
verify_response = requests.post(
    f"{API_BASE}/verify",
    headers=headers,
    json={
        "password": "monMotDePasseSecret123!",
        "hash_value": hash_data['hash'],
        "algorithm": "bcrypt"
    }
)
verify_data = verify_response.json()
print(f"Mot de passe valide: {verify_data['valid']}")
```

### Cas d'Usage 2 : Chiffrement de Données Sensibles

```python
import requests
import json

API_BASE = "http://localhost:8000"
API_KEY = "votre_cle_api"
headers = {"Authorization": f"Bearer {API_KEY}"}

# 1. Chiffrer des données
sensitive_data = "Numéro de carte: 1234-5678-9012-3456"
encrypt_response = requests.post(
    f"{API_BASE}/encrypt",
    headers=headers,
    json={
        "data": sensitive_data,
        "algorithm": "AES-256-GCM"
    }
)
encrypt_data = encrypt_response.json()

# 2. Déchiffrer les données
decrypt_response = requests.post(
    f"{API_BASE}/decrypt",
    headers=headers,
    json={
        "encrypted_data": encrypt_data['encrypted_data'],
        "key": encrypt_data['key'],
        "algorithm": "AES-256-GCM",
        "nonce": encrypt_data['nonce'],
        "tag": encrypt_data['tag']
    }
)
decrypt_data = decrypt_response.json()
print(f"Données déchiffrées: {decrypt_data['decrypted_data']}")
```

### Cas d'Usage 3 : Génération et Utilisation de Clés

```python
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
import base64

API_BASE = "http://localhost:8000"
API_KEY = "votre_cle_api"
headers = {"Authorization": f"Bearer {API_KEY}"}

# 1. Générer une paire de clés RSA
keygen_response = requests.post(
    f"{API_BASE}/generate-key",
    headers=headers,
    json={
        "key_type": "rsa",
        "key_size": 2048
    }
)
keys_data = keygen_response.json()

# 2. Utiliser les clés pour chiffrement RSA (exemple)
public_key = serialization.load_pem_public_key(
    keys_data['public_key'].encode('utf-8')
)
private_key = serialization.load_pem_private_key(
    keys_data['private_key'].encode('utf-8'),
    password=None
)

# Chiffrement avec clé publique
message = b"Message secret pour RSA"
encrypted = public_key.encrypt(
    message,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

# Déchiffrement avec clé privée
decrypted = private_key.decrypt(
    encrypted,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
print(f"Message déchiffré: {decrypted.decode('utf-8')}")
```

## ⚙️ Configuration Avancée

### Variables d'Environnement

```bash
# Clé API (changez en production!)
CRYPTO_API_KEY=votre_cle_api_tres_securisee

# Configuration uvicorn
HOST=0.0.0.0
PORT=8000
LOG_LEVEL=info

# Configuration bcrypt
BCRYPT_ROUNDS=12

# Configuration Argon2
ARGON2_TIME_COST=3
ARGON2_MEMORY_COST=65536
ARGON2_PARALLELISM=1
```

### Fichier de Configuration crypto_config.json

```json
{
  "security": {
    "api_key_required": true,
    "rate_limiting": {
      "enabled": true,
      "requests_per_minute": 100
    }
  },
  "algorithms": {
    "default_hash": "bcrypt",
    "default_encryption": "AES-256-GCM",
    "allowed_hash_algorithms": ["bcrypt", "argon2", "pbkdf2", "scrypt"],
    "allowed_encryption_algorithms": ["AES-256-GCM"]
  },
  "logging": {
    "level": "INFO",
    "file": "crypto_api.log",
    "max_size_mb": 100,
    "backup_count": 5
  }
}
```

## 🔒 Considérations de Sécurité

### Meilleures Pratiques Implémentées

1. **Génération de clés sécurisée** avec `secrets.token_bytes()`
2. **Validation stricte** des entrées avec Pydantic
3. **Authentification** par clé API Bearer Token
4. **Logging complet** sans exposition des données sensibles
5. **Gestion d'erreurs** sans fuite d'informations
6. **Algorithmes modernes** : bcrypt, Argon2, AES-256-GCM
7. **Protection CSRF** via tokens

### Recommandations de Déploiement

#### 🚫 Ne JAMAIS faire :
- Utiliser la clé API par défaut en production
- Logger les mots de passe ou clés en clair
- Désactiver HTTPS en production
- Utiliser SHA256/512 seuls pour les mots de passe

#### ✅ Toujours faire :
- Changer la clé API par défaut
- Utiliser HTTPS en production
- Configurer un reverse proxy (nginx, traefik)
- Limiter les tentatives de connexion
- Surveiller les logs d'accès
- Sauvegarder les clés de chiffrement de façon sécurisée

### Configuration Production

```bash
# Exemple de déploiement avec reverse proxy nginx
upstream crypto_api {
    server 127.0.0.1:8000;
}

server {
    listen 443 ssl http2;
    server_name crypto-api.votredomaine.com;
    
    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;
    
    location / {
        proxy_pass http://crypto_api;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        
        # Rate limiting
        limit_req zone=api burst=20 nodelay;
    }
}
```

## 🧪 Tests et Validation

### Lancement des Tests
```bash
# Tests unitaires
pytest test_crypto_api.py -v

# Tests avec couverture
pytest test_crypto_api.py --cov=crypto_api --cov-report=html

# Tests de performance
pytest test_crypto_api.py -k "test_performance" -v
```

### Validation des Algorithmes
```bash
# Test de tous les algorithmes
python test_crypto_api.py --test-all-algorithms

# Benchmark des performances
python test_crypto_api.py --benchmark
```

## 📈 Performance et Monitoring

### Métriques Collectées
- Temps de réponse par endpoint
- Nombre de requêtes par algorithme
- Taux d'erreur par type d'opération
- Utilisation CPU/mémoire

### Logging Structuré
```json
{
  "timestamp": "2025-07-28T14:30:00Z",
  "level": "INFO",
  "operation": "hash_password",
  "algorithm": "bcrypt",
  "duration_ms": 150,
  "status": "success"
}
```

## 🚀 Roadmap et Améliorations

### Version 1.1 (Prévue)
- [ ] Support ChaCha20-Poly1305
- [ ] Chiffrement asymétrique RSA intégré
- [ ] Rate limiting par IP
- [ ] Métriques Prometheus
- [ ] Cache Redis pour les clés fréquentes

### Version 1.2 (Future)
- [ ] Stockage sécurisé de clés (HSM)
- [ ] Audit trail complet
- [ ] Support ECDSA/ECDH
- [ ] API batch pour traitement en masse
- [ ] Interface d'administration web

## 🆘 Dépannage

### Problèmes Courants

#### Erreur d'authentification
```json
{"detail": "Clé API invalide"}
```
**Solution** : Vérifiez que l'en-tête Authorization contient `Bearer votre_cle_api`

#### Erreur de validation
```json
{"detail": "Algorithm must be one of: ['bcrypt', 'argon2', ...]"}
```
**Solution** : Utilisez un algorithme supporté (voir `/algorithms`)

#### Erreur de déchiffrement
```json
{"detail": "Erreur de déchiffrement: Invalid tag"}
```
**Solution** : Vérifiez que tous les paramètres (key, nonce, tag) sont corrects

### Debugging Mode
```bash
# Mode debug avec logs détaillés
LOG_LEVEL=DEBUG python crypto_api.py
```

## 📚 Références et Documentation

### Standards Cryptographiques
- [NIST SP 800-132](https://csrc.nist.gov/publications/detail/sp/800-132/final) - PBKDF2
- [RFC 7914](https://tools.ietf.org/html/rfc7914) - Scrypt
- [RFC 3610](https://tools.ietf.org/html/rfc3610) - AES-GCM
- [Password Hashing Competition](https://password-hashing.net/) - Argon2

### Librairies Utilisées
- [FastAPI](https://fastapi.tiangolo.com/) - Framework web moderne
- [Cryptography](https://cryptography.io/) - Primitives cryptographiques
- [bcrypt](https://github.com/pyca/bcrypt/) - Hashage bcrypt
- [argon2-cffi](https://argon2-cffi.readthedocs.io/) - Hashage Argon2

## 👥 Contribution et Support

### Contribution
Les contributions sont les bienvenues ! Merci de :
1. Fork le projet
2. Créer une branche feature
3. Commiter vos changements
4. Pousser vers la branche
5. Ouvrir une Pull Request

### Support
Pour toute question ou problème :
- 📧 Email : support@crypto-api.com
- 🐛 Issues : GitHub Issues
- 📖 Wiki : Documentation détaillée

---

## 📄 Licence

Ce projet est sous licence MIT. Voir le fichier `LICENSE` pour plus de détails.

---

**🔐 API de Hashage et Chiffrement - Sécurité Informatique Niveau Intermédiaire**  
*Développé avec ❤️ pour l'apprentissage de la cryptographie appliquée*