#!/usr/bin/env python3
"""
Tests Complets et Approfondis - API de Hashage et Chiffrement
Projet 08 - Sécurité Informatique Intermédiaire

Suite de tests exhaustive couvrant tous les aspects de l'API :
- Tests unitaires pour chaque fonction
- Tests d'intégration API
- Tests de sécurité
- Tests de performance  
- Tests de robustesse
- Tests de cas limites
"""

import pytest
import asyncio
import time
import base64
import json
import hashlib
import secrets
import threading
from typing import Dict, List, Any
from concurrent.futures import ThreadPoolExecutor
import statistics

import httpx
from fastapi.testclient import TestClient
import bcrypt
import argon2
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# Import de l'application
from crypto_api import app, CryptoService

# Configuration des tests
TEST_API_KEY = "secure_api_key_change_in_production"
INVALID_API_KEY = "invalid_key"

class TestConfig:
    """Configuration centralisée pour les tests"""
    API_KEY = TEST_API_KEY
    BASE_URL = "http://testserver"
    PERFORMANCE_ITERATIONS = 100
    STRESS_TEST_THREADS = 10
    STRESS_TEST_REQUESTS = 1000

@pytest.fixture
def client():
    """Client de test FastAPI"""
    return TestClient(app)

@pytest.fixture
def auth_headers():
    """Headers d'authentification valides"""
    return {"Authorization": f"Bearer {TEST_API_KEY}"}

@pytest.fixture
def invalid_auth_headers():
    """Headers d'authentification invalides"""
    return {"Authorization": f"Bearer {INVALID_API_KEY}"}

@pytest.fixture
def sample_passwords():
    """Mots de passe d'exemple pour les tests"""
    return [
        "password123",
        "MoTdEpAsSeCoMpLeXe!@#123",
        "简单密码",  # Caractères unicode
        "a" * 100,   # Mot de passe long
        "1",         # Mot de passe très court
        "password with spaces",
        "special!@#$%^&*()chars",
        "123456789012345678901234567890" * 10  # Très long
    ]

@pytest.fixture
def sample_data():
    """Données d'exemple pour le chiffrement"""
    return [
        "Simple text message",
        "Message avec caractères spéciaux: àáâãäåæçèéêë",
        "Unicode: 你好世界 🌍 🔐",
        "A" * 1000,  # Données longues
        "",          # Chaîne vide
        json.dumps({"key": "value", "number": 123}),  # JSON
        "Multi\nline\ntext\nwith\nbreaks",
        "Binary-like data: " + "\x00\x01\x02\x03",
    ]

class TestAuthentication:
    """Tests d'authentification et sécurité"""
    
    def test_no_auth_protected_endpoints(self, client):
        """Test que les endpoints protégés rejettent les requêtes sans auth"""
        protected_endpoints = [
            ("/hash", "POST", {"password": "test", "algorithm": "bcrypt"}),
            ("/verify", "POST", {"password": "test", "hash_value": "hash", "algorithm": "bcrypt"}),
            ("/encrypt", "POST", {"data": "test", "algorithm": "AES-256-GCM"}),
            ("/decrypt", "POST", {"encrypted_data": "data", "key": "key", "algorithm": "AES-256-GCM"}),
            ("/generate-key", "POST", {"key_type": "symmetric", "key_size": 256}),
        ]
        
        for endpoint, method, data in protected_endpoints:
            if method == "POST":
                response = client.post(endpoint, json=data)
            else:
                response = client.get(endpoint)
            
            assert response.status_code == 403, f"Endpoint {endpoint} devrait être protégé"
            assert "Not authenticated" in response.text or "Forbidden" in response.text
    
    def test_invalid_auth_protected_endpoints(self, client, invalid_auth_headers):
        """Test que les endpoints rejettent les clés API invalides"""
        protected_endpoints = [
            ("/hash", "POST", {"password": "test", "algorithm": "bcrypt"}),
            ("/verify", "POST", {"password": "test", "hash_value": "hash", "algorithm": "bcrypt"}),
            ("/encrypt", "POST", {"data": "test", "algorithm": "AES-256-GCM"}),
            ("/decrypt", "POST", {"encrypted_data": "data", "key": "key", "algorithm": "AES-256-GCM"}),
            ("/generate-key", "POST", {"key_type": "symmetric", "key_size": 256}),
        ]
        
        for endpoint, method, data in protected_endpoints:
            if method == "POST":
                response = client.post(endpoint, json=data, headers=invalid_auth_headers)
            else:
                response = client.get(endpoint, headers=invalid_auth_headers)
            
            assert response.status_code == 401, f"Endpoint {endpoint} devrait rejeter les clés invalides"
            assert "Clé API invalide" in response.json()["detail"]
    
    def test_valid_auth(self, client, auth_headers):
        """Test que l'authentification valide fonctionne"""
        response = client.post(
            "/hash",
            json={"password": "test", "algorithm": "bcrypt"},
            headers=auth_headers
        )
        assert response.status_code == 200
        assert "hash" in response.json()

class TestBasicEndpoints:
    """Tests des endpoints de base"""
    
    def test_root_endpoint(self, client):
        """Test du endpoint racine"""
        response = client.get("/")
        assert response.status_code == 200
        data = response.json()
        assert data["message"] == "API de Hashage et Chiffrement"
        assert data["version"] == "1.0.0"
        assert "endpoints" in data
    
    def test_health_endpoint(self, client):
        """Test du endpoint de santé"""
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "timestamp" in data
        assert data["version"] == "1.0.0"
    
    def test_algorithms_endpoint(self, client):
        """Test du endpoint listant les algorithmes"""
        response = client.get("/algorithms")
        assert response.status_code == 200
        data = response.json()
        
        # Vérifier la structure
        assert "hash_algorithms" in data
        assert "encryption_algorithms" in data
        assert "key_types" in data
        
        # Vérifier les algorithmes de hash
        hash_algos = data["hash_algorithms"]
        expected_hash_algos = ["bcrypt", "argon2", "pbkdf2", "scrypt", "sha256", "sha512"]
        for algo in expected_hash_algos:
            assert algo in hash_algos
        
        # Vérifier les algorithmes de chiffrement
        assert "AES-256-GCM" in data["encryption_algorithms"]
        
        # Vérifier les types de clés
        key_types = data["key_types"]
        assert "symmetric" in key_types
        assert "rsa" in key_types

class TestHashingFunctionality:
    """Tests approfondis des fonctions de hashage"""
    
    def test_bcrypt_hashing(self, client, auth_headers, sample_passwords):
        """Test complet du hashage bcrypt"""
        for password in sample_passwords:
            if len(password) <= 72:  # bcrypt limite à 72 caractères
                response = client.post(
                    "/hash",
                    json={"password": password, "algorithm": "bcrypt"},
                    headers=auth_headers
                )
                assert response.status_code == 200
                data = response.json()
                
                # Vérifier la structure de la réponse
                assert "hash" in data
                assert "algorithm" in data
                assert "salt" in data
                assert "timestamp" in data
                assert data["algorithm"] == "bcrypt"
                
                # Vérifier que le hash commence par $2b$
                assert data["hash"].startswith("$2b$")
                
                # Vérifier que le hash peut être vérifié
                verify_response = client.post(
                    "/verify",
                    json={
                        "password": password,
                        "hash_value": data["hash"],
                        "algorithm": "bcrypt"
                    },
                    headers=auth_headers
                )
                assert verify_response.status_code == 200
                assert verify_response.json()["valid"] == True
    
    def test_argon2_hashing(self, client, auth_headers, sample_passwords):
        """Test complet du hashage Argon2"""
        for password in sample_passwords:
            response = client.post(
                "/hash",
                json={"password": password, "algorithm": "argon2"},
                headers=auth_headers
            )
            assert response.status_code == 200
            data = response.json()
            
            # Vérifier la structure
            assert "hash" in data
            assert data["algorithm"] == "argon2"
            
            # Vérifier que le hash contient les paramètres Argon2
            assert "$argon2" in data["hash"]
            
            # Test de vérification
            verify_response = client.post(
                "/verify",
                json={
                    "password": password,
                    "hash_value": data["hash"],
                    "algorithm": "argon2"
                },
                headers=auth_headers
            )
            assert verify_response.status_code == 200
            assert verify_response.json()["valid"] == True
    
    def test_pbkdf2_hashing(self, client, auth_headers, sample_passwords):
        """Test complet du hashage PBKDF2"""
        for password in sample_passwords:
            for salt_length in [16, 32, 64]:
                response = client.post(
                    "/hash",
                    json={
                        "password": password,
                        "algorithm": "pbkdf2",
                        "salt_length": salt_length
                    },
                    headers=auth_headers
                )
                assert response.status_code == 200
                data = response.json()
                
                assert "hash" in data
                assert data["algorithm"] == "pbkdf2"
                assert "salt" in data
                
                # Vérifier que le hash est en base64
                try:
                    base64.b64decode(data["hash"])
                    base64.b64decode(data["salt"])
                except Exception:
                    pytest.fail("Hash ou salt PBKDF2 mal encodé en base64")
    
    def test_scrypt_hashing(self, client, auth_headers, sample_passwords):
        """Test complet du hashage Scrypt"""
        for password in sample_passwords:
            response = client.post(
                "/hash",
                json={"password": password, "algorithm": "scrypt"},
                headers=auth_headers
            )
            assert response.status_code == 200
            data = response.json()
            
            assert "hash" in data
            assert data["algorithm"] == "scrypt"
            assert "salt" in data
            
            # Vérifier que le hash est en base64
            try:
                base64.b64decode(data["hash"])
                base64.b64decode(data["salt"])
            except Exception:
                pytest.fail("Hash ou salt Scrypt mal encodé en base64")
    
    def test_sha_hashing_with_warnings(self, client, auth_headers):
        """Test des algorithmes SHA avec vérification des avertissements"""
        for algorithm in ["sha256", "sha512"]:
            response = client.post(
                "/hash",
                json={"password": "testpassword", "algorithm": algorithm},
                headers=auth_headers
            )
            assert response.status_code == 200
            data = response.json()
            
            assert "hash" in data
            assert data["algorithm"] == algorithm
            assert "warning" in data
            assert "non recommandé" in data["warning"] or "recommandé" in data["warning"]
    
    def test_hash_consistency(self, client, auth_headers):
        """Test que le même mot de passe produit des hashs différents (sauf SHA)"""
        password = "consistency_test_password"
        
        # Pour bcrypt et argon2, les hashs doivent être différents (salts aléatoires)
        for algorithm in ["bcrypt", "argon2"]:
            hashes = []
            for _ in range(5):
                response = client.post(
                    "/hash",
                    json={"password": password, "algorithm": algorithm},
                    headers=auth_headers
                )
                assert response.status_code == 200
                hashes.append(response.json()["hash"])
            
            # Tous les hashs doivent être différents
            assert len(set(hashes)) == len(hashes), f"Les hashs {algorithm} devraient être uniques"
    
    def test_invalid_hash_algorithms(self, client, auth_headers):
        """Test des algorithmes de hashage invalides"""
        invalid_algorithms = ["md5", "sha1", "invalid_algo", "", "null"]
        
        for algorithm in invalid_algorithms:
            response = client.post(
                "/hash",
                json={"password": "test", "algorithm": algorithm},
                headers=auth_headers
            )
            assert response.status_code == 422  # Validation error
    
    def test_hash_edge_cases(self, client, auth_headers):
        """Test des cas limites pour le hashage"""
        edge_cases = [
            {"password": "", "algorithm": "bcrypt"},  # Mot de passe vide
            {"password": "a" * 1000, "algorithm": "bcrypt"},  # Très long (devrait être tronqué)
            {"password": "test", "algorithm": "bcrypt", "salt_length": 1000},  # Salt très long
        ]
        
        for case in edge_cases:
            response = client.post("/hash", json=case, headers=auth_headers)
            # Certains cas peuvent échouer, d'autres réussir selon l'implémentation
            assert response.status_code in [200, 400, 422]

class TestEncryptionFunctionality:
    """Tests approfondis des fonctions de chiffrement"""
    
    def test_aes_gcm_encryption_basic(self, client, auth_headers, sample_data):
        """Test de base du chiffrement AES-GCM"""
        for data in sample_data:
            if data:  # Ignorer les chaînes vides pour ce test
                response = client.post(
                    "/encrypt",
                    json={"data": data, "algorithm": "AES-256-GCM"},
                    headers=auth_headers
                )
                assert response.status_code == 200
                result = response.json()
                
                # Vérifier la structure de la réponse
                required_fields = ["encrypted_data", "key", "nonce", "tag", "algorithm", "timestamp"]
                for field in required_fields:
                    assert field in result
                
                assert result["algorithm"] == "AES-256-GCM"
                
                # Vérifier que tous les champs sont des base64 valides
                for field in ["encrypted_data", "key", "nonce", "tag"]:
                    try:
                        base64.b64decode(result[field])
                    except Exception:
                        pytest.fail(f"Champ {field} n'est pas un base64 valide")
                
                # Vérifier que la clé fait 256 bits (32 bytes = 44 caractères base64)
                key_bytes = base64.b64decode(result["key"])
                assert len(key_bytes) == 32, "La clé AES-256 devrait faire 32 bytes"
                
                # Vérifier que le nonce fait 12 bytes (16 caractères base64)
                nonce_bytes = base64.b64decode(result["nonce"])
                assert len(nonce_bytes) == 12, "Le nonce GCM devrait faire 12 bytes"
    
    def test_aes_gcm_encryption_with_custom_key(self, client, auth_headers):
        """Test du chiffrement AES-GCM avec clé personnalisée"""
        # Générer une clé valide
        custom_key = base64.b64encode(secrets.token_bytes(32)).decode('utf-8')
        
        response = client.post(
            "/encrypt",
            json={
                "data": "Test with custom key",
                "algorithm": "AES-256-GCM",
                "key": custom_key
            },
            headers=auth_headers
        )
        assert response.status_code == 200
        result = response.json()
        
        # Vérifier que la clé retournée est la même que celle fournie
        assert result["key"] == custom_key
    
    def test_aes_gcm_encryption_decryption_roundtrip(self, client, auth_headers, sample_data):
        """Test complet chiffrement -> déchiffrement"""
        for data in sample_data:
            if data:  # Ignorer les chaînes vides
                # Chiffrement
                encrypt_response = client.post(
                    "/encrypt",
                    json={"data": data, "algorithm": "AES-256-GCM"},
                    headers=auth_headers
                )
                assert encrypt_response.status_code == 200
                encrypted = encrypt_response.json()
                
                # Déchiffrement
                decrypt_response = client.post(
                    "/decrypt",
                    json={
                        "encrypted_data": encrypted["encrypted_data"],
                        "key": encrypted["key"],
                        "algorithm": "AES-256-GCM",
                        "nonce": encrypted["nonce"],
                        "tag": encrypted["tag"]
                    },
                    headers=auth_headers
                )
                assert decrypt_response.status_code == 200
                decrypted = decrypt_response.json()
                
                # Vérifier que les données sont identiques
                assert decrypted["decrypted_data"] == data
                assert decrypted["algorithm"] == "AES-256-GCM"
    
    def test_decryption_invalid_data(self, client, auth_headers):
        """Test du déchiffrement avec des données invalides"""
        invalid_cases = [
            {
                "encrypted_data": "invalid_base64!",
                "key": base64.b64encode(secrets.token_bytes(32)).decode(),
                "algorithm": "AES-256-GCM",
                "nonce": base64.b64encode(secrets.token_bytes(12)).decode(),
                "tag": base64.b64encode(secrets.token_bytes(16)).decode()
            },
            {
                "encrypted_data": base64.b64encode(b"some_data").decode(),
                "key": "invalid_key_length",
                "algorithm": "AES-256-GCM",
                "nonce": base64.b64encode(secrets.token_bytes(12)).decode(),
                "tag": base64.b64encode(secrets.token_bytes(16)).decode()
            },
            {
                "encrypted_data": base64.b64encode(b"some_data").decode(),
                "key": base64.b64encode(secrets.token_bytes(32)).decode(),
                "algorithm": "AES-256-GCM",
                "nonce": "invalid_nonce",
                "tag": base64.b64encode(secrets.token_bytes(16)).decode()
            }
        ]
        
        for case in invalid_cases:
            response = client.post("/decrypt", json=case, headers=auth_headers)
            assert response.status_code in [400, 500]  # Erreur attendue
    
    def test_encryption_with_invalid_algorithm(self, client, auth_headers):
        """Test du chiffrement avec des algorithmes invalides"""
        invalid_algorithms = ["DES", "3DES", "AES-128-ECB", "invalid_algo"]
        
        for algorithm in invalid_algorithms:
            response = client.post(
                "/encrypt",
                json={"data": "test", "algorithm": algorithm},
                headers=auth_headers
            )
            assert response.status_code == 422  # Validation error

class TestKeyGeneration:
    """Tests de génération de clés"""
    
    def test_symmetric_key_generation(self, client, auth_headers):
        """Test de génération de clés symétriques"""
        for key_size in [128, 192, 256]:
            response = client.post(
                "/generate-key",
                json={"key_type": "symmetric", "key_size": key_size},
                headers=auth_headers
            )
            assert response.status_code == 200
            result = response.json()
            
            # Vérifier la structure
            required_fields = ["key", "key_type", "key_size", "format", "timestamp"]
            for field in required_fields:
                assert field in result
            
            assert result["key_type"] == "symmetric"
            assert result["key_size"] == key_size
            assert result["format"] == "base64"
            
            # Vérifier la longueur de la clé
            key_bytes = base64.b64decode(result["key"])
            expected_length = key_size // 8
            assert len(key_bytes) == expected_length
            
            # Vérifier que la clé est aléatoire (test simple)
            key_bytes_2 = base64.b64decode(
                client.post(
                    "/generate-key",
                    json={"key_type": "symmetric", "key_size": key_size},
                    headers=auth_headers
                ).json()["key"]
            )
            assert key_bytes != key_bytes_2, "Les clés générées devraient être différentes"
    
    def test_rsa_key_generation(self, client, auth_headers):
        """Test de génération de paires de clés RSA"""
        for key_size in [2048, 3072, 4096]:
            response = client.post(
                "/generate-key",
                json={"key_type": "rsa", "key_size": key_size},
                headers=auth_headers,
                timeout=30  # RSA peut prendre du temps
            )
            assert response.status_code == 200
            result = response.json()
            
            # Vérifier la structure
            required_fields = ["private_key", "public_key", "key_type", "key_size", "format", "timestamp"]
            for field in required_fields:
                assert field in result
            
            assert result["key_type"] == "rsa"
            assert result["key_size"] == key_size
            assert result["format"] == "PEM"
            
            # Vérifier le format PEM
            assert result["private_key"].startswith("-----BEGIN PRIVATE KEY-----")
            assert result["private_key"].endswith("-----END PRIVATE KEY-----\n")
            assert result["public_key"].startswith("-----BEGIN PUBLIC KEY-----")
            assert result["public_key"].endswith("-----END PUBLIC KEY-----\n")
            
            # Test de chargement des clés avec cryptography
            try:
                private_key = serialization.load_pem_private_key(
                    result["private_key"].encode(),
                    password=None,
                    backend=default_backend()
                )
                public_key = serialization.load_pem_public_key(
                    result["public_key"].encode(),
                    backend=default_backend()
                )
                
                # Vérifier la taille de la clé
                assert private_key.key_size == key_size
                assert public_key.key_size == key_size
                
            except Exception as e:
                pytest.fail(f"Impossible de charger les clés RSA générées: {e}")
    
    def test_invalid_key_generation_parameters(self, client, auth_headers):
        """Test de génération de clés avec paramètres invalides"""
        invalid_cases = [
            {"key_type": "invalid_type", "key_size": 256},
            {"key_type": "symmetric", "key_size": 127},  # Taille invalide
            {"key_type": "rsa", "key_size": 1024},      # Trop petit pour RSA
            {"key_type": "symmetric", "key_size": -1},   # Négatif
        ]
        
        for case in invalid_cases:
            response = client.post("/generate-key", json=case, headers=auth_headers)
            assert response.status_code == 422  # Validation error

class TestInputValidation:
    """Tests de validation des entrées"""
    
    def test_missing_required_fields(self, client, auth_headers):
        """Test des champs obligatoires manquants"""
        test_cases = [
            ("/hash", {}),  # Pas de password
            ("/hash", {"algorithm": "bcrypt"}),  # Pas de password
            ("/verify", {"password": "test"}),  # Pas de hash_value
            ("/encrypt", {"algorithm": "AES-256-GCM"}),  # Pas de data
            ("/decrypt", {"key": "key"}),  # Paramètres manquants
            ("/generate-key", {}),  # Pas de key_type
        ]
        
        for endpoint, data in test_cases:
            response = client.post(endpoint, json=data, headers=auth_headers)
            assert response.status_code == 422
    
    def test_field_length_limits(self, client, auth_headers):
        """Test des limites de longueur des champs"""
        # Mot de passe trop long (> 1000 caractères)
        very_long_password = "a" * 1001
        response = client.post(
            "/hash",
            json={"password": very_long_password, "algorithm": "bcrypt"},
            headers=auth_headers
        )
        assert response.status_code == 422
        
        # Salt length hors limites
        response = client.post(
            "/hash",
            json={"password": "test", "algorithm": "pbkdf2", "salt_length": 1000},
            headers=auth_headers
        )
        assert response.status_code == 422
    
    def test_data_type_validation(self, client, auth_headers):
        """Test de validation des types de données"""
        invalid_cases = [
            ("/hash", {"password": 123, "algorithm": "bcrypt"}),  # password non-string
            ("/hash", {"password": "test", "algorithm": 123}),   # algorithm non-string
            ("/hash", {"password": "test", "algorithm": "bcrypt", "salt_length": "invalid"}),  # salt_length non-int
            ("/generate-key", {"key_type": "symmetric", "key_size": "256"}),  # key_size non-int
        ]
        
        for endpoint, data in invalid_cases:
            response = client.post(endpoint, json=data, headers=auth_headers)
            # Pydantic peut convertir automatiquement certains types, donc on accepte 200 ou 422
            assert response.status_code in [200, 422]

class TestPerformance:
    """Tests de performance"""
    
    def test_hash_performance_benchmark(self, client, auth_headers):
        """Benchmark des performances de hashage"""
        algorithms = ["bcrypt", "argon2", "pbkdf2", "scrypt", "sha256"]
        password = "performance_test_password_123"
        results = {}
        
        for algorithm in algorithms:
            times = []
            for _ in range(10):  # 10 itérations par algorithme
                start_time = time.time()
                response = client.post(
                    "/hash",
                    json={"password": password, "algorithm": algorithm},
                    headers=auth_headers
                )
                end_time = time.time()
                
                assert response.status_code == 200
                times.append(end_time - start_time)
            
            # Calculer les statistiques
            results[algorithm] = {
                "avg_time": statistics.mean(times),
                "min_time": min(times),
                "max_time": max(times),
                "std_dev": statistics.stdev(times) if len(times) > 1 else 0
            }
        
        # Afficher les résultats
        print("\n=== BENCHMARK HASHAGE ===")
        for algo, stats in results.items():
            print(f"{algo:10}: {stats['avg_time']:.4f}s avg, {stats['min_time']:.4f}s min, {stats['max_time']:.4f}s max")
        
        # Vérifications de base
        assert results["sha256"]["avg_time"] < results["bcrypt"]["avg_time"]  # SHA256 devrait être plus rapide
        assert all(stats["avg_time"] < 5.0 for stats in results.values())  # Aucun algo ne devrait prendre plus de 5s
    
    def test_encryption_performance_benchmark(self, client, auth_headers):
        """Benchmark des performances de chiffrement"""
        data_sizes = [
            ("small", "A" * 100),
            ("medium", "A" * 1000),
            ("large", "A" * 10000),
        ]
        
        results = {}
        
        for size_name, data in data_sizes:
            encrypt_times = []
            decrypt_times = []
            
            for _ in range(20):
                # Test de chiffrement
                start_time = time.time()
                encrypt_response = client.post(
                    "/encrypt",
                    json={"data": data, "algorithm": "AES-256-GCM"},
                    headers=auth_headers
                )
                encrypt_time = time.time() - start_time
                
                assert encrypt_response.status_code == 200
                encrypted = encrypt_response.json()
                encrypt_times.append(encrypt_time)
                
                # Test de déchiffrement
                start_time = time.time()
                decrypt_response = client.post(
                    "/decrypt",
                    json={
                        "encrypted_data": encrypted["encrypted_data"],
                        "key": encrypted["key"],
                        "algorithm": "AES-256-GCM",
                        "nonce": encrypted["nonce"],
                        "tag": encrypted["tag"]
                    },
                    headers=auth_headers
                )
                decrypt_time = time.time() - start_time
                
                assert decrypt_response.status_code == 200
                decrypt_times.append(decrypt_time)
            
            results[size_name] = {
                "encrypt_avg": statistics.mean(encrypt_times),
                "decrypt_avg": statistics.mean(decrypt_times),
                "data_size": len(data)
            }
        
        # Afficher les résultats
        print("\n=== BENCHMARK CHIFFREMENT ===")
        for size_name, stats in results.items():
            print(f"{size_name:8} ({stats['data_size']:5d} bytes): "
                  f"encrypt {stats['encrypt_avg']:.4f}s, decrypt {stats['decrypt_avg']:.4f}s")
        
        # Vérifications
        assert all(stats["encrypt_avg"] < 1.0 for stats in results.values())
        assert all(stats["decrypt_avg"] < 1.0 for stats in results.values())
    
    def test_concurrent_requests(self, client, auth_headers):
        """Test de requêtes concurrentes"""
        def make_hash_request():
            """Fait une requête de hashage"""
            response = client.post(
                "/hash",
                json={"password": f"concurrent_test_{threading.current_thread().ident}", "algorithm": "bcrypt"},
                headers=auth_headers
            )
            return response.status_code == 200
        
        # Test avec 10 threads faisant 10 requêtes chacun
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(make_hash_request) for _ in range(50)]
            results = [future.result() for future in futures]
        
        # Vérifier que toutes les requêtes ont réussi
        success_rate = sum(results) / len(results)
        assert success_rate >= 0.95, f"Taux de succès concurrence: {success_rate:.2%}"

class TestErrorHandling:
    """Tests de gestion d'erreurs"""
    
    def test_malformed_json(self, client, auth_headers):
        """Test avec JSON malformé"""
        response = client.post(
            "/hash",
            data="invalid json{",
            headers={**auth_headers, "Content-Type": "application/json"}
        )
        assert response.status_code == 422
    
    def test_oversized_requests(self, client, auth_headers):
        """Test avec requêtes trop volumineuses"""
        huge_data = "A" * 100000  # 100KB de données
        
        response = client.post(
            "/encrypt",
            json={"data": huge_data, "algorithm": "AES-256-GCM"},
            headers=auth_headers
        )
        # Devrait soit réussir, soit échouer gracieusement
        assert response.status_code in [200, 413, 400, 500]
    
    def test_invalid_base64_input(self, client, auth_headers):
        """Test avec entrées base64 invalides"""
        invalid_cases = [
            {
                "encrypted_data": "not_valid_base64!@#",
                "key": base64.b64encode(secrets.token_bytes(32)).decode(),
                "algorithm": "AES-256-GCM",
                "nonce": base64.b64encode(secrets.token_bytes(12)).decode(),
                "tag": base64.b64encode(secrets.token_bytes(16)).decode()
            }
        ]
        
        for case in invalid_cases:
            response = client.post("/decrypt", json=case, headers=auth_headers)
            assert response.status_code in [400, 500]
            assert "erreur" in response.text.lower() or "invalid" in response.text.lower() or "incorrect" in response.text.lower()

class TestSecurityValidation:
    """Tests de validation de sécurité"""
    
    def test_timing_attack_resistance(self, client, auth_headers):
        """Test basique de résistance aux attaques temporelles"""
        password = "timing_attack_test"
        
        # Hasher le mot de passe
        hash_response = client.post(
            "/hash",
            json={"password": password, "algorithm": "bcrypt"},
            headers=auth_headers
        )
        hash_value = hash_response.json()["hash"]
        
        # Mesurer le temps pour mot de passe correct vs incorrect
        correct_times = []
        incorrect_times = []
        
        for _ in range(10):
            # Mot de passe correct
            start = time.time()
            client.post(
                "/verify",
                json={"password": password, "hash_value": hash_value, "algorithm": "bcrypt"},
                headers=auth_headers
            )
            correct_times.append(time.time() - start)
            
            # Mot de passe incorrect
            start = time.time()
            client.post(
                "/verify",
                json={"password": "wrong_password", "hash_value": hash_value, "algorithm": "bcrypt"},
                headers=auth_headers
            )
            incorrect_times.append(time.time() - start)
        
        # Les temps ne devraient pas être significativement différents
        # (bcrypt vérifie toujours le hash complet)
        avg_correct = statistics.mean(correct_times)
        avg_incorrect = statistics.mean(incorrect_times)
        time_diff = abs(avg_correct - avg_incorrect)
        
        # La différence ne devrait pas être supérieure à 50% du temps moyen
        avg_time = (avg_correct + avg_incorrect) / 2
        assert time_diff < avg_time * 0.5, f"Différence temporelle suspecte: {time_diff:.4f}s"
    
    def test_salt_uniqueness(self, client, auth_headers):
        """Test que les salts sont uniques"""
        password = "salt_uniqueness_test"
        salts = set()
        
        for _ in range(20):
            response = client.post(
                "/hash",
                json={"password": password, "algorithm": "pbkdf2"},
                headers=auth_headers
            )
            assert response.status_code == 200
            salt = response.json()["salt"]
            assert salt not in salts, "Salt dupliqué détecté!"
            salts.add(salt)
    
    def test_key_randomness(self, client, auth_headers):
        """Test basique de la randomness des clés générées"""
        keys = set()
        
        for _ in range(50):
            response = client.post(
                "/generate-key",
                json={"key_type": "symmetric", "key_size": 256},
                headers=auth_headers
            )
            assert response.status_code == 200
            key = response.json()["key"]
            assert key not in keys, "Clé dupliquée détectée!"
            keys.add(key)
        
        # Test statistique simple: pas de patterns évidents
        key_bytes_list = [base64.b64decode(key) for key in keys]
        
        # Vérifier que les premiers bytes sont variés
        first_bytes = [key_bytes[0] for key_bytes in key_bytes_list]
        unique_first_bytes = len(set(first_bytes))
        assert unique_first_bytes > len(first_bytes) * 0.8, "Manque de diversité dans les premiers bytes"

class TestFullIntegration:
    """Tests d'intégration complets"""
    
    def test_complete_password_workflow(self, client, auth_headers):
        """Test du workflow complet de gestion de mot de passe"""
        password = "integration_test_password_123!@#"
        
        # 1. Hasher avec différents algorithmes
        algorithms = ["bcrypt", "argon2"]
        hashes = {}
        
        for algo in algorithms:
            response = client.post(
                "/hash",
                json={"password": password, "algorithm": algo},
                headers=auth_headers
            )
            assert response.status_code == 200
            hashes[algo] = response.json()["hash"]
        
        # 2. Vérifier que tous les hashes sont valides
        for algo, hash_value in hashes.items():
            response = client.post(
                "/verify",
                json={"password": password, "hash_value": hash_value, "algorithm": algo},
                headers=auth_headers
            )
            assert response.status_code == 200
            assert response.json()["valid"] == True
        
        # 3. Vérifier qu'un mauvais mot de passe échoue
        for algo, hash_value in hashes.items():
            response = client.post(
                "/verify",
                json={"password": "wrong_password", "hash_value": hash_value, "algorithm": algo},
                headers=auth_headers
            )
            assert response.status_code == 200
            assert response.json()["valid"] == False
    
    def test_complete_encryption_workflow(self, client, auth_headers):
        """Test du workflow complet de chiffrement"""
        sensitive_data = {
            "user_id": 12345,
            "email": "user@example.com",
            "credit_card": "1234-5678-9012-3456",
            "notes": "Données sensibles avec caractères spéciaux: àáâãäå 🔐"
        }
        data_json = json.dumps(sensitive_data)
        
        # 1. Générer une clé
        key_response = client.post(
            "/generate-key",
            json={"key_type": "symmetric", "key_size": 256},
            headers=auth_headers
        )
        assert key_response.status_code == 200
        generated_key = key_response.json()["key"]
        
        # 2. Chiffrer avec la clé générée
        encrypt_response = client.post(
            "/encrypt",
            json={"data": data_json, "algorithm": "AES-256-GCM", "key": generated_key},
            headers=auth_headers
        )
        assert encrypt_response.status_code == 200
        encrypted = encrypt_response.json()
        
        # 3. Déchiffrer
        decrypt_response = client.post(
            "/decrypt",
            json={
                "encrypted_data": encrypted["encrypted_data"],
                "key": encrypted["key"],
                "algorithm": "AES-256-GCM",
                "nonce": encrypted["nonce"],
                "tag": encrypted["tag"]
            },
            headers=auth_headers
        )
        assert decrypt_response.status_code == 200
        decrypted_json = decrypt_response.json()["decrypted_data"]
        
        # 4. Vérifier que les données sont identiques
        decrypted_data = json.loads(decrypted_json)
        assert decrypted_data == sensitive_data
    
    def test_api_documentation_accessibility(self, client):
        """Test que la documentation API est accessible"""
        # Test Swagger UI
        response = client.get("/docs")
        assert response.status_code == 200
        assert "swagger" in response.text.lower() or "openapi" in response.text.lower()
        
        # Test ReDoc
        response = client.get("/redoc")
        assert response.status_code == 200
        assert "redoc" in response.text.lower()
        
        # Test schéma OpenAPI
        response = client.get("/openapi.json")
        assert response.status_code == 200
        schema = response.json()
        assert "openapi" in schema
        assert "paths" in schema
        assert "components" in schema

def run_comprehensive_tests():
    """Lance tous les tests de manière organisée"""
    print("🧪 Lancement des tests complets de l'API de Hashage et Chiffrement")
    print("=" * 80)
    
    # Configuration pytest
    pytest_args = [
        "-v",                    # Verbose
        "--tb=short",           # Traceback court
        "--color=yes",          # Couleurs
        "--durations=10",       # Top 10 des tests les plus lents
        "-x",                   # Arrêter au premier échec
        __file__
    ]
    
    # Lancer les tests
    exit_code = pytest.main(pytest_args)
    
    if exit_code == 0:
        print("\n✅ TOUS LES TESTS SONT PASSÉS AVEC SUCCÈS!")
        print("🔐 L'API de Hashage et Chiffrement est prête pour la production.")
    else:
        print(f"\n❌ Des tests ont échoué (code de sortie: {exit_code})")
        print("🔧 Vérifiez les erreurs ci-dessus et corrigez-les.")
    
    return exit_code

if __name__ == "__main__":
    run_comprehensive_tests()