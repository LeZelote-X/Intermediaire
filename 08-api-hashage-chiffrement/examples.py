#!/usr/bin/env python3
"""
Exemples d'Utilisation - API de Hashage et Chiffrement
Projet 08 - Sécurité Informatique Intermédiaire

Ce script démontre toutes les fonctionnalités de l'API avec des exemples pratiques.
"""

import requests
import json
import base64
import time
from typing import Dict, Any

class CryptoAPIClient:
    """Client Python pour l'API de Hashage et Chiffrement"""
    
    def __init__(self, base_url: str = "http://localhost:8000", api_key: str = "secure_api_key_change_in_production"):
        self.base_url = base_url.rstrip('/')
        self.headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        }
    
    def health_check(self) -> Dict[str, Any]:
        """Vérifier l'état de l'API"""
        response = requests.get(f"{self.base_url}/health")
        return response.json()
    
    def list_algorithms(self) -> Dict[str, Any]:
        """Lister tous les algorithmes supportés"""
        response = requests.get(f"{self.base_url}/algorithms")
        return response.json()
    
    def hash_password(self, password: str, algorithm: str = "bcrypt", salt_length: int = 32) -> Dict[str, Any]:
        """Hasher un mot de passe"""
        data = {
            "password": password,
            "algorithm": algorithm,
            "salt_length": salt_length
        }
        response = requests.post(f"{self.base_url}/hash", headers=self.headers, json=data)
        response.raise_for_status()
        return response.json()
    
    def verify_password(self, password: str, hash_value: str, algorithm: str) -> Dict[str, Any]:
        """Vérifier un mot de passe contre son hash"""
        data = {
            "password": password,
            "hash_value": hash_value,
            "algorithm": algorithm
        }
        response = requests.post(f"{self.base_url}/verify", headers=self.headers, json=data)
        response.raise_for_status()
        return response.json()
    
    def encrypt_data(self, data: str, algorithm: str = "AES-256-GCM", key: str = None) -> Dict[str, Any]:
        """Chiffrer des données"""
        payload = {
            "data": data,
            "algorithm": algorithm
        }
        if key:
            payload["key"] = key
        
        response = requests.post(f"{self.base_url}/encrypt", headers=self.headers, json=payload)
        response.raise_for_status()
        return response.json()
    
    def decrypt_data(self, encrypted_data: str, key: str, algorithm: str, nonce: str = None, tag: str = None, iv: str = None) -> Dict[str, Any]:
        """Déchiffrer des données"""
        payload = {
            "encrypted_data": encrypted_data,
            "key": key,
            "algorithm": algorithm
        }
        if nonce:
            payload["nonce"] = nonce
        if tag:
            payload["tag"] = tag
        if iv:
            payload["iv"] = iv
        
        response = requests.post(f"{self.base_url}/decrypt", headers=self.headers, json=payload)
        response.raise_for_status()
        return response.json()
    
    def generate_key(self, key_type: str = "symmetric", key_size: int = 256) -> Dict[str, Any]:
        """Générer une clé cryptographique"""
        data = {
            "key_type": key_type,
            "key_size": key_size
        }
        response = requests.post(f"{self.base_url}/generate-key", headers=self.headers, json=data)
        response.raise_for_status()
        return response.json()


def example_password_management():
    """Exemple 1: Gestion complète de mots de passe"""
    print("\n🔐 EXEMPLE 1: Gestion de Mots de Passe")
    print("=" * 50)
    
    client = CryptoAPIClient()
    
    # Liste des mots de passe à tester
    passwords = [
        "motdepasse123",
        "MotDePasseComplexe!@#456",
        "très_sécurisé_avec_accents_éàü"
    ]
    
    for password in passwords:
        print(f"\n📝 Test avec: '{password}'")
        
        # Test avec différents algorithmes
        for algorithm in ["bcrypt", "argon2"]:
            print(f"  🔒 Hashage avec {algorithm}...")
            
            # Hasher le mot de passe
            start_time = time.time()
            hash_result = client.hash_password(password, algorithm)
            hash_time = time.time() - start_time
            
            print(f"    ✅ Hash créé en {hash_time:.3f}s")
            print(f"    📋 Hash: {hash_result['hash'][:50]}...")
            
            # Vérifier le mot de passe correct
            verify_result = client.verify_password(password, hash_result['hash'], algorithm)
            print(f"    ✅ Vérification correcte: {verify_result['valid']}")
            
            # Vérifier avec un mauvais mot de passe
            wrong_verify = client.verify_password("mauvais_mot_de_passe", hash_result['hash'], algorithm)
            print(f"    ❌ Vérification incorrecte: {wrong_verify['valid']}")


def example_data_encryption():
    """Exemple 2: Chiffrement de données sensibles"""
    print("\n🔒 EXEMPLE 2: Chiffrement de Données Sensibles")
    print("=" * 50)
    
    client = CryptoAPIClient()
    
    # Données sensibles à chiffrer
    sensitive_data = {
        "user_id": 12345,
        "email": "utilisateur@example.com",
        "credit_card": "1234-5678-9012-3456",
        "personal_notes": "Notes personnelles avec émojis 🔐 et caractères spéciaux: àéîôù",
        "api_keys": {
            "stripe": "sk_test_...",
            "paypal": "app_id_..."
        }
    }
    
    # Convertir en JSON
    data_json = json.dumps(sensitive_data, ensure_ascii=False, indent=2)
    print(f"📄 Données originales ({len(data_json)} caractères):")
    print(data_json[:200] + "..." if len(data_json) > 200 else data_json)
    
    # Chiffrer les données
    print(f"\n🔐 Chiffrement AES-256-GCM...")
    start_time = time.time()
    encrypted_result = client.encrypt_data(data_json)
    encrypt_time = time.time() - start_time
    
    print(f"✅ Chiffrement réussi en {encrypt_time:.3f}s")
    print(f"🔑 Clé: {encrypted_result['key'][:50]}...")
    print(f"🎲 Nonce: {encrypted_result['nonce']}")
    print(f"🏷️  Tag: {encrypted_result['tag']}")
    print(f"📦 Données chiffrées: {encrypted_result['encrypted_data'][:100]}...")
    
    # Déchiffrer les données
    print(f"\n🔓 Déchiffrement...")
    start_time = time.time()
    decrypted_result = client.decrypt_data(
        encrypted_result['encrypted_data'],
        encrypted_result['key'],
        "AES-256-GCM",
        encrypted_result['nonce'],
        encrypted_result['tag']
    )
    decrypt_time = time.time() - start_time
    
    print(f"✅ Déchiffrement réussi en {decrypt_time:.3f}s")
    
    # Vérifier l'intégrité
    decrypted_data = json.loads(decrypted_result['decrypted_data'])
    integrity_check = decrypted_data == sensitive_data
    print(f"🔍 Intégrité des données: {'✅ VALIDE' if integrity_check else '❌ ERREUR'}")


def example_key_generation():
    """Exemple 3: Génération de clés cryptographiques"""
    print("\n🗝️  EXEMPLE 3: Génération de Clés Cryptographiques")
    print("=" * 50)
    
    client = CryptoAPIClient()
    
    # Génération de clés symétriques
    print("🔐 Génération de clés symétriques:")
    for key_size in [128, 192, 256]:
        print(f"\n  📏 Clé AES-{key_size}:")
        key_result = client.generate_key("symmetric", key_size)
        key_bytes = base64.b64decode(key_result['key'])
        
        print(f"    🔑 Clé ({len(key_bytes)} bytes): {key_result['key'][:50]}...")
        
        # Test d'utilisation de la clé
        test_data = f"Test avec clé AES-{key_size}"
        encrypted = client.encrypt_data(test_data, key=key_result['key'])
        decrypted = client.decrypt_data(
            encrypted['encrypted_data'],
            encrypted['key'],
            "AES-256-GCM",
            encrypted['nonce'],
            encrypted['tag']
        )
        
        success = decrypted['decrypted_data'] == test_data
        print(f"    ✅ Test d'utilisation: {'SUCCÈS' if success else 'ÉCHEC'}")
    
    # Génération de paires de clés RSA
    print(f"\n🔐 Génération de paires de clés RSA:")
    for key_size in [2048, 3072]:
        print(f"\n  📏 Clés RSA-{key_size}:")
        start_time = time.time()
        rsa_result = client.generate_key("rsa", key_size)
        gen_time = time.time() - start_time
        
        print(f"    ⏱️  Temps de génération: {gen_time:.3f}s")
        print(f"    🔐 Clé privée: {rsa_result['private_key'][:100]}...")
        print(f"    🔓 Clé publique: {rsa_result['public_key'][:100]}...")
        
        # Calculer les tailles
        private_key_size = len(rsa_result['private_key'])
        public_key_size = len(rsa_result['public_key'])
        print(f"    📊 Taille clé privée: {private_key_size} caractères")
        print(f"    📊 Taille clé publique: {public_key_size} caractères")


def example_security_comparison():
    """Exemple 4: Comparaison des algorithmes de sécurité"""
    print("\n🛡️  EXEMPLE 4: Comparaison des Algorithmes de Sécurité")
    print("=" * 50)
    
    client = CryptoAPIClient()
    
    # Mot de passe de test
    test_password = "MotDePasseTest123!@#"
    algorithms = ["bcrypt", "argon2", "pbkdf2", "scrypt", "sha256"]
    
    print(f"🔐 Test de hashage du mot de passe: '{test_password}'")
    print(f"📊 Comparaison des algorithmes:\n")
    
    results = {}
    
    for algorithm in algorithms:
        print(f"🔒 {algorithm.upper()}:")
        
        # Mesurer le temps de hashage
        times = []
        for i in range(3):  # 3 mesures pour moyenner
            start_time = time.time()
            try:
                hash_result = client.hash_password(test_password, algorithm)
                hash_time = time.time() - start_time
                times.append(hash_time)
            except Exception as e:
                print(f"    ❌ Erreur: {e}")
                continue
        
        if times:
            avg_time = sum(times) / len(times)
            results[algorithm] = {
                'avg_time': avg_time,
                'hash': hash_result['hash'],
                'recommended': algorithm in ['bcrypt', 'argon2', 'pbkdf2', 'scrypt']
            }
            
            print(f"    ⏱️  Temps moyen: {avg_time:.3f}s")
            print(f"    🔗 Hash: {hash_result['hash'][:60]}...")
            print(f"    💡 Recommandé: {'✅ OUI' if results[algorithm]['recommended'] else '⚠️  NON (obsolète)'}")
            
            # Test de vérification pour les algorithmes supportés
            if algorithm in ['bcrypt', 'argon2']:
                verify_result = client.verify_password(test_password, hash_result['hash'], algorithm)
                print(f"    ✅ Vérification: {'SUCCÈS' if verify_result['valid'] else 'ÉCHEC'}")
            
        print()
    
    # Résumé des recommandations
    print("📋 RECOMMANDATIONS DE SÉCURITÉ:")
    print("  🥇 Argon2: Meilleur choix actuel (résistant aux GPU/ASIC)")
    print("  🥈 bcrypt: Excellent choix établi (largement supporté)")
    print("  🥉 scrypt: Bon choix (résistant aux attaques par hardware)")
    print("  ⚠️  PBKDF2: Acceptable mais moins résistant")
    print("  ❌ SHA256/512: Non recommandé pour les mots de passe")


def example_real_world_scenario():
    """Exemple 5: Scénario réaliste d'application web"""
    print("\n🌐 EXEMPLE 5: Scénario Réaliste d'Application Web")
    print("=" * 50)
    
    client = CryptoAPIClient()
    
    print("📝 Simulation d'une application de gestion de mots de passe sécurisée")
    
    # Étape 1: Inscription d'un utilisateur
    print("\n1️⃣  INSCRIPTION UTILISATEUR:")
    user_master_password = "MonMotDePasseMaitre2025!@#"
    print(f"   🔐 Mot de passe maître: {user_master_password}")
    
    # Hasher le mot de passe maître avec Argon2
    master_hash = client.hash_password(user_master_password, "argon2")
    print(f"   ✅ Hash maître créé (Argon2)")
    
    # Étape 2: Générer une clé de chiffrement dérivée
    print("\n2️⃣  GÉNÉRATION CLÉ DE CHIFFREMENT:")
    encryption_key = client.generate_key("symmetric", 256)
    print(f"   🔑 Clé de chiffrement générée: {encryption_key['key'][:40]}...")
    
    # Étape 3: Stocker des mots de passe utilisateur
    print("\n3️⃣  STOCKAGE MOTS DE PASSE UTILISATEUR:")
    user_passwords = {
        "Gmail": "gmail_password_2025!",
        "Facebook": "fb_super_secure_pwd",
        "Banque": "banque_motdepasse_ultra_secret",
        "Travail": "travail_mdp_complexe#2025"
    }
    
    encrypted_passwords = {}
    
    for service, password in user_passwords.items():
        print(f"   🔒 Chiffrement mot de passe {service}...")
        encrypted = client.encrypt_data(password, key=encryption_key['key'])
        encrypted_passwords[service] = {
            'encrypted_data': encrypted['encrypted_data'],
            'nonce': encrypted['nonce'],
            'tag': encrypted['tag']
        }
        print(f"       ✅ Chiffré: {encrypted['encrypted_data'][:40]}...")
    
    # Étape 4: Simulation de connexion utilisateur
    print("\n4️⃣  CONNEXION UTILISATEUR:")
    print("   🔍 Vérification du mot de passe maître...")
    
    # Vérifier le mot de passe maître
    auth_result = client.verify_password(user_master_password, master_hash['hash'], "argon2")
    if auth_result['valid']:
        print("   ✅ Authentification réussie!")
        
        # Étape 5: Déchiffrement des mots de passe
        print("\n5️⃣  DÉCHIFFREMENT MOTS DE PASSE:")
        for service, encrypted_data in encrypted_passwords.items():
            print(f"   🔓 Déchiffrement mot de passe {service}...")
            
            decrypted = client.decrypt_data(
                encrypted_data['encrypted_data'],
                encryption_key['key'],
                "AES-256-GCM",
                encrypted_data['nonce'],
                encrypted_data['tag']
            )
            
            # Vérifier l'intégrité
            original_password = user_passwords[service]
            decrypted_password = decrypted['decrypted_data']
            integrity_ok = original_password == decrypted_password
            
            print(f"       {'✅' if integrity_ok else '❌'} {service}: {decrypted_password}")
    
    else:
        print("   ❌ Authentification échouée!")
    
    print("\n📊 RÉSUMÉ DU SCÉNARIO:")
    print("   ✅ Mot de passe maître sécurisé avec Argon2")
    print("   ✅ Clé de chiffrement AES-256 générée")
    print("   ✅ Mots de passe utilisateur chiffrés avec AES-256-GCM")
    print("   ✅ Authentification et déchiffrement réussis")
    print("   🛡️  Sécurité: Même si la base de données est compromise,")
    print("       les mots de passe restent protégés!")


def example_performance_testing():
    """Exemple 6: Tests de performance"""
    print("\n⚡ EXEMPLE 6: Tests de Performance")
    print("=" * 50)
    
    client = CryptoAPIClient()
    
    # Test de performance hashage
    print("🔒 Performance des algorithmes de hashage:")
    algorithms = ["bcrypt", "argon2", "pbkdf2", "scrypt"]
    password = "performance_test_password_2025"
    
    for algorithm in algorithms:
        print(f"\n  📊 {algorithm.upper()}:")
        times = []
        
        for i in range(5):
            start_time = time.time()
            try:
                client.hash_password(password, algorithm)
                elapsed = time.time() - start_time
                times.append(elapsed)
                print(f"    Test {i+1}: {elapsed:.3f}s")
            except Exception as e:
                print(f"    ❌ Erreur: {e}")
        
        if times:
            avg_time = sum(times) / len(times)
            min_time = min(times)
            max_time = max(times)
            print(f"    📈 Moyenne: {avg_time:.3f}s | Min: {min_time:.3f}s | Max: {max_time:.3f}s")
    
    # Test de performance chiffrement
    print(f"\n🔐 Performance du chiffrement AES-256-GCM:")
    data_sizes = [
        ("Petit (100 bytes)", "A" * 100),
        ("Moyen (1KB)", "A" * 1000),
        ("Grand (10KB)", "A" * 10000),
    ]
    
    for size_name, data in data_sizes:
        print(f"\n  📊 {size_name}:")
        
        # Test chiffrement
        start_time = time.time()
        encrypted = client.encrypt_data(data)
        encrypt_time = time.time() - start_time
        
        # Test déchiffrement
        start_time = time.time()
        client.decrypt_data(
            encrypted['encrypted_data'],
            encrypted['key'],
            "AES-256-GCM",
            encrypted['nonce'],
            encrypted['tag']
        )
        decrypt_time = time.time() - start_time
        
        print(f"    🔐 Chiffrement: {encrypt_time:.4f}s")
        print(f"    🔓 Déchiffrement: {decrypt_time:.4f}s")
        print(f"    📊 Total: {encrypt_time + decrypt_time:.4f}s")


def main():
    """Fonction principale - lance tous les exemples"""
    print("🔐 API DE HASHAGE ET CHIFFREMENT - EXEMPLES D'UTILISATION")
    print("=" * 80)
    print("📚 Ce script démontre toutes les fonctionnalités de l'API")
    print("🚀 Assurez-vous que l'API est lancée sur http://localhost:8000")
    print()
    
    # Vérifier que l'API est accessible
    try:
        client = CryptoAPIClient()
        health = client.health_check()
        print(f"✅ API accessible - Status: {health['status']}")
        print(f"📅 Version: {health.get('version', 'N/A')}")
    except Exception as e:
        print(f"❌ Erreur de connexion à l'API: {e}")
        print("🔧 Vérifiez que l'API est lancée avec: python crypto_api.py")
        return
    
    # Lancer tous les exemples
    try:
        example_password_management()
        example_data_encryption()
        example_key_generation()
        example_security_comparison()
        example_real_world_scenario()
        example_performance_testing()
        
        print("\n🎉 TOUS LES EXEMPLES TERMINÉS AVEC SUCCÈS!")
        print("🔐 L'API de Hashage et Chiffrement fonctionne parfaitement.")
        
    except KeyboardInterrupt:
        print("\n⏹️  Exemples interrompus par l'utilisateur.")
    except Exception as e:
        print(f"\n❌ Erreur lors de l'exécution des exemples: {e}")
        print("🔧 Vérifiez les logs de l'API pour plus de détails.")


if __name__ == "__main__":
    main()