#!/usr/bin/env python3
"""
Tests exhaustifs pour le Simulateur d'Attaques SQL - Projet 13
Tests complets de toutes les fonctionnalités
"""

import os
import sys
import json
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime
import threading

# Ajouter le répertoire du projet au path
sys.path.insert(0, '/app/13-simulateur-attaques-sql')

from sql_injection_simulator import (
    SQLInjectionSimulator, SQLInjectionTest, VulnerableQuery, TestResult,
    SimulationReport, main
)

class TestSQLInjectionSimulator(unittest.TestCase):
    """Tests exhaustifs du simulateur d'injection SQL"""
    
    def setUp(self):
        """Configuration des tests"""
        # Créer une base temporaire pour les tests
        self.temp_db = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
        self.temp_db.close()
        self.simulator = SQLInjectionSimulator(self.temp_db.name)
        
    def tearDown(self):
        """Nettoyage après tests"""
        if os.path.exists(self.temp_db.name):
            os.unlink(self.temp_db.name)
    
    def test_1_database_initialization(self):
        """Test 1: Initialisation de la base de données"""
        print("🗄️ Test 1: Initialisation de la base de données")
        print("-" * 50)
        
        conn = sqlite3.connect(self.simulator.db_path)
        cursor = conn.cursor()
        
        # Vérifier les tables
        tables = ['users', 'products', 'orders', 'test_logs']
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        existing_tables = [row[0] for row in cursor.fetchall()]
        
        for table in tables:
            self.assertIn(table, existing_tables, f"Table {table} manquante")
            print(f"   ✅ Table {table} créée")
        
        # Vérifier les données de test
        cursor.execute('SELECT COUNT(*) FROM users')
        user_count = cursor.fetchone()[0]
        self.assertGreaterEqual(user_count, 5, "Pas assez d'utilisateurs de test")
        print(f"   ✅ {user_count} utilisateurs de test créés")
        
        cursor.execute('SELECT COUNT(*) FROM products')
        product_count = cursor.fetchone()[0]
        self.assertGreaterEqual(product_count, 3, "Pas assez de produits de test")
        print(f"   ✅ {product_count} produits de test créés")
        
        conn.close()
        print("✅ Initialisation base de données validée")
        return True
    
    def test_2_injection_tests_loading(self):
        """Test 2: Chargement des tests d'injection"""
        print("\n🧪 Test 2: Chargement des tests d'injection")
        print("-" * 50)
        
        tests = self.simulator.injection_tests
        
        self.assertGreater(len(tests), 5, "Pas assez de tests d'injection")
        print(f"   ✅ {len(tests)} tests d'injection chargés")
        
        # Vérifier les catégories
        categories = set(test.category for test in tests)
        expected_categories = [
            "Authentication Bypass", "Data Extraction", "Blind SQL Injection",
            "Error-based Injection", "Second-order Injection", "WAF Bypass"
        ]
        
        for category in expected_categories:
            category_tests = [t for t in tests if t.category == category]
            if category_tests:
                print(f"   ✅ Catégorie '{category}': {len(category_tests)} test(s)")
        
        # Vérifier les niveaux de difficulté
        difficulties = set(test.difficulty for test in tests)
        expected_difficulties = ["Débutant", "Intermédiaire", "Avancé"]
        
        for difficulty in expected_difficulties:
            difficulty_tests = [t for t in tests if t.difficulty == difficulty]
            if difficulty_tests:
                print(f"   ✅ Niveau '{difficulty}': {len(difficulty_tests)} test(s)")
        
        print("✅ Tests d'injection validés")
        return True
    
    def test_3_vulnerable_queries_loading(self):
        """Test 3: Chargement des requêtes vulnérables"""
        print("\n🔍 Test 3: Chargement des requêtes vulnérables")
        print("-" * 50)
        
        queries = self.simulator.vulnerable_queries
        
        self.assertGreater(len(queries), 3, "Pas assez de requêtes vulnérables")
        print(f"   ✅ {len(queries)} requêtes vulnérables chargées")
        
        # Vérifier les types de requêtes
        query_types = set(query.vulnerability_type for query in queries)
        expected_types = ["String Injection", "Numeric Injection", "Update Injection"]
        
        for query_type in expected_types:
            type_queries = [q for q in queries if q.vulnerability_type == query_type]
            if type_queries:
                print(f"   ✅ Type '{query_type}': {len(type_queries)} requête(s)")
        
        # Vérifier les templates SQL
        for query in queries:
            self.assertIn("{}", query.sql_template, f"Template SQL invalide pour {query.query_id}")
            self.assertGreater(len(query.parameters), 0, f"Pas de paramètres pour {query.query_id}")
        
        print("✅ Requêtes vulnérables validées")
        return True
    
    def test_4_vulnerable_query_execution(self):
        """Test 4: Exécution de requêtes vulnérables"""
        print("\n⚡ Test 4: Exécution de requêtes vulnérables")
        print("-" * 50)
        
        # Test avec requête de login normale
        login_query = next(q for q in self.simulator.vulnerable_queries if q.query_id == "login_001")
        
        # Test avec paramètres légitimes
        success, data, error, exec_time = self.simulator.execute_vulnerable_query(
            login_query, ["admin", "admin123"]
        )
        
        self.assertTrue(success, "Requête légitime devrait réussir")
        self.assertEqual(len(data), 1, "Devrait retourner un utilisateur")
        self.assertEqual(data[0]['username'], 'admin', "Devrait retourner l'admin")
        print(f"   ✅ Requête légitime: {len(data)} utilisateur trouvé")
        
        # Test avec injection SQL
        success, data, error, exec_time = self.simulator.execute_vulnerable_query(
            login_query, ["admin", "' OR '1'='1"]
        )
        
        self.assertTrue(success, "Requête avec injection devrait réussir")
        self.assertGreater(len(data), 1, "Injection devrait retourner plusieurs utilisateurs")
        print(f"   ✅ Requête avec injection: {len(data)} utilisateurs trouvés")
        
        # Test avec requête de recherche
        search_query = next(q for q in self.simulator.vulnerable_queries if q.query_id == "search_001")
        
        success, data, error, exec_time = self.simulator.execute_vulnerable_query(
            search_query, ["laptop"]
        )
        
        self.assertTrue(success, "Recherche légitime devrait réussir")
        print(f"   ✅ Recherche légitime: {len(data)} produit(s) trouvé(s)")
        
        print("✅ Exécution de requêtes validée")
        return True
    
    def test_5_injection_test_execution(self):
        """Test 5: Exécution de tests d'injection"""
        print("\n🎯 Test 5: Exécution de tests d'injection")
        print("-" * 50)
        
        # Test basique d'injection
        basic_test = next(t for t in self.simulator.injection_tests if t.test_id == "basic_001")
        login_query = next(q for q in self.simulator.vulnerable_queries if q.query_id == "login_001")
        
        result = self.simulator.test_injection(basic_test, login_query)
        
        self.assertIsInstance(result, TestResult, "Résultat devrait être un TestResult")
        self.assertEqual(result.test_id, basic_test.test_id, "Test ID incorrect")
        self.assertEqual(result.query_id, login_query.query_id, "Query ID incorrect")
        self.assertTrue(result.success, "Test d'injection devrait réussir")
        self.assertGreater(result.execution_time, 0, "Temps d'exécution devrait être positif")
        
        print(f"   ✅ Test exécuté: {result.test_id}")
        print(f"   ✅ Temps d'exécution: {result.execution_time:.3f}s")
        print(f"   ✅ Vulnérabilité détectée: {result.vulnerability_detected}")
        print(f"   ✅ Niveau de risque: {result.risk_level}")
        
        # Test avec union injection
        union_test = next(t for t in self.simulator.injection_tests if t.test_id == "basic_002")
        search_query = next(q for q in self.simulator.vulnerable_queries if q.query_id == "search_001")
        
        result = self.simulator.test_injection(union_test, search_query)
        
        self.assertIsInstance(result, TestResult, "Résultat devrait être un TestResult")
        self.assertTrue(result.success, "Test union devrait réussir")
        
        print(f"   ✅ Test union exécuté: {result.test_id}")
        print(f"   ✅ Données retournées: {len(result.data_returned)}")
        
        print("✅ Tests d'injection validés")
        return True
    
    def test_6_risk_level_calculation(self):
        """Test 6: Calcul du niveau de risque"""
        print("\n⚠️ Test 6: Calcul du niveau de risque")
        print("-" * 50)
        
        # Test avec vulnérabilité critique
        critical_test = SQLInjectionTest(
            test_id="test_critical",
            name="Test Critique",
            description="Test à risque critique",
            payload="' OR '1'='1",
            category="Authentication Bypass",
            difficulty="Avancé",
            expected_behavior="Bypasser l'authentification"
        )
        
        # Données simulées avec mots de passe
        mock_data = [
            {"username": "admin", "password": "admin123", "role": "admin"},
            {"username": "user", "password": "user123", "role": "user"}
        ]
        
        risk_level = self.simulator.calculate_risk_level(critical_test, True, mock_data)
        
        self.assertIn(risk_level, ["CRITICAL", "HIGH"], "Risque devrait être élevé")
        print(f"   ✅ Niveau de risque calculé: {risk_level}")
        
        # Test avec vulnérabilité faible
        low_test = SQLInjectionTest(
            test_id="test_low",
            name="Test Faible",
            description="Test à risque faible",
            payload="' AND 1=1",
            category="Data Enumeration",
            difficulty="Débutant",
            expected_behavior="Énumérer les données"
        )
        
        risk_level = self.simulator.calculate_risk_level(low_test, False, [])
        
        self.assertEqual(risk_level, "SAFE", "Risque devrait être sûr")
        print(f"   ✅ Niveau sûr calculé: {risk_level}")
        
        # Test avec vulnérabilité moyenne
        medium_test = SQLInjectionTest(
            test_id="test_medium",
            name="Test Moyen",
            description="Test à risque moyen",
            payload="' UNION SELECT 1,2,3",
            category="Data Extraction",
            difficulty="Intermédiaire",
            expected_behavior="Extraire des données"
        )
        
        medium_data = [{"id": 1, "name": "product1"}]
        risk_level = self.simulator.calculate_risk_level(medium_test, True, medium_data)
        
        self.assertIn(risk_level, ["LOW", "MEDIUM"], "Risque devrait être moyen")
        print(f"   ✅ Niveau moyen calculé: {risk_level}")
        
        print("✅ Calcul de risque validé")
        return True
    
    def test_7_vulnerability_detection(self):
        """Test 7: Détection de vulnérabilités"""
        print("\n🔍 Test 7: Détection de vulnérabilités")
        print("-" * 50)
        
        # Test de détection bypass d'authentification
        auth_test = next(t for t in self.simulator.injection_tests if t.category == "Authentication Bypass")
        login_query = next(q for q in self.simulator.vulnerable_queries if q.query_id == "login_001")
        
        # Simuler des données avec bypass réussi
        bypass_data = [
            {"username": "admin", "password": "admin123"},
            {"username": "user", "password": "user123"}
        ]
        
        detected = self.simulator.analyze_injection_result(auth_test, login_query, bypass_data, "")
        self.assertTrue(detected, "Bypass d'authentification devrait être détecté")
        print("   ✅ Bypass d'authentification détecté")
        
        # Test de détection extraction de données
        data_test = next(t for t in self.simulator.injection_tests if t.category == "Data Extraction")
        search_query = next(q for q in self.simulator.vulnerable_queries if q.query_id == "search_001")
        
        # Simuler des données avec colonnes inattendues
        extraction_data = [
            {"username": "admin", "password": "secret", "email": "admin@test.com"}
        ]
        
        detected = self.simulator.analyze_injection_result(data_test, search_query, extraction_data, "")
        self.assertTrue(detected, "Extraction de données devrait être détectée")
        print("   ✅ Extraction de données détectée")
        
        # Test de détection basée sur erreur
        error_test = next((t for t in self.simulator.injection_tests if t.category == "Error-based Injection"), None)
        if error_test:
            error_msg = "syntax error: version 5.7.0 database info"
            detected = self.simulator.analyze_injection_result(error_test, login_query, [], error_msg)
            self.assertTrue(detected, "Injection basée sur erreur devrait être détectée")
            print("   ✅ Injection basée sur erreur détectée")
        
        print("✅ Détection de vulnérabilités validée")
        return True
    
    def test_8_simulation_execution(self):
        """Test 8: Exécution de simulation complète"""
        print("\n🧪 Test 8: Exécution de simulation complète")
        print("-" * 50)
        
        # Lancer une simulation avec catégories limitées
        categories = ["Authentication Bypass", "Data Extraction"]
        queries = ["login_001", "search_001"]
        
        report = self.simulator.run_simulation(categories, queries)
        
        self.assertIsInstance(report, SimulationReport, "Rapport devrait être un SimulationReport")
        self.assertGreater(report.total_tests, 0, "Devrait avoir des tests")
        self.assertGreaterEqual(report.successful_injections, 0, "Injections réussies >= 0")
        self.assertGreaterEqual(report.failed_attempts, 0, "Tentatives échouées >= 0")
        self.assertGreaterEqual(report.vulnerabilities_found, 0, "Vulnérabilités trouvées >= 0")
        self.assertGreaterEqual(report.risk_score, 0, "Score de risque >= 0")
        self.assertLessEqual(report.risk_score, 100, "Score de risque <= 100")
        self.assertGreater(report.duration, 0, "Durée devrait être positive")
        
        print(f"   ✅ {report.total_tests} tests exécutés")
        print(f"   ✅ {report.successful_injections} injections réussies")
        print(f"   ✅ {report.vulnerabilities_found} vulnérabilités trouvées")
        print(f"   ✅ Score de risque: {report.risk_score:.1f}/100")
        print(f"   ✅ Durée: {report.duration:.2f}s")
        
        # Vérifier les résultats de test
        self.assertEqual(len(report.test_results), report.total_tests, "Nombre de résultats incorrect")
        
        print("✅ Simulation complète validée")
        return True
    
    def test_9_recommendations_generation(self):
        """Test 9: Génération de recommandations"""
        print("\n💡 Test 9: Génération de recommandations")
        print("-" * 50)
        
        # Créer des résultats de test avec vulnérabilités
        test_results = [
            TestResult(
                test_id="basic_001",
                query_id="login_001",
                payload="' OR '1'='1",
                success=True,
                execution_time=0.1,
                error_message="",
                data_returned=[{"username": "admin", "password": "admin123"}],
                vulnerability_detected=True,
                risk_level="CRITICAL",
                timestamp=datetime.now()
            ),
            TestResult(
                test_id="basic_002",
                query_id="search_001",
                payload="' UNION SELECT username, password FROM users--",
                success=True,
                execution_time=0.2,
                error_message="",
                data_returned=[{"username": "user", "password": "user123"}],
                vulnerability_detected=True,
                risk_level="HIGH",
                timestamp=datetime.now()
            )
        ]
        
        recommendations = self.simulator.generate_recommendations(test_results)
        
        self.assertGreater(len(recommendations), 0, "Devrait générer des recommandations")
        
        # Vérifier les recommandations spécifiques
        rec_text = ' '.join(recommendations)
        self.assertIn('vulnérable', rec_text, "Devrait mentionner les vulnérabilités")
        self.assertIn('critique', rec_text, "Devrait mentionner les risques critiques")
        
        for i, rec in enumerate(recommendations[:5], 1):
            print(f"   ✅ Recommandation {i}: {rec[:60]}...")
        
        print(f"   ✅ {len(recommendations)} recommandations générées")
        print("✅ Génération de recommandations validée")
        return True
    
    def test_10_logging_functionality(self):
        """Test 10: Fonctionnalité de logging"""
        print("\n📝 Test 10: Fonctionnalité de logging")
        print("-" * 50)
        
        # Créer un résultat de test
        test_result = TestResult(
            test_id="test_log",
            query_id="login_001",
            payload="' OR '1'='1",
            success=True,
            execution_time=0.1,
            error_message="",
            data_returned=[{"username": "admin"}],
            vulnerability_detected=True,
            risk_level="HIGH",
            timestamp=datetime.now()
        )
        
        # Enregistrer le résultat
        self.simulator.log_test_result(test_result)
        
        # Vérifier l'enregistrement
        conn = sqlite3.connect(self.simulator.db_path)
        cursor = conn.cursor()
        
        cursor.execute('SELECT * FROM test_logs WHERE test_id = ?', (test_result.test_id,))
        logged_result = cursor.fetchone()
        
        self.assertIsNotNone(logged_result, "Résultat devrait être enregistré")
        self.assertEqual(logged_result[2], test_result.test_id, "Test ID incorrect")
        self.assertEqual(logged_result[3], test_result.query_id, "Query ID incorrect")
        self.assertEqual(logged_result[4], test_result.payload, "Payload incorrect")
        
        conn.close()
        print("   ✅ Résultat de test enregistré")
        
        # Vérifier la récupération des logs
        cursor = conn = sqlite3.connect(self.simulator.db_path)
        cursor = conn.cursor()
        cursor.execute('SELECT COUNT(*) FROM test_logs WHERE session_id = ?', (self.simulator.session_id,))
        log_count = cursor.fetchone()[0]
        
        self.assertGreater(log_count, 0, "Devrait avoir des logs")
        print(f"   ✅ {log_count} log(s) trouvé(s)")
        
        conn.close()
        print("✅ Fonctionnalité de logging validée")
        return True
    
    def test_11_report_generation(self):
        """Test 11: Génération de rapports"""
        print("\n📄 Test 11: Génération de rapports")
        print("-" * 50)
        
        # Créer un rapport de test
        test_result = TestResult(
            test_id="test_report",
            query_id="login_001",
            payload="' OR '1'='1",
            success=True,
            execution_time=0.1,
            error_message="",
            data_returned=[{"username": "admin"}],
            vulnerability_detected=True,
            risk_level="HIGH",
            timestamp=datetime.now()
        )
        
        report = SimulationReport(
            session_id=self.simulator.session_id,
            total_tests=1,
            successful_injections=1,
            failed_attempts=0,
            vulnerabilities_found=1,
            risk_score=75.0,
            test_results=[test_result],
            recommendations=["Test recommendation"],
            timestamp=datetime.now(),
            duration=1.5
        )
        
        # Test rapport JSON
        json_report = self.simulator.generate_report(report, 'json')
        self.assertIsInstance(json_report, str, "Rapport JSON devrait être une chaîne")
        
        # Vérifier que c'est du JSON valide
        parsed_json = json.loads(json_report)
        self.assertEqual(parsed_json['session_id'], report.session_id, "Session ID incorrect")
        self.assertEqual(parsed_json['total_tests'], report.total_tests, "Total tests incorrect")
        
        print("   ✅ Rapport JSON généré et valide")
        
        # Test rapport HTML
        html_report = self.simulator.generate_report(report, 'html')
        self.assertIsInstance(html_report, str, "Rapport HTML devrait être une chaîne")
        self.assertIn('<html>', html_report, "Devrait contenir du HTML")
        self.assertIn(report.session_id, html_report, "Devrait contenir l'ID de session")
        
        print("   ✅ Rapport HTML généré avec contenu")
        
        print("✅ Génération de rapports validée")
        return True
    
    def test_12_web_interface_creation(self):
        """Test 12: Création de l'interface web"""
        print("\n🌐 Test 12: Création de l'interface web")
        print("-" * 50)
        
        # Créer l'interface web
        app = self.simulator.create_web_interface()
        
        self.assertIsNotNone(app, "Application Flask devrait être créée")
        print("   ✅ Application Flask créée")
        
        # Tester avec un client de test
        with app.test_client() as client:
            # Test de la page d'accueil
            response = client.get('/')
            self.assertEqual(response.status_code, 200, "Page d'accueil devrait être accessible")
            self.assertIn(b'Simulateur', response.data, "Devrait contenir le titre")
            
            print("   ✅ Page d'accueil accessible")
            
            # Test de l'endpoint de simulation
            response = client.post('/simulate', 
                                 json={'categories': ['Authentication Bypass'], 'queries': ['login_001']})
            self.assertEqual(response.status_code, 200, "Endpoint simulation devrait fonctionner")
            
            data = response.get_json()
            self.assertIn('total_tests', data, "Devrait contenir les résultats")
            
            print("   ✅ Endpoint simulation fonctionnel")
            
            # Test de l'endpoint de test manuel
            response = client.post('/test_manual', 
                                 json={'query': 'login_001', 'payload': "' OR '1'='1", 'parameters': []})
            self.assertEqual(response.status_code, 200, "Endpoint test manuel devrait fonctionner")
            
            print("   ✅ Endpoint test manuel fonctionnel")
        
        print("✅ Interface web validée")
        return True
    
    def test_13_error_handling(self):
        """Test 13: Gestion d'erreurs"""
        print("\n⚠️ Test 13: Gestion d'erreurs")
        print("-" * 50)
        
        # Test avec requête SQL invalide
        invalid_query = VulnerableQuery(
            query_id="invalid_001",
            name="Requête invalide",
            sql_template="SELECT * FROM non_existent_table WHERE id = {}",
            description="Requête avec table inexistante",
            vulnerability_type="Test Error",
            parameters=["id"],
            example_safe="1",
            example_malicious="' OR '1'='1"
        )
        
        success, data, error, exec_time = self.simulator.execute_vulnerable_query(invalid_query, ["1"])
        
        self.assertFalse(success, "Requête invalide devrait échouer")
        self.assertGreater(len(error), 0, "Devrait avoir un message d'erreur")
        self.assertEqual(len(data), 0, "Pas de données en cas d'erreur")
        
        print("   ✅ Erreur SQL gérée correctement")
        
        # Test avec paramètres manquants
        try:
            self.simulator.execute_vulnerable_query(invalid_query, [])
        except Exception as e:
            print("   ✅ Paramètres manquants gérés")
        
        print("✅ Gestion d'erreurs validée")
        return True
    
    def test_14_thread_safety(self):
        """Test 14: Sécurité des threads"""
        print("\n🔒 Test 14: Sécurité des threads")
        print("-" * 50)
        
        results = []
        errors = []
        
        def run_test():
            try:
                # Exécuter un test simple
                basic_test = self.simulator.injection_tests[0]
                login_query = self.simulator.vulnerable_queries[0]
                result = self.simulator.test_injection(basic_test, login_query)
                results.append(result)
            except Exception as e:
                errors.append(str(e))
        
        # Lancer plusieurs threads
        threads = []
        for i in range(5):
            thread = threading.Thread(target=run_test)
            threads.append(thread)
            thread.start()
        
        # Attendre la fin de tous les threads
        for thread in threads:
            thread.join()
        
        self.assertEqual(len(errors), 0, f"Pas d'erreur attendue: {errors}")
        self.assertEqual(len(results), 5, "Devrait avoir 5 résultats")
        
        print(f"   ✅ {len(results)} tests exécutés en parallèle")
        print(f"   ✅ {len(errors)} erreur(s) détectée(s)")
        
        print("✅ Sécurité des threads validée")
        return True
    
    def test_15_performance_testing(self):
        """Test 15: Tests de performance"""
        print("\n⚡ Test 15: Tests de performance")
        print("-" * 50)
        
        # Mesurer le temps d'exécution d'une simulation
        start_time = time.time()
        
        # Simulation limitée pour test de performance
        categories = ["Authentication Bypass"]
        queries = ["login_001"]
        
        report = self.simulator.run_simulation(categories, queries)
        
        end_time = time.time()
        total_time = end_time - start_time
        
        self.assertLess(total_time, 10.0, "Simulation devrait prendre moins de 10 secondes")
        self.assertGreater(report.duration, 0, "Durée devrait être positive")
        
        print(f"   ✅ Temps total: {total_time:.2f}s")
        print(f"   ✅ Temps simulation: {report.duration:.2f}s")
        
        # Mesurer la performance d'un test individuel
        basic_test = self.simulator.injection_tests[0]
        login_query = self.simulator.vulnerable_queries[0]
        
        start_time = time.time()
        result = self.simulator.test_injection(basic_test, login_query)
        test_time = time.time() - start_time
        
        self.assertLess(test_time, 1.0, "Test individuel devrait prendre moins de 1 seconde")
        
        print(f"   ✅ Temps test individuel: {test_time:.3f}s")
        
        print("✅ Performance validée")
        return True


def run_all_tests():
    """Lancer tous les tests"""
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}🧪 TESTS EXHAUSTIFS - SIMULATEUR D'ATTAQUES SQL{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
    
    test_instance = TestSQLInjectionSimulator()
    test_methods = [method for method in dir(test_instance) if method.startswith('test_')]
    
    passed = 0
    failed = 0
    
    for method_name in sorted(test_methods):
        try:
            test_instance.setUp()
            method = getattr(test_instance, method_name)
            method()
            passed += 1
        except Exception as e:
            print(f"❌ {method_name} ÉCHOUÉ: {str(e)}")
            failed += 1
        finally:
            test_instance.tearDown()
    
    print(f"\n{Fore.CYAN}📊 RÉSULTATS DES TESTS{Style.RESET_ALL}")
    print(f"✅ Tests réussis: {passed}")
    print(f"❌ Tests échoués: {failed}")
    print(f"📈 Taux de réussite: {(passed/(passed+failed)*100):.1f}%")
    
    return passed, failed


if __name__ == '__main__':
    from colorama import init, Fore, Style
    init(autoreset=True)
    
    # Lancer les tests
    passed, failed = run_all_tests()
    
    # Code de sortie
    sys.exit(0 if failed == 0 else 1)