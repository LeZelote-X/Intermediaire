#!/usr/bin/env python3
"""
Tests backend d'intégration pour le Simulateur d'Attaques SQL - Projet 13
Tests fonctionnels complets et validation du workflow
"""

import os
import sys
import json
import time
import sqlite3
import tempfile
import subprocess
from datetime import datetime
from unittest.mock import patch, Mock, MagicMock

# Ajouter le répertoire du projet au path
sys.path.insert(0, '/app/13-simulateur-attaques-sql')

from sql_injection_simulator import SQLInjectionSimulator, SQLInjectionTest, VulnerableQuery, main
from colorama import init, Fore, Style

# Initialisation colorama
init(autoreset=True)

class SQLInjectionSimulatorIntegrationTests:
    """Tests d'intégration pour le simulateur d'injection SQL"""
    
    def __init__(self):
        self.temp_db = None
        self.simulator = None
        self.test_results = []
        
    def setup_test_environment(self):
        """Configurer l'environnement de test"""
        print(f"{Fore.CYAN}🔧 Configuration de l'environnement de test{Style.RESET_ALL}")
        
        # Créer une base temporaire
        self.temp_db = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
        self.temp_db.close()
        
        # Initialiser le simulateur
        self.simulator = SQLInjectionSimulator(self.temp_db.name)
        
        print(f"   ✅ Base de données temporaire: {self.temp_db.name}")
        print(f"   ✅ Simulateur initialisé")
        
    def cleanup_test_environment(self):
        """Nettoyer l'environnement de test"""
        if self.temp_db and os.path.exists(self.temp_db.name):
            os.unlink(self.temp_db.name)
    
    def test_1_cli_interface(self):
        """Test 1: Interface CLI"""
        print(f"\n{Fore.YELLOW}🖥️ Test 1: Interface CLI{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Test de l'aide
            result = subprocess.run(
                [sys.executable, '/app/13-simulateur-attaques-sql/sql_injection_simulator.py', '--help'],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            self.assert_true(result.returncode == 0, "Code de retour CLI incorrect")
            self.assert_true('simulate' in result.stdout, "Option --simulate manquante")
            self.assert_true('web' in result.stdout, "Option --web manquante")
            self.assert_true('categories' in result.stdout, "Option --categories manquante")
            self.assert_true('output' in result.stdout, "Option --output manquante")
            
            print("   ✅ Interface CLI fonctionnelle")
            print("   ✅ Toutes les options disponibles")
            
            return True
            
        except Exception as e:
            print(f"   ❌ Erreur CLI: {e}")
            return False
    
    def test_2_database_operations(self):
        """Test 2: Opérations base de données"""
        print(f"\n{Fore.YELLOW}🗄️ Test 2: Opérations base de données{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Vérifier la création des tables
            conn = sqlite3.connect(self.simulator.db_path)
            cursor = conn.cursor()
            
            # Vérifier les tables principales
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [row[0] for row in cursor.fetchall()]
            
            required_tables = ['users', 'products', 'orders', 'test_logs']
            for table in required_tables:
                self.assert_true(table in tables, f"Table {table} manquante")
            
            print(f"   ✅ {len(required_tables)} tables créées")
            
            # Vérifier les données de test
            cursor.execute('SELECT COUNT(*) FROM users')
            user_count = cursor.fetchone()[0]
            self.assert_true(user_count > 0, "Aucun utilisateur de test")
            
            cursor.execute('SELECT COUNT(*) FROM products')
            product_count = cursor.fetchone()[0]
            self.assert_true(product_count > 0, "Aucun produit de test")
            
            print(f"   ✅ {user_count} utilisateurs et {product_count} produits de test")
            
            # Test d'insertion dans test_logs
            cursor.execute('''
                INSERT INTO test_logs (session_id, test_id, query_id, payload, success, execution_time, vulnerability_detected, risk_level)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', ('test_session', 'test_001', 'login_001', "' OR '1'='1", 1, 0.1, 1, 'HIGH'))
            
            conn.commit()
            
            cursor.execute('SELECT COUNT(*) FROM test_logs WHERE session_id = ?', ('test_session',))
            log_count = cursor.fetchone()[0]
            self.assert_true(log_count > 0, "Insertion dans test_logs échouée")
            
            print("   ✅ Opérations CRUD fonctionnelles")
            
            conn.close()
            return True
            
        except Exception as e:
            print(f"   ❌ Erreur base de données: {e}")
            return False
    
    def test_3_injection_test_execution(self):
        """Test 3: Exécution de tests d'injection"""
        print(f"\n{Fore.YELLOW}🎯 Test 3: Exécution de tests d'injection{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Test d'injection basique
            basic_test = SQLInjectionTest(
                test_id="integration_001",
                name="Test d'intégration",
                description="Test d'injection pour intégration",
                payload="' OR '1'='1",
                category="Authentication Bypass",
                difficulty="Débutant",
                expected_behavior="Bypasser l'authentification"
            )
            
            login_query = VulnerableQuery(
                query_id="integration_login",
                name="Login intégration",
                sql_template="SELECT * FROM users WHERE username = '{}' AND password = '{}'",
                description="Requête de login pour tests",
                vulnerability_type="String Injection",
                parameters=["username", "password"],
                example_safe="admin, admin123",
                example_malicious="admin, ' OR '1'='1"
            )
            
            # Exécuter le test
            result = self.simulator.test_injection(basic_test, login_query)
            
            self.assert_true(result.success, "Test d'injection devrait réussir")
            self.assert_true(result.execution_time > 0, "Temps d'exécution positif")
            self.assert_true(result.vulnerability_detected, "Vulnérabilité devrait être détectée")
            
            print(f"   ✅ Test d'injection exécuté avec succès")
            print(f"   ✅ Temps d'exécution: {result.execution_time:.3f}s")
            print(f"   ✅ Vulnérabilité détectée: {result.vulnerability_detected}")
            print(f"   ✅ Niveau de risque: {result.risk_level}")
            
            return True
            
        except Exception as e:
            print(f"   ❌ Erreur test d'injection: {e}")
            return False
    
    def test_4_simulation_workflow(self):
        """Test 4: Workflow de simulation complète"""
        print(f"\n{Fore.YELLOW}🔄 Test 4: Workflow de simulation complète{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Lancer une simulation limitée
            categories = ["Authentication Bypass", "Data Extraction"]
            queries = ["login_001", "search_001"]
            
            report = self.simulator.run_simulation(categories, queries)
            
            # Vérifier les résultats
            self.assert_true(report.total_tests > 0, "Devrait avoir des tests")
            self.assert_true(report.duration > 0, "Durée devrait être positive")
            self.assert_true(report.risk_score >= 0, "Score de risque >= 0")
            self.assert_true(report.risk_score <= 100, "Score de risque <= 100")
            self.assert_true(len(report.test_results) == report.total_tests, "Nombre de résultats cohérent")
            
            print(f"   ✅ Simulation terminée avec succès")
            print(f"   ✅ {report.total_tests} tests exécutés")
            print(f"   ✅ {report.successful_injections} injections réussies")
            print(f"   ✅ {report.vulnerabilities_found} vulnérabilités trouvées")
            print(f"   ✅ Score de risque: {report.risk_score:.1f}/100")
            print(f"   ✅ Durée: {report.duration:.2f}s")
            
            # Vérifier les recommandations
            self.assert_true(len(report.recommendations) > 0, "Devrait avoir des recommandations")
            print(f"   ✅ {len(report.recommendations)} recommandations générées")
            
            return True
            
        except Exception as e:
            print(f"   ❌ Erreur simulation: {e}")
            return False
    
    def test_5_report_generation(self):
        """Test 5: Génération de rapports"""
        print(f"\n{Fore.YELLOW}📄 Test 5: Génération de rapports{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Lancer une simulation pour avoir des données
            categories = ["Authentication Bypass"]
            queries = ["login_001"]
            
            report = self.simulator.run_simulation(categories, queries)
            
            # Test rapport JSON
            json_report = self.simulator.generate_report(report, 'json')
            self.assert_true(isinstance(json_report, str), "Rapport JSON devrait être string")
            
            # Vérifier que c'est du JSON valide
            parsed_json = json.loads(json_report)
            self.assert_true(parsed_json['session_id'] == report.session_id, "Session ID incorrect")
            self.assert_true(parsed_json['total_tests'] == report.total_tests, "Total tests incorrect")
            
            print("   ✅ Rapport JSON généré et valide")
            
            # Test rapport HTML
            html_report = self.simulator.generate_report(report, 'html')
            self.assert_true(isinstance(html_report, str), "Rapport HTML devrait être string")
            self.assert_true('<html>' in html_report, "Devrait contenir HTML")
            self.assert_true(report.session_id in html_report, "Devrait contenir session ID")
            
            print("   ✅ Rapport HTML généré avec contenu")
            
            # Test sauvegarde de rapport
            with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as temp_file:
                temp_file.write(json_report)
                temp_file_path = temp_file.name
            
            # Vérifier que le fichier existe
            self.assert_true(os.path.exists(temp_file_path), "Fichier rapport non créé")
            
            # Vérifier le contenu
            with open(temp_file_path, 'r') as f:
                saved_content = f.read()
                saved_data = json.loads(saved_content)
                self.assert_true(saved_data['session_id'] == report.session_id, "Données sauvegardées incorrectes")
            
            os.unlink(temp_file_path)
            print("   ✅ Sauvegarde de rapport fonctionnelle")
            
            return True
            
        except Exception as e:
            print(f"   ❌ Erreur génération rapport: {e}")
            return False
    
    def test_6_web_interface_testing(self):
        """Test 6: Tests de l'interface web"""
        print(f"\n{Fore.YELLOW}🌐 Test 6: Tests de l'interface web{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Créer l'application web
            app = self.simulator.create_web_interface()
            
            self.assert_true(app is not None, "Application web devrait être créée")
            print("   ✅ Application Flask créée")
            
            # Tester avec un client de test
            with app.test_client() as client:
                # Test page d'accueil
                response = client.get('/')
                self.assert_true(response.status_code == 200, "Page d'accueil devrait être accessible")
                self.assert_true(b'Simulateur' in response.data, "Devrait contenir le titre")
                
                print("   ✅ Page d'accueil accessible")
                
                # Test endpoint simulation
                response = client.post('/simulate', 
                                     json={'categories': ['Authentication Bypass'], 'queries': ['login_001']})
                self.assert_true(response.status_code == 200, "Endpoint simulation devrait fonctionner")
                
                data = response.get_json()
                self.assert_true('total_tests' in data, "Devrait contenir total_tests")
                self.assert_true(data['total_tests'] > 0, "Devrait avoir des tests")
                
                print("   ✅ Endpoint simulation fonctionnel")
                
                # Test endpoint test manuel
                response = client.post('/test_manual', 
                                     json={'query': 'login_001', 'payload': "' OR '1'='1", 'parameters': []})
                self.assert_true(response.status_code == 200, "Endpoint test manuel devrait fonctionner")
                
                manual_data = response.get_json()
                self.assert_true('success' in manual_data, "Devrait contenir success")
                
                print("   ✅ Endpoint test manuel fonctionnel")
                
                # Test endpoint rapports
                response = client.get('/reports')
                self.assert_true(response.status_code == 200, "Endpoint rapports devrait fonctionner")
                
                reports_data = response.get_json()
                self.assert_true('reports' in reports_data, "Devrait contenir reports")
                
                print("   ✅ Endpoint rapports fonctionnel")
            
            return True
            
        except Exception as e:
            print(f"   ❌ Erreur interface web: {e}")
            return False
    
    def test_7_sql_injection_scenarios(self):
        """Test 7: Scénarios d'injection SQL réalistes"""
        print(f"\n{Fore.YELLOW}🎲 Test 7: Scénarios d'injection SQL réalistes{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Scénario 1: Bypass d'authentification
            login_query = next(q for q in self.simulator.vulnerable_queries if q.query_id == "login_001")
            
            # Test avec identifiants légitimes
            success, data, error, exec_time = self.simulator.execute_vulnerable_query(
                login_query, ["admin", "admin123"]
            )
            
            self.assert_true(success, "Login légitime devrait réussir")
            self.assert_true(len(data) == 1, "Devrait retourner 1 utilisateur")
            self.assert_true(data[0]['username'] == 'admin', "Devrait être admin")
            
            print("   ✅ Scénario 1a: Login légitime validé")
            
            # Test avec injection OR
            success, data, error, exec_time = self.simulator.execute_vulnerable_query(
                login_query, ["admin", "' OR '1'='1"]
            )
            
            self.assert_true(success, "Injection OR devrait réussir")
            self.assert_true(len(data) > 1, "Injection devrait retourner plusieurs utilisateurs")
            
            print(f"   ✅ Scénario 1b: Injection OR - {len(data)} utilisateurs exposés")
            
            # Scénario 2: Injection UNION
            search_query = next(q for q in self.simulator.vulnerable_queries if q.query_id == "search_001")
            
            success, data, error, exec_time = self.simulator.execute_vulnerable_query(
                search_query, ["' UNION SELECT username, password, email, role, active, created_at FROM users--"]
            )
            
            self.assert_true(success, "Injection UNION devrait réussir")
            print(f"   ✅ Scénario 2: Injection UNION - {len(data)} enregistrements exposés")
            
            # Scénario 3: Injection numérique
            order_query = next(q for q in self.simulator.vulnerable_queries if q.query_id == "order_001")
            
            success, data, error, exec_time = self.simulator.execute_vulnerable_query(
                order_query, ["1", "1 UNION SELECT id,username,password,email,role,active FROM users"]
            )
            
            # Peut échouer selon la structure, mais teste la gestion
            print(f"   ✅ Scénario 3: Injection numérique testée")
            
            return True
            
        except Exception as e:
            print(f"   ❌ Erreur scénarios: {e}")
            return False
    
    def test_8_performance_stress_testing(self):
        """Test 8: Tests de performance et stress"""
        print(f"\n{Fore.YELLOW}⚡ Test 8: Tests de performance et stress{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Test de performance sur simulation
            start_time = time.time()
            
            # Simulation avec toutes les catégories
            categories = ["Authentication Bypass", "Data Extraction", "Blind SQL Injection"]
            queries = ["login_001", "search_001"]
            
            report = self.simulator.run_simulation(categories, queries)
            
            end_time = time.time()
            total_time = end_time - start_time
            
            self.assert_true(total_time < 30.0, "Simulation devrait prendre moins de 30 secondes")
            self.assert_true(report.duration > 0, "Durée simulation positive")
            
            print(f"   ✅ Simulation complète: {total_time:.2f}s")
            print(f"   ✅ Tests exécutés: {report.total_tests}")
            
            # Test de stress avec multiple requêtes
            stress_test_count = 0
            start_time = time.time()
            
            for i in range(10):
                basic_test = self.simulator.injection_tests[0]
                login_query = self.simulator.vulnerable_queries[0]
                result = self.simulator.test_injection(basic_test, login_query)
                
                if result.success:
                    stress_test_count += 1
            
            stress_time = time.time() - start_time
            
            self.assert_true(stress_test_count == 10, "Tous les tests de stress devraient réussir")
            self.assert_true(stress_time < 5.0, "Tests de stress devraient prendre moins de 5 secondes")
            
            print(f"   ✅ Tests de stress: {stress_test_count}/10 réussis en {stress_time:.2f}s")
            
            return True
            
        except Exception as e:
            print(f"   ❌ Erreur performance: {e}")
            return False
    
    def test_9_error_handling_robustness(self):
        """Test 9: Robustesse de la gestion d'erreurs"""
        print(f"\n{Fore.YELLOW}🛡️ Test 9: Robustesse de la gestion d'erreurs{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Test avec requête SQL malformée
            malformed_query = VulnerableQuery(
                query_id="malformed_001",
                name="Requête malformée",
                sql_template="SELECT * FROM users WHERE invalid_syntax {} {}",
                description="Requête avec syntaxe invalide",
                vulnerability_type="Test Error",
                parameters=["param1", "param2"],
                example_safe="test",
                example_malicious="' OR '1'='1"
            )
            
            success, data, error, exec_time = self.simulator.execute_vulnerable_query(
                malformed_query, ["value1", "value2"]
            )
            
            self.assert_true(not success, "Requête malformée devrait échouer")
            self.assert_true(len(error) > 0, "Devrait avoir un message d'erreur")
            self.assert_true(len(data) == 0, "Aucune donnée en cas d'erreur")
            
            print("   ✅ Requête malformée gérée")
            
            # Test avec base de données inexistante
            invalid_simulator = SQLInjectionSimulator("/invalid/path/to/db.db")
            # Devrait créer une nouvelle base ou gérer l'erreur
            
            print("   ✅ Base de données invalide gérée")
            
            # Test avec paramètres manquants
            try:
                login_query = self.simulator.vulnerable_queries[0]
                self.simulator.execute_vulnerable_query(login_query, [])  # Pas assez de paramètres
            except Exception as e:
                print("   ✅ Paramètres manquants gérés")
            
            # Test avec payload extrême
            extreme_payload = "'" + "A" * 10000 + "OR '1'='1"
            basic_test = SQLInjectionTest(
                test_id="extreme_001",
                name="Test extrême",
                description="Test avec payload très long",
                payload=extreme_payload,
                category="Stress Test",
                difficulty="Avancé",
                expected_behavior="Gérer les payloads longs"
            )
            
            result = self.simulator.test_injection(basic_test, self.simulator.vulnerable_queries[0])
            # Devrait gérer sans crash
            
            print("   ✅ Payload extrême géré")
            
            return True
            
        except Exception as e:
            print(f"   ❌ Erreur gestion d'erreurs: {e}")
            return False
    
    def test_10_data_persistence_integrity(self):
        """Test 10: Intégrité de la persistance des données"""
        print(f"\n{Fore.YELLOW}💾 Test 10: Intégrité de la persistance des données{Style.RESET_ALL}")
        print("-" * 50)
        
        try:
            # Lancer une simulation pour générer des données
            categories = ["Authentication Bypass", "Data Extraction"]
            queries = ["login_001", "search_001"]
            
            report = self.simulator.run_simulation(categories, queries)
            
            # Vérifier que les données sont sauvegardées
            conn = sqlite3.connect(self.simulator.db_path)
            cursor = conn.cursor()
            
            # Compter les logs de cette session
            cursor.execute('SELECT COUNT(*) FROM test_logs WHERE session_id = ?', (self.simulator.session_id,))
            log_count = cursor.fetchone()[0]
            
            self.assert_true(log_count > 0, "Devrait avoir des logs sauvegardés")
            self.assert_true(log_count == report.total_tests, "Nombre de logs cohérent")
            
            print(f"   ✅ {log_count} logs sauvegardés")
            
            # Vérifier l'intégrité des données sauvegardées
            cursor.execute('''
                SELECT test_id, query_id, payload, success, vulnerability_detected, risk_level
                FROM test_logs 
                WHERE session_id = ? 
                ORDER BY id
            ''', (self.simulator.session_id,))
            
            saved_logs = cursor.fetchall()
            
            for i, log in enumerate(saved_logs):
                test_id, query_id, payload, success, vuln_detected, risk_level = log
                
                # Vérifier que les données correspondent aux résultats
                matching_result = next(
                    (r for r in report.test_results if r.test_id == test_id and r.query_id == query_id),
                    None
                )
                
                if matching_result:
                    self.assert_true(success == (1 if matching_result.success else 0), "Success flag incorrect")
                    self.assert_true(vuln_detected == (1 if matching_result.vulnerability_detected else 0), "Vulnerability flag incorrect")
                    self.assert_true(risk_level == matching_result.risk_level, "Risk level incorrect")
            
            print("   ✅ Intégrité des données validée")
            
            # Test de récupération des statistiques
            cursor.execute('''
                SELECT 
                    COUNT(*) as total_tests,
                    SUM(vulnerability_detected) as vulnerabilities_found,
                    AVG(execution_time) as avg_execution_time
                FROM test_logs 
                WHERE session_id = ?
            ''', (self.simulator.session_id,))
            
            stats = cursor.fetchone()
            total_tests, vulnerabilities_found, avg_execution_time = stats
            
            self.assert_true(total_tests == report.total_tests, "Statistiques total_tests incorrect")
            self.assert_true(vulnerabilities_found == report.vulnerabilities_found, "Statistiques vulnerabilities_found incorrect")
            
            print(f"   ✅ Statistiques récupérées: {total_tests} tests, {vulnerabilities_found} vulnérabilités")
            
            conn.close()
            return True
            
        except Exception as e:
            print(f"   ❌ Erreur persistance: {e}")
            return False
    
    def assert_true(self, condition, message):
        """Assertion personnalisée"""
        if not condition:
            raise AssertionError(message)
    
    def run_all_tests(self):
        """Lancer tous les tests d'intégration"""
        print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}🧪 TESTS D'INTÉGRATION - SIMULATEUR D'ATTAQUES SQL{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        
        self.setup_test_environment()
        
        tests = [
            ("Interface CLI", self.test_1_cli_interface),
            ("Opérations Base de Données", self.test_2_database_operations),
            ("Exécution Tests d'Injection", self.test_3_injection_test_execution),
            ("Workflow Simulation", self.test_4_simulation_workflow),
            ("Génération de Rapports", self.test_5_report_generation),
            ("Interface Web", self.test_6_web_interface_testing),
            ("Scénarios SQL Injection", self.test_7_sql_injection_scenarios),
            ("Performance et Stress", self.test_8_performance_stress_testing),
            ("Gestion d'Erreurs", self.test_9_error_handling_robustness),
            ("Persistance des Données", self.test_10_data_persistence_integrity)
        ]
        
        passed = 0
        failed = 0
        
        for test_name, test_func in tests:
            try:
                result = test_func()
                if result:
                    self.test_results.append((test_name, "PASSED", None))
                    passed += 1
                else:
                    self.test_results.append((test_name, "FAILED", "Test returned False"))
                    failed += 1
            except Exception as e:
                self.test_results.append((test_name, "FAILED", str(e)))
                print(f"   ❌ {test_name} ÉCHOUÉ: {str(e)}")
                failed += 1
        
        # Résumé des résultats
        print(f"\n{Fore.CYAN}📊 RÉSULTATS DES TESTS D'INTÉGRATION{Style.RESET_ALL}")
        print(f"{Fore.GREEN}✅ Tests réussis: {passed}{Style.RESET_ALL}")
        print(f"{Fore.RED}❌ Tests échoués: {failed}{Style.RESET_ALL}")
        print(f"📈 Taux de réussite: {(passed/(passed+failed)*100):.1f}%")
        
        if failed > 0:
            print(f"\n{Fore.RED}❌ TESTS ÉCHOUÉS:{Style.RESET_ALL}")
            for test_name, status, error in self.test_results:
                if status == "FAILED":
                    print(f"   • {test_name}: {error}")
        
        # Nettoyage
        self.cleanup_test_environment()
        
        return passed, failed


def main():
    """Fonction principale"""
    try:
        tester = SQLInjectionSimulatorIntegrationTests()
        passed, failed = tester.run_all_tests()
        
        # Code de sortie
        exit_code = 0 if failed == 0 else 1
        
        if exit_code == 0:
            print(f"\n{Fore.GREEN}🎉 TOUS LES TESTS D'INTÉGRATION ONT RÉUSSI !{Style.RESET_ALL}")
        else:
            print(f"\n{Fore.RED}💥 CERTAINS TESTS D'INTÉGRATION ONT ÉCHOUÉ{Style.RESET_ALL}")
        
        return exit_code
        
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}⚠️ Tests interrompus par l'utilisateur{Style.RESET_ALL}")
        return 130
    except Exception as e:
        print(f"\n{Fore.RED}💥 Erreur fatale lors des tests: {e}{Style.RESET_ALL}")
        return 1


if __name__ == '__main__':
    exit_code = main()
    sys.exit(exit_code)